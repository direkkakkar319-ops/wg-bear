# SPDX-License-Identifier: Apache-2.0
"""Hardened HTTP fetching, DNS-pinned transport, and anti-poisoning cache.

Addresses transport and caching gaps identified across OpenSSF WG-BEAR research
pilots:
  - Issue #71: transient HTTP errors must not be persisted as healthy cache hits.
  - Issue #94: cached entries expose immutable collected_at age so stale metadata
    is flagged rather than reported as current.
  - PR #87 / PR #114: replace bare urlopen calls with SSRF/IP pinning, manual
    redirect inspection, cross-origin credential stripping, and strict size caps.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request


class FetchGuardError(Exception):
    """Base error for guarded HTTP transport failures."""


class UnsafeUrlError(FetchGuardError):
    """Raised when a URL fails scheme, host, IP, or redirect downgrade policy."""


class ResponseTooLargeError(FetchGuardError):
    """Raised when response body exceeds the configured max_bytes limit."""


class RetryExhaustedError(FetchGuardError):
    """Raised when bounded retries exhaust on transient HTTP/network failures."""


@dataclass(frozen=True)
class FetchResult:
    """Structured outcome distinguishing clean payloads, 404s, and transient errors."""

    status: str  # "ok", "not_found", "transient_error"
    http_status: int
    url: str
    body: bytes
    cache_state: str  # "live", "fresh", "stale", "bypass"
    collected_at: str | None = None
    error: str | None = None

    def json(self) -> Any:
        """Decode response bytes as UTF-8 JSON."""
        return json.loads(self.body.decode("utf-8"))


def _unwrap_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def is_blocked_ip(ip_text: str) -> bool:
    """Return True if IP falls in loopback, private, link-local, or reserved space."""
    candidate = ip_text.split("%", 1)[0].strip()
    try:
        ip_obj = _unwrap_ip(ipaddress.ip_address(candidate))
    except ValueError:
        return True
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_url(
    url: str,
    *,
    allow_http: bool = False,
    allow_private_for_test: bool = False,
    resolver: Callable[[str, int], list[str]] | None = None,
) -> tuple[urllib.parse.ParseResult, list[str]]:
    """Validate URL scheme, hostname, and resolved IP addresses."""
    parsed = urllib.parse.urlparse(url)
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if parsed.scheme.lower() not in allowed_schemes:
        raise UnsafeUrlError(f"Disallowed URL scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise UnsafeUrlError("Embedded credentials in URL are not permitted")
    host = parsed.hostname
    if not host:
        raise UnsafeUrlError("URL is missing hostname")
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

    if resolver is not None:
        ips = resolver(host, port)
    else:
        ips = _default_resolve(host, port)

    if not ips:
        raise UnsafeUrlError(f"DNS lookup returned no addresses for {host!r}")

    if not allow_private_for_test:
        for ip_addr in ips:
            if is_blocked_ip(ip_addr):
                raise UnsafeUrlError(f"Blocked non-public target IP {ip_addr} for {host!r}")

    return parsed, ips


def _default_resolve(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise UnsafeUrlError(f"DNS resolution failed for {host!r}: {exc}") from exc
    seen: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_str = sockaddr[0]
        if ip_str not in seen:
            seen.append(ip_str)
    return seen


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable automatic urllib redirects so every hop can be inspected."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _make_pinned_opener(
    target_host: str,
    target_port: int,
    pinned_ip: str,
    ssl_context: ssl.SSLContext | None = None,
) -> urllib.request.OpenerDirector:
    """Create a urllib opener connecting to pinned_ip while preserving Host & TLS SNI."""
    ctx = ssl_context or ssl.create_default_context()

    class PinnedHTTPConnection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = socket.create_connection((pinned_ip, self.port or target_port), self.timeout, self.source_address)

    class PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            raw_sock = socket.create_connection((pinned_ip, self.port or target_port), self.timeout, self.source_address)
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=target_host)

    class PinnedHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
            return self.do_open(PinnedHTTPConnection, req)

    class PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
            return self.do_open(
                lambda h, **kw: PinnedHTTPSConnection(h, **{**kw, "context": ctx}),
                req,
            )

    return urllib.request.build_opener(PinnedHTTPHandler(), PinnedHTTPSHandler(), _NoRedirectHandler())


def _parse_retry_after(header_value: str | None, *, now_ts: float) -> float | None:
    if not header_value:
        return None
    stripped = header_value.strip()
    if stripped.isdigit():
        return float(stripped)
    try:
        target_dt = parsedate_to_datetime(stripped)
    except (TypeError, ValueError):
        return None
    if target_dt.tzinfo is None:
        target_dt = target_dt.replace(tzinfo=timezone.utc)
    return max(0.0, target_dt.timestamp() - now_ts)


def _read_bounded(resp: Any, max_bytes: int) -> bytes:
    """Read response stream up to max_bytes, raising before unbounded allocation."""
    chunks: list[bytes] = []
    total = 0
    chunk_size = min(65536, max_bytes + 1)
    while True:
        chunk = resp.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ResponseTooLargeError(f"Response exceeded max_bytes limit of {max_bytes}")
        chunks.append(chunk)
    return b"".join(chunks)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class ResponseCache:
    """SHA-256 disk cache that refuses unsafe payloads and transient errors by default."""

    def __init__(
        self,
        cache_dir: Path | str,
        *,
        ttl_seconds: int = 86400,
        allow_cached_errors: bool = False,
    ) -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.ttl_seconds = ttl_seconds
        self.allow_cached_errors = allow_cached_errors

    def _entry_path(self, method: str, url: str, body: bytes | None) -> Path:
        digest = hashlib.sha256()
        digest.update(method.upper().encode("utf-8"))
        digest.update(b"\n")
        digest.update(url.encode("utf-8"))
        digest.update(b"\n")
        if body:
            digest.update(hashlib.sha256(body).digest())
        return self.cache_dir / f"{digest.hexdigest()}.json"

    def get(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None = None,
        now_ts: float | None = None,
    ) -> FetchResult | None:
        """Return cached FetchResult labeled 'fresh' or 'stale', or None on miss/rejected entry."""
        path = self._entry_path(method, url, body)
        if not path.exists():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

        status = payload.get("status")
        if status == "transient_error" and not self.allow_cached_errors:
            return None
        if status not in ("ok", "not_found", "transient_error"):
            return None

        raw_hex = payload.get("body_sha256")
        body_text = payload.get("body_utf8", "")
        raw_bytes = body_text.encode("utf-8")
        if raw_hex and hashlib.sha256(raw_bytes).hexdigest() != raw_hex:
            return None

        collected_at = payload.get("collected_at")
        current_ts = time.time() if now_ts is None else now_ts
        cache_state = "fresh"
        if collected_at and self.ttl_seconds >= 0:
            try:
                parsed_dt = datetime.fromisoformat(collected_at.replace("Z", "+00:00"))
                age_sec = max(0.0, current_ts - parsed_dt.timestamp())
                if age_sec > self.ttl_seconds:
                    cache_state = "stale"
            except ValueError:
                cache_state = "stale"

        return FetchResult(
            status=status,
            http_status=int(payload.get("http_status", 0)),
            url=str(payload.get("url", url)),
            body=raw_bytes,
            cache_state=cache_state,
            collected_at=collected_at,
            error=payload.get("error"),
        )

    def put(self, method: str, url: str, result: FetchResult, *, body: bytes | None = None) -> None:
        """Persist only verified 'ok' or deterministic 'not_found' results unless opted in."""
        if result.status == "transient_error" and not self.allow_cached_errors:
            return
        if result.status not in ("ok", "not_found", "transient_error"):
            return

        collected_at = result.collected_at or _utc_now_iso()
        entry = {
            "status": result.status,
            "http_status": result.http_status,
            "url": result.url,
            "collected_at": collected_at,
            "body_sha256": hashlib.sha256(result.body).hexdigest(),
            "body_utf8": result.body.decode("utf-8", errors="replace"),
            "error": result.error,
        }
        path = self._entry_path(method, url, body)
        path.write_text(json.dumps(entry, indent=2, sort_keys=True) + "\n", encoding="utf-8")


class SafeFetcher:
    """Bounded, SSRF-pinned HTTP client with non-poisoning cache integration."""

    TRANSIENT_STATUS_CODES = {429, 502, 503, 504}
    REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}

    def __init__(
        self,
        *,
        timeout: float = 15.0,
        max_bytes: int = 10 * 1024 * 1024,
        max_redirects: int = 5,
        max_retries: int = 2,
        base_backoff: float = 0.25,
        max_retry_delay: float = 5.0,
        allow_http: bool = False,
        allow_private_for_test: bool = False,
        cache: ResponseCache | None = None,
        resolver: Callable[[str, int], list[str]] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        time_fn: Callable[[], float] = time.time,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        self.max_retries = max_retries
        self.base_backoff = base_backoff
        self.max_retry_delay = max_retry_delay
        self.allow_http = allow_http
        self.allow_private_for_test = allow_private_for_test
        self.cache = cache
        self.resolver = resolver
        self.sleep_fn = sleep_fn
        self.time_fn = time_fn
        self.ssl_context = ssl_context

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        refresh_stale: bool = True,
    ) -> FetchResult:
        """Fetch URL with DNS IP pinning, safe redirects, bounded body, and cache guard."""
        if self.cache is not None and method.upper() in ("GET", "POST"):
            cached = self.cache.get(method, url, body=body, now_ts=self.time_fn())
            if cached is not None and (cached.cache_state == "fresh" or not refresh_stale):
                return cached

        req_headers = {"User-Agent": "bear-audit-guard/0.1"}
        if headers:
            req_headers.update(headers)

        attempt = 0
        last_error: FetchResult | None = None
        while attempt <= self.max_retries:
            outcome, retry_delay = self._fetch_with_redirects(url, method=method, headers=dict(req_headers), body=body)
            if outcome.status in ("ok", "not_found"):
                if self.cache is not None:
                    self.cache.put(method, url, outcome, body=body)
                return outcome
            last_error = outcome
            if attempt >= self.max_retries:
                break
            delay = self.base_backoff * (2**attempt) if retry_delay is None else min(retry_delay, self.max_retry_delay)
            if delay > 0:
                self.sleep_fn(delay)
            attempt += 1

        assert last_error is not None
        return last_error

    def _fetch_with_redirects(
        self,
        start_url: str,
        *,
        method: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> tuple[FetchResult, float | None]:
        current_url = start_url
        current_method = method.upper()
        current_body = body
        current_headers = dict(headers)
        hops = 0

        while True:
            parsed, ips = validate_url(
                current_url,
                allow_http=self.allow_http,
                allow_private_for_test=self.allow_private_for_test,
                resolver=self.resolver,
            )
            origin = (parsed.scheme.lower(), (parsed.hostname or "").lower(), parsed.port)
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            opener = _make_pinned_opener(parsed.hostname or "", port, ips[0], ssl_context=self.ssl_context)
            req = urllib.request.Request(
                current_url,
                data=current_body if current_method not in ("GET", "HEAD") else None,
                headers=current_headers,
                method=current_method,
            )

            try:
                with opener.open(req, timeout=self.timeout) as resp:
                    status_code = int(resp.status)
                    payload = _read_bounded(resp, self.max_bytes)
                    return (
                        FetchResult(
                            status="ok",
                            http_status=status_code,
                            url=current_url,
                            body=payload,
                            cache_state="live",
                            collected_at=_utc_now_iso(),
                        ),
                        None,
                    )
            except urllib.error.HTTPError as exc:
                code = int(exc.code)
                if code in self.REDIRECT_STATUS_CODES:
                    hops += 1
                    if hops > self.max_redirects:
                        exc.close()
                        raise UnsafeUrlError(f"Exceeded max_redirects={self.max_redirects}") from exc
                    location = exc.headers.get("Location")
                    exc.close()
                    if not location:
                        raise UnsafeUrlError(f"Redirect HTTP {code} missing Location header") from exc
                    next_url = urllib.parse.urljoin(current_url, location)
                    next_parsed = urllib.parse.urlparse(next_url)
                    if parsed.scheme.lower() == "https" and next_parsed.scheme.lower() != "https":
                        raise UnsafeUrlError(f"Blocked HTTPS-to-{next_parsed.scheme} redirect downgrade") from exc
                    next_origin = (next_parsed.scheme.lower(), (next_parsed.hostname or "").lower(), next_parsed.port)
                    if next_origin != origin:
                        current_headers = {
                            k: v for k, v in current_headers.items() if k.lower() not in ("authorization", "cookie")
                        }
                    if code == 303 and current_method not in ("GET", "HEAD"):
                        current_method = "GET"
                        current_body = None
                    current_url = next_url
                    continue

                err_body = b""
                try:
                    err_body = _read_bounded(exc, min(self.max_bytes, 65536))
                except ResponseTooLargeError:
                    err_body = b""
                finally:
                    exc.close()

                if code == 404:
                    return (
                        FetchResult(
                            status="not_found",
                            http_status=404,
                            url=current_url,
                            body=err_body,
                            cache_state="live",
                            collected_at=_utc_now_iso(),
                            error="HTTP 404 Not Found",
                        ),
                        None,
                    )

                retry_delay = _parse_retry_after(exc.headers.get("Retry-After"), now_ts=self.time_fn())
                if code in self.TRANSIENT_STATUS_CODES:
                    return (
                        FetchResult(
                            status="transient_error",
                            http_status=code,
                            url=current_url,
                            body=err_body,
                            cache_state="bypass",
                            collected_at=_utc_now_iso(),
                            error=f"Transient HTTP {code}",
                        ),
                        retry_delay,
                    )

                return (
                    FetchResult(
                        status="transient_error",
                        http_status=code,
                        url=current_url,
                        body=err_body,
                        cache_state="bypass",
                        collected_at=_utc_now_iso(),
                        error=f"HTTP {code}",
                    ),
                    None,
                )
            except ssl.SSLCertVerificationError as exc:
                raise UnsafeUrlError(f"TLS verification failed for {current_url}: {exc}") from exc
            except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
                return (
                    FetchResult(
                        status="transient_error",
                        http_status=0,
                        url=current_url,
                        body=b"",
                        cache_state="bypass",
                        collected_at=_utc_now_iso(),
                        error=f"Network error: {exc}",
                    ),
                    None,
                )
