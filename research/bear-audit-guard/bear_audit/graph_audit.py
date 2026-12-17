# SPDX-License-Identifier: Apache-2.0
"""Supply-chain graph integrity, completeness, provenance, and sensitivity auditor.

Implements fixes for open OpenSSF WG-BEAR integrity issues:
  - #115: Detect declared lockfile runtime packages dropped from CycloneDX SBOMs
          and unmapped deps.dev lookups (never silently reported as 0 CVEs).
  - #116 & #56: Two-pass order-independent CycloneDX parser that isolates
          disconnected SBOM components rather than emitting false UNKNOWN edges.
  - #86:  Strict SemVer lag parser that labels CalVer / epochs / pseudo-versions
          as 'unknown' rather than computing bogus major version gaps.
  - #94:  Explicit Scorecard observation age & staleness classification (> 90d).
  - #105: Reconcile registry SLSA / Sigstore attestations alongside Signed-Releases.
  - #108: Separate archived repositories and devDependencies from active runtime.
  - #60:  Deterministic [lower, upper] weak-dependency sensitivity bounds across
          Direct (depth=1) vs. Transitive (depth>=2) dependency tiers.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import tomllib
from typing import Any
import urllib.parse

from .fetch_guard import SafeFetcher

SEMVER_RE = re.compile(r"^[vV]?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:[-+].*)?$")
REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==\s*([^\s;,]+))?")


@dataclass(frozen=True)
class LockfilePackage:
    """Package entry extracted from a declared lockfile."""

    ecosystem: str
    name: str
    version: str | None
    is_dev: bool = False

    @property
    def key(self) -> tuple[str, str]:
        return (self.ecosystem, normalize_pkg_name(self.ecosystem, self.name))


@dataclass(frozen=True)
class SbomComponent:
    """Component parsed from CycloneDX components[] or metadata.component."""

    bom_ref: str
    ecosystem: str
    name: str
    version: str | None
    purl: str
    scope: str
    is_dev: bool
    depth: int | None = None

    @property
    def key(self) -> tuple[str, str]:
        return (self.ecosystem, normalize_pkg_name(self.ecosystem, self.name))


def normalize_pkg_name(ecosystem: str, name: str) -> str:
    """Normalize package name according to ecosystem casing/separator rules."""
    eco = ecosystem.lower()
    cleaned = name.strip()
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", cleaned).lower()
    if eco == "npm":
        return cleaned.lower()
    if eco == "cargo":
        return cleaned.replace("_", "-").lower()
    return cleaned.lower()


def parse_purl(purl: str) -> tuple[str, str, str | None]:
    """Parse minimal ecosystem, full scoped name, and version from a Package URL."""
    if not purl.startswith("pkg:"):
        return ("unknown", purl, None)
    body = purl[4:]
    body_no_qual = body.split("?", 1)[0].split("#", 1)[0]
    if "@" in body_no_qual:
        path_part, raw_version = body_no_qual.rsplit("@", 1)
        version: str | None = urllib.parse.unquote(raw_version)
    else:
        path_part, version = body_no_qual, None
    parts = [urllib.parse.unquote(seg) for seg in path_part.split("/") if seg]
    if not parts:
        return ("unknown", purl, version)
    ecosystem = parts[0].lower()
    name = "/".join(parts[1:]) if len(parts) > 1 else parts[0]
    return (ecosystem, name, version)


def classify_semver_lag(installed_version: str | None, latest_version: str | None) -> dict[str, Any]:
    """Compute SemVer major lag or explicitly classify CalVer/epochs as 'unknown'."""
    if not installed_version or not latest_version:
        return {"status": "unknown", "reason": "missing_version", "major_behind": None, "outdated": None}

    if "!" in installed_version or "!" in latest_version:
        return {"status": "unknown", "reason": "epoch_version", "major_behind": None, "outdated": None}

    m_cur = SEMVER_RE.match(installed_version.strip())
    m_lat = SEMVER_RE.match(latest_version.strip())
    if not m_cur or not m_lat:
        return {"status": "unknown", "reason": "non_semver_or_calver", "major_behind": None, "outdated": None}

    cur_tuple = (int(m_cur.group(1)), int(m_cur.group(2)), int(m_cur.group(3)))
    lat_tuple = (int(m_lat.group(1)), int(m_lat.group(2)), int(m_lat.group(3)))

    # Reject obvious CalVer-like 4-digit year major numbers (e.g., 2024.11.0).
    if cur_tuple[0] >= 1990 or lat_tuple[0] >= 1990:
        return {"status": "unknown", "reason": "calver_year_major", "major_behind": None, "outdated": None}

    major_behind = max(0, lat_tuple[0] - cur_tuple[0])
    outdated = lat_tuple > cur_tuple
    return {"status": "ok", "reason": None, "major_behind": major_behind, "outdated": outdated}


def classify_provenance(
    *,
    signed_releases_score: float | int | None,
    attestations: list[str] | None,
    lookup_status: str = "ok",
) -> str:
    """Reconcile registry Sigstore/SLSA attestations with Scorecard Signed-Releases (#105)."""
    if lookup_status != "ok":
        return "unknown"
    if attestations:
        return "verified_provenance"
    if signed_releases_score is not None and signed_releases_score >= 5:
        return "verified_provenance"
    return "unverified_or_repo_only"


def parse_lockfile(path: Path | str) -> list[LockfilePackage]:
    """Parse package-lock.json, requirements.txt, or Cargo.lock into runtime/dev entries."""
    lock_path = Path(path)
    name = lock_path.name.lower()
    raw = lock_path.read_text(encoding="utf-8")

    if name == "package-lock.json" or lock_path.suffix.lower() == ".json":
        return _parse_package_lock(json.loads(raw))
    if name == "cargo.lock":
        return _parse_cargo_lock(raw)
    return _parse_requirements_txt(raw)


def _parse_package_lock(data: dict[str, Any]) -> list[LockfilePackage]:
    out: dict[tuple[str, str], LockfilePackage] = {}
    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            pkg_name = meta.get("name")
            if not pkg_name:
                if "node_modules/" in pkg_path:
                    pkg_name = pkg_path.split("node_modules/")[-1]
                else:
                    pkg_name = pkg_path
            version = meta.get("version")
            is_dev = bool(meta.get("dev") or meta.get("devOptional"))
            rec = LockfilePackage(ecosystem="npm", name=str(pkg_name), version=version, is_dev=is_dev)
            existing = out.get(rec.key)
            if existing is None or (existing.is_dev and not rec.is_dev):
                out[rec.key] = rec
        return list(out.values())

    deps = data.get("dependencies", {})
    if isinstance(deps, dict):
        for pkg_name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            rec = LockfilePackage(
                ecosystem="npm",
                name=str(pkg_name),
                version=meta.get("version"),
                is_dev=bool(meta.get("dev")),
            )
            out[rec.key] = rec
    return list(out.values())


def _parse_requirements_txt(text: str) -> list[LockfilePackage]:
    out: list[LockfilePackage] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        match = REQ_LINE_RE.match(line)
        if not match:
            continue
        out.append(LockfilePackage(ecosystem="pypi", name=match.group(1), version=match.group(2), is_dev=False))
    return out


def _parse_cargo_lock(text: str) -> list[LockfilePackage]:
    parsed = tomllib.loads(text)
    out: list[LockfilePackage] = []
    for pkg in parsed.get("package", []):
        if not isinstance(pkg, dict) or "name" not in pkg:
            continue
        out.append(LockfilePackage(ecosystem="cargo", name=str(pkg["name"]), version=pkg.get("version"), is_dev=False))
    return out


def _is_dev_component(raw_comp: dict[str, Any]) -> bool:
    scope = str(raw_comp.get("scope", "required")).lower()
    if scope in ("excluded",):
        return True
    for prop in raw_comp.get("properties", []) or []:
        if not isinstance(prop, dict):
            continue
        pname = str(prop.get("name", "")).lower()
        pval = str(prop.get("value", "")).lower()
        if pname in ("cdx:npm:package:development", "cdx:cargo:package:dev") and pval == "true":
            return True
    return False


def parse_cyclonedx(cdx_data: dict[str, Any]) -> dict[str, Any]:
    """Two-pass order-independent CycloneDX parser with disconnected-branch quarantine."""
    root_meta = (cdx_data.get("metadata") or {}).get("component") or {}
    root_ref = root_meta.get("bom-ref") or root_meta.get("purl") or root_meta.get("name")

    by_ref: dict[str, SbomComponent] = {}

    def register(raw_comp: dict[str, Any]) -> SbomComponent | None:
        purl = str(raw_comp.get("purl") or "")
        bom_ref = str(raw_comp.get("bom-ref") or purl or raw_comp.get("name") or "")
        if not bom_ref:
            return None
        eco, pname, pver = parse_purl(purl) if purl else ("unknown", str(raw_comp.get("name") or bom_ref), raw_comp.get("version"))
        if eco == "unknown" and raw_comp.get("name"):
            pname = str(raw_comp["name"])
            pver = raw_comp.get("version")
        comp = SbomComponent(
            bom_ref=bom_ref,
            ecosystem=eco,
            name=pname,
            version=pver or raw_comp.get("version"),
            purl=purl or f"pkg:{eco}/{pname}" + (f"@{pver}" if pver else ""),
            scope=str(raw_comp.get("scope", "required")),
            is_dev=_is_dev_component(raw_comp),
        )
        by_ref[bom_ref] = comp
        return comp

    if root_meta:
        register(root_meta)

    for raw_comp in cdx_data.get("components", []) or []:
        if isinstance(raw_comp, dict):
            register(raw_comp)

    adjacency: dict[str, list[str]] = {}
    for dep_entry in sorted(cdx_data.get("dependencies", []) or [], key=lambda d: str(d.get("ref", ""))):
        if not isinstance(dep_entry, dict):
            continue
        parent = str(dep_entry.get("ref") or "")
        children = sorted(str(c) for c in (dep_entry.get("dependsOn") or []) if c)
        if parent:
            adjacency.setdefault(parent, []).extend(children)

    depths: dict[str, int] = {}
    if root_ref:
        queue: deque[tuple[str, int]] = deque([(str(root_ref), 0)])
        depths[str(root_ref)] = 0
        while queue:
            cur_ref, dist = queue.popleft()
            for child in adjacency.get(cur_ref, []):
                if child not in depths:
                    depths[child] = dist + 1
                    queue.append((child, dist + 1))

    reachable: list[SbomComponent] = []
    disconnected: list[SbomComponent] = []
    for ref, comp in by_ref.items():
        if ref == root_ref:
            continue
        depth = depths.get(ref)
        if depth is None:
            disconnected.append(comp)
        else:
            reachable.append(
                SbomComponent(
                    bom_ref=comp.bom_ref,
                    ecosystem=comp.ecosystem,
                    name=comp.name,
                    version=comp.version,
                    purl=comp.purl,
                    scope=comp.scope,
                    is_dev=comp.is_dev,
                    depth=depth,
                )
            )

    reachable.sort(key=lambda c: (c.depth or 999, c.ecosystem, c.name, c.version or ""))
    disconnected.sort(key=lambda c: (c.ecosystem, c.name, c.version or ""))
    return {
        "root_ref": root_ref,
        "reachable": reachable,
        "disconnected": disconnected,
    }


def _scorecard_age_days(date_str: str | None, *, now_dt: datetime) -> int | None:
    if not date_str:
        return None
    try:
        cleaned = date_str.strip()
        if len(cleaned) == 10:
            parsed = datetime.strptime(cleaned, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        else:
            parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        return max(0, (now_dt - parsed).days)
    except ValueError:
        return None


def _summarize_tier(records: list[dict[str, Any]], *, threshold: float) -> dict[str, Any]:
    total = len(records)
    known_weak = 0
    unknown_count = 0
    stale_count = 0
    osv_affected = 0
    archived_count = 0
    attested_with_low_signed_releases = 0

    for rec in records:
        status = rec["depsdev_status"]
        score = rec["scorecard_score"]
        if rec["scorecard_stale"]:
            stale_count += 1
        if rec["osv_vuln_count"] > 0:
            osv_affected += 1
        if rec["archived"]:
            archived_count += 1
        if rec["provenance_status"] == "verified_provenance" and (
            rec["signed_releases_score"] is None or rec["signed_releases_score"] < 5
        ):
            attested_with_low_signed_releases += 1

        if status != "ok" or score is None or rec["scorecard_stale"]:
            unknown_count += 1
        elif score < threshold:
            known_weak += 1

    lower_weak = known_weak
    upper_weak = known_weak + unknown_count
    return {
        "count": total,
        "observed_weak": known_weak,
        "unknown_or_stale_scorecard": unknown_count,
        "stale_scorecard_count": stale_count,
        "archived_repos": archived_count,
        "osv_affected": osv_affected,
        "attested_despite_low_signed_releases": attested_with_low_signed_releases,
        "weak_share_bounds": {
            "lower": round(lower_weak / total, 4) if total else 0.0,
            "upper": round(upper_weak / total, 4) if total else 0.0,
            "lower_count": lower_weak,
            "upper_count": upper_weak,
        },
    }


def _live_fetch_metadata(
    components: list[SbomComponent],
    fetcher: SafeFetcher,
) -> dict[str, dict[str, Any]]:
    """Query deps.dev, Scorecard API, and OSV cleanly using SafeFetcher (no GetDependencies)."""
    eco_map = {"npm": "npm", "pypi": "pypi", "cargo": "cargo"}
    metadata: dict[str, dict[str, Any]] = {}

    osv_queries = []
    osv_refs = []
    for comp in components:
        if comp.ecosystem in eco_map and comp.version:
            osv_queries.append(
                {
                    "package": {"ecosystem": {"npm": "npm", "pypi": "PyPI", "cargo": "crates.io"}[comp.ecosystem], "name": comp.name},
                    "version": comp.version,
                }
            )
            osv_refs.append(comp.purl)

    osv_counts: dict[str, int] = {p: 0 for p in osv_refs}
    if osv_queries:
        osv_body = json.dumps({"queries": osv_queries}).encode("utf-8")
        osv_res = fetcher.fetch(
            "https://api.osv.dev/v1/querybatch",
            method="POST",
            headers={"Content-Type": "application/json"},
            body=osv_body,
        )
        if osv_res.status == "ok":
            parsed = osv_res.json()
            for idx, item in enumerate(parsed.get("results", [])):
                if idx < len(osv_refs):
                    osv_counts[osv_refs[idx]] = len(item.get("vulns", []) or [])

    for comp in components:
        sys_name = eco_map.get(comp.ecosystem)
        if not sys_name or not comp.version:
            metadata[comp.purl] = {"depsdev_status": "unmapped"}
            continue
        encoded_pkg = urllib.parse.quote(comp.name, safe="")
        encoded_ver = urllib.parse.quote(comp.version, safe="")
        url = f"https://api.deps.dev/v3/systems/{sys_name}/packages/{encoded_pkg}/versions/{encoded_ver}"
        res = fetcher.fetch(url)
        if res.status != "ok":
            metadata[comp.purl] = {
                "depsdev_status": res.status,
                "osv_vulns": osv_counts.get(comp.purl, 0),
            }
            continue
        data = res.json()
        attestations = [str(p.get("sourceRepository") or p.get("url") or "slsa") for p in (data.get("slsaProvenances") or [])]
        if data.get("attestations"):
            attestations.extend(str(a.get("type") or "attestation") for a in data["attestations"])
        repo_path = None
        for link in data.get("links") or []:
            if link.get("label") == "SOURCE_REPO" and isinstance(link.get("url"), str):
                repo_path = urllib.parse.urlparse(link["url"])
                break

        sc_score: float | None = None
        sc_date: str | None = None
        signed_score: float | None = None
        if repo_path and repo_path.netloc and repo_path.path:
            project_id = f"{repo_path.netloc}/{repo_path.path.strip('/').removesuffix('.git')}"
            sc_url = f"https://api.securityscorecards.dev/projects/{project_id}"
            sc_res = fetcher.fetch(sc_url)
            if sc_res.status == "ok":
                sc_json = sc_res.json()
                sc_score = sc_json.get("score")
                sc_date = sc_json.get("date")
                for chk in sc_json.get("checks") or []:
                    if chk.get("name") == "Signed-Releases":
                        signed_score = chk.get("score")
                        break

        metadata[comp.purl] = {
            "depsdev_status": "ok",
            "scorecard_score": sc_score,
            "scorecard_date": sc_date,
            "signed_releases_score": signed_score,
            "attestations": attestations,
            "osv_vulns": osv_counts.get(comp.purl, 0),
            "archived": False,
        }

    return metadata


def audit_bom(
    cdx_data: dict[str, Any],
    *,
    lockfile_packages: list[LockfilePackage] | None = None,
    metadata_by_purl: dict[str, dict[str, Any]] | None = None,
    fetcher: SafeFetcher | None = None,
    score_threshold: float = 5.0,
    stale_days: int = 90,
    include_dev: bool = False,
    now_dt: datetime | None = None,
) -> dict[str, Any]:
    """Audit SBOM graph completeness, provenance, lag, staleness, and risk bounds."""
    ref_now = now_dt or datetime.now(timezone.utc)
    graph = parse_cyclonedx(cdx_data)
    reachable_all: list[SbomComponent] = graph["reachable"]
    disconnected_all: list[SbomComponent] = graph["disconnected"]

    reachable_runtime = [c for c in reachable_all if include_dev or not c.is_dev]
    sbom_keys = {c.key for c in reachable_all}

    missing_from_sbom: list[dict[str, Any]] = []
    if lockfile_packages is not None:
        runtime_lock = [p for p in lockfile_packages if include_dev or not p.is_dev]
        for pkg in runtime_lock:
            if pkg.key not in sbom_keys:
                missing_from_sbom.append(asdict(pkg))

    resolved_meta: dict[str, dict[str, Any]] = dict(metadata_by_purl or {})
    if fetcher is not None and not resolved_meta:
        resolved_meta = _live_fetch_metadata(reachable_runtime, fetcher)

    component_reports: list[dict[str, Any]] = []
    unmapped_count = 0
    transient_error_count = 0

    for comp in reachable_runtime:
        meta = resolved_meta.get(comp.purl, {"depsdev_status": "unmapped"})
        status = str(meta.get("depsdev_status", "unmapped"))
        if status in ("unmapped", "not_found"):
            unmapped_count += 1
        elif status == "transient_error":
            transient_error_count += 1

        sc_date = meta.get("scorecard_date")
        age_days = _scorecard_age_days(sc_date, now_dt=ref_now)
        is_stale = age_days is not None and age_days > stale_days
        signed_rel = meta.get("signed_releases_score")
        attestations = list(meta.get("attestations") or [])
        prov_status = classify_provenance(
            signed_releases_score=signed_rel,
            attestations=attestations,
            lookup_status=status,
        )
        lag = classify_semver_lag(comp.version, meta.get("latest_version"))
        component_reports.append(
            {
                "purl": comp.purl,
                "ecosystem": comp.ecosystem,
                "name": comp.name,
                "version": comp.version,
                "depth": comp.depth,
                "tier": "direct" if comp.depth == 1 else "transitive",
                "depsdev_status": status,
                "scorecard_score": meta.get("scorecard_score"),
                "scorecard_date": sc_date,
                "scorecard_age_days": age_days,
                "scorecard_stale": is_stale,
                "signed_releases_score": signed_rel,
                "attestations": attestations,
                "provenance_status": prov_status,
                "archived": bool(meta.get("archived", False)),
                "osv_vuln_count": int(meta.get("osv_vulns", 0)),
                "version_lag": lag,
            }
        )

    direct_records = [r for r in component_reports if r["tier"] == "direct"]
    transitive_records = [r for r in component_reports if r["tier"] == "transitive"]

    return {
        "root_ref": graph["root_ref"],
        "score_threshold": score_threshold,
        "stale_days_limit": stale_days,
        "completeness": {
            "lockfile_runtime_declared": len([p for p in (lockfile_packages or []) if include_dev or not p.is_dev])
            if lockfile_packages is not None
            else None,
            "sbom_reachable_runtime": len(reachable_runtime),
            "sbom_reachable_dev_excluded": len(reachable_all) - len(reachable_runtime),
            "missing_from_sbom_count": len(missing_from_sbom),
            "missing_from_sbom": missing_from_sbom,
            "disconnected_quarantined_count": len(disconnected_all),
            "disconnected_quarantined": [c.purl for c in disconnected_all],
            "unmapped_or_404_count": unmapped_count,
            "transient_error_count": transient_error_count,
        },
        "summary": {
            "overall": _summarize_tier(component_reports, threshold=score_threshold),
            "direct": _summarize_tier(direct_records, threshold=score_threshold),
            "transitive": _summarize_tier(transitive_records, threshold=score_threshold),
        },
        "components": component_reports,
    }
