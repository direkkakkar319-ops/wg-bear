# BEAR Audit Guard (PoC)

A zero-dependency, Python 3.11+ standard-library proof of concept addressing transport, caching, graph completeness, provenance reconciliation, and uncertainty-bound blind spots identified across active OpenSSF WG-BEAR research pilots (`PR #40`, `PR #76`, `PR #87`, `PR #114`) and open issues.

## Issues Addressed

| Blind Spot / Issue | What Fails Silently Today | How `bear-audit-guard` Fixes It |
| :--- | :--- | :--- |
| **HTTP SSRF, Redirects & Caching** (`#71`, PR `#87`, PR `#114`) | Bare `urlopen()` calls lack IP pinning, strip nothing on cross-origin redirects, read unbounded bodies, collapse `404`/`429`/`5xx` into `None`, or persist transient failures on disk (`allow_cached_errors=True`). | `SafeFetcher` (`bear_audit/fetch_guard.py`) pins DNS-validated public IPs into `http.client` connections with TLS SNI, blocks non-public/metadata IPs (`127.0.0.1`, `169.254.169.254`, IPv4-mapped IPv6), blocks HTTPS downgrades, strips `Authorization`/`Cookie` cross-origin, enforces `max_bytes + 1` streaming caps, honors `Retry-After`, and isolates transient errors from `ResponseCache`. |
| **Lockfile vs. SBOM Drops** (`#115`, `deps.dev` Dec 2026 graph sunset) | Silent package parser drops are counted as clean (`0` CVEs), and `deps.dev` `GetDependencies` stopped generating new graphs on Dec 14, 2026. | `parse_lockfile()` cross-checks `package-lock.json` / `requirements.txt` / `Cargo.lock` against CycloneDX reachable runtime nodes and explicitly reports `missing_from_sbom` plus `unmapped_or_404` counts. |
| **Disconnected CycloneDX Branches** (`#116`, `#56`) | Orphan SBOM components create false `UNKNOWN` edges onto reachable subtrees and change output under entry reordering. | `parse_cyclonedx()` executes an order-independent two-pass BFS from `metadata.component.bom-ref` and quarantines unreachable components into `disconnected_quarantined`. |
| **Scorecard Staleness & Attestation Blindness** (`#94`, `#105`, `#108`) | Stale `deps.dev` Scorecards (~111 days old) look fresh; attested npm/PyPI versions with `Signed-Releases: -1` look unverified; archived repos and `devDependencies` skew runtime denominators. | Preserves immutable `collected_at` cache timestamps (`ttl_seconds`), computes `scorecard_age_days` (`> 90` flagged `stale`), promotes registry SLSA/Sigstore `attestations` in `classify_provenance()`, separates `archived_repos`, and filters `devDependencies` by default. |
| **Version-Lag CalVer & Uncertainty Bounds** (`#86`, `#60`) | CalVer/epochs miscompute major version lag; missing/stale Scorecards collapse to opaque zero or null imputation. | `classify_semver_lag()` labels CalVer/epochs `"unknown"`, and `audit_bom()` reports deterministic `[lower, upper]` `weak_share_bounds` split across `Direct (depth=1)` and `Transitive (depth>=2)`. |

## Quick Start (Offline Fixtures)

```bash
cd research/bear-audit-guard
python -m unittest discover -s tests -v

python -m bear_audit.cli \
  --cdx fixtures/sample_app.cdx.json \
  --lockfile fixtures/sample_package_lock.json \
  --metadata fixtures/sample_metadata.json \
  --now 2026-12-18T00:00:00Z
```

Pass `--mode live` (omitting `--metadata`) to query `api.deps.dev`, `api.securityscorecards.dev`, and `api.osv.dev` through `SafeFetcher` without relying on the deprecated `GetDependencies` graph RPC.
