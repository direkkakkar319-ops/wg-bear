# SPDX-License-Identifier: Apache-2.0
"""CLI entry point for BEAR Audit Guard."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Sequence

from .fetch_guard import ResponseCache, SafeFetcher
from .graph_audit import audit_bom, parse_lockfile


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bear-audit",
        description="Audit CycloneDX SBOMs and lockfiles with fail-closed HTTP fetching and [lower, upper] uncertainty bounds.",
    )
    parser.add_argument("--cdx", required=True, help="Path to CycloneDX JSON SBOM file.")
    parser.add_argument("--lockfile", help="Optional lockfile (package-lock.json, requirements.txt, Cargo.lock).")
    parser.add_argument("--metadata", help="Optional offline metadata JSON keyed by purl.")
    parser.add_argument("--mode", choices=("offline", "live"), default="offline", help="Metadata source mode.")
    parser.add_argument("--cache-dir", default=".bear_cache", help="Directory for anti-poisoning HTTP cache.")
    parser.add_argument("--ttl-seconds", type=int, default=86400, help="Cache freshness TTL in seconds.")
    parser.add_argument("--stale-days", type=int, default=90, help="Scorecard age threshold in days.")
    parser.add_argument("--score-threshold", type=float, default=5.0, help="OpenSSF Scorecard weak threshold.")
    parser.add_argument("--include-dev", action="store_true", help="Include devDependencies / excluded components.")
    parser.add_argument("--now", help="Optional ISO-8601 UTC timestamp override for reproducible staleness checks.")
    parser.add_argument("--json", action="store_true", help="Emit full structured JSON report.")
    return parser


def _format_summary(report: dict) -> str:
    comp = report["completeness"]
    overall = report["summary"]["overall"]
    direct = report["summary"]["direct"]
    trans = report["summary"]["transitive"]
    bounds = overall["weak_share_bounds"]
    d_bounds = direct["weak_share_bounds"]
    t_bounds = trans["weak_share_bounds"]

    lines = [
        f"Root component: {report['root_ref']}",
        (
            "Completeness: "
            f"lockfile_runtime={comp['lockfile_runtime_declared']} | "
            f"sbom_reachable={comp['sbom_reachable_runtime']} | "
            f"missing_from_sbom={comp['missing_from_sbom_count']} | "
            f"disconnected_quarantined={comp['disconnected_quarantined_count']} | "
            f"unmapped_404={comp['unmapped_or_404_count']} | "
            f"transient_errors={comp['transient_error_count']}"
        ),
        (
            f"Overall (<{report['score_threshold']:.1f} Scorecard): "
            f"observed_weak={overall['observed_weak']}/{overall['count']} | "
            f"unknown_or_stale={overall['unknown_or_stale_scorecard']} | "
            f"bounds=[{bounds['lower']:.2%}, {bounds['upper']:.2%}]"
        ),
        (
            f"  Direct (depth=1):     weak={direct['observed_weak']}/{direct['count']} | "
            f"bounds=[{d_bounds['lower']:.2%}, {d_bounds['upper']:.2%}]"
        ),
        (
            f"  Transitive (depth>=2): weak={trans['observed_weak']}/{trans['count']} | "
            f"bounds=[{t_bounds['lower']:.2%}, {t_bounds['upper']:.2%}]"
        ),
        (
            "Integrity flags: "
            f"stale_scorecard={overall['stale_scorecard_count']} | "
            f"archived_repos={overall['archived_repos']} | "
            f"osv_affected={overall['osv_affected']} | "
            f"attested_despite_low_signed_releases={overall['attested_despite_low_signed_releases']}"
        ),
    ]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    cdx_data = json.loads(Path(args.cdx).read_text(encoding="utf-8"))
    lock_pkgs = parse_lockfile(args.lockfile) if args.lockfile else None
    meta_by_purl = json.loads(Path(args.metadata).read_text(encoding="utf-8")) if args.metadata else None

    fetcher = None
    if args.mode == "live":
        cache = ResponseCache(args.cache_dir, ttl_seconds=args.ttl_seconds, allow_cached_errors=False)
        fetcher = SafeFetcher(cache=cache)

    now_dt = None
    if args.now:
        now_dt = datetime.fromisoformat(args.now.replace("Z", "+00:00"))
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)

    report = audit_bom(
        cdx_data,
        lockfile_packages=lock_pkgs,
        metadata_by_purl=meta_by_purl,
        fetcher=fetcher,
        score_threshold=args.score_threshold,
        stale_days=args.stale_days,
        include_dev=args.include_dev,
        now_dt=now_dt,
    )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(_format_summary(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
