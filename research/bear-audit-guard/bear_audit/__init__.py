# SPDX-License-Identifier: Apache-2.0
"""BEAR Audit Guard: Fail-closed fetching, cache anti-poisoning, and graph auditing."""

from .fetch_guard import (
    FetchGuardError,
    FetchResult,
    ResponseCache,
    ResponseTooLargeError,
    RetryExhaustedError,
    SafeFetcher,
    UnsafeUrlError,
    is_blocked_ip,
    validate_url,
)
from .graph_audit import (
    audit_bom,
    classify_provenance,
    classify_semver_lag,
    parse_cyclonedx,
    parse_lockfile,
)

__all__ = [
    "FetchGuardError",
    "FetchResult",
    "ResponseCache",
    "ResponseTooLargeError",
    "RetryExhaustedError",
    "SafeFetcher",
    "UnsafeUrlError",
    "audit_bom",
    "classify_provenance",
    "classify_semver_lag",
    "is_blocked_ip",
    "parse_cyclonedx",
    "parse_lockfile",
    "validate_url",
]
