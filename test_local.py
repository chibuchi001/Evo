"""
test_local.py — Offline test suite for risk_core.

No CROO account, no USDC needed. Validates:
  - License classification logic
  - Risk score computation
  - Error handling (invalid repo, missing fields)
  - Live scan against a real public repo (requires internet)

Run:
  python test_local.py                    # scans psf/requests by default
  python test_local.py expressjs/express  # scan a different repo
"""

from __future__ import annotations

import json
import sys

from risk_core import (
    _classify_license,
    _compute_risk_score,
    scan,
)

_PASS = 0
_FAIL = 0


def check(label: str, condition: bool) -> None:
    global _PASS, _FAIL
    status = "PASS" if condition else "FAIL"
    print(f"  [{status}] {label}")
    if condition:
        _PASS += 1
    else:
        _FAIL += 1


# ── Unit tests ────────────────────────────────────────────────────────────────

def test_license_classification() -> None:
    print("\n── License classification ──")
    check("MIT → safe",          _classify_license("MIT") == "safe")
    check("Apache-2.0 → safe",   _classify_license("Apache-2.0") == "safe")
    check("BSD-3-Clause → safe", _classify_license("BSD-3-Clause") == "safe")
    check("ISC → safe",          _classify_license("ISC") == "safe")
    check("GPL-3.0 → copyleft",  _classify_license("GPL-3.0") == "copyleft")
    check("AGPL-3.0 → copyleft", _classify_license("AGPL-3.0") == "copyleft")
    check("LGPL-2.1 → copyleft", _classify_license("LGPL-2.1") == "copyleft")
    check("SSPL-1.0 → commercial_restricted",
          _classify_license("SSPL-1.0") == "commercial_restricted")
    check("None → unknown",      _classify_license(None) == "unknown")
    check("'' → unknown",        _classify_license("") == "unknown")


def test_risk_scoring() -> None:
    print("\n── Risk scoring ──")
    safe_licenses = [{"classification": "safe"}] * 3

    score, level = _compute_risk_score(safe_licenses, [])
    check("No vulns + safe licenses → score 0",  score == 0)
    check("No vulns + safe licenses → low",       level == "low")

    one_critical = [{"severity": "CRITICAL"}]
    score, level = _compute_risk_score([], one_critical)
    check("1 CRITICAL vuln → score 40",   score == 40)
    check("1 CRITICAL vuln → medium",     level == "medium")

    one_high = [{"severity": "HIGH"}]
    score, level = _compute_risk_score([], one_high)
    check("1 HIGH vuln → score 20",   score == 20)
    check("1 HIGH vuln → medium",     level == "medium")

    many_critical = [{"severity": "CRITICAL"}] * 3
    score, level = _compute_risk_score([], many_critical)
    check("3 CRITICAL vulns → score capped at 100", score == 100)
    check("3 CRITICAL vulns → critical level",       level == "critical")

    copyleft = [{"classification": "copyleft"}] * 3
    score, level = _compute_risk_score(copyleft, [])
    check("3 copyleft licenses → score 30", score == 30)
    check("3 copyleft licenses → medium",   level == "medium")

    mixed = [{"classification": "commercial_restricted"}]
    score, level = _compute_risk_score(mixed, [{"severity": "HIGH"}])
    check("1 commercial_restricted + 1 HIGH → score 50", score == 50)
    check("1 commercial_restricted + 1 HIGH → high",     level == "high")


def test_error_handling() -> None:
    print("\n── Error handling ──")

    result = scan({})
    check("Missing 'repo' → error=missing_field", result.get("error") == "missing_field")

    result = scan({"repo": ""})
    check("Empty 'repo' → error=missing_field", result.get("error") == "missing_field")

    result = scan({"repo": "this-owner-xyz-404/no-such-repo-abc"})
    check("Non-existent repo → error returned", "error" in result)


def test_live_scan(repo: str) -> None:
    print(f"\n── Live scan: {repo} ──")
    result = scan({"repo": repo, "manifest": "auto"})

    if "error" in result:
        print(f"  [WARN] Scan returned an error: {result}")
        check("No scan error", False)
        return

    print(json.dumps(result, indent=2))
    check("Has 'repo'",            result.get("repo") == repo)
    check("Has 'risk_score'",      isinstance(result.get("risk_score"), int))
    check("Has 'risk_level'",      result.get("risk_level") in ("low", "medium", "high", "critical"))
    check("Has 'licenses' list",   isinstance(result.get("licenses"),        list))
    check("Has 'vulnerabilities'", isinstance(result.get("vulnerabilities"), list))
    check("Has 'summary'",         isinstance(result.get("summary"),         str))
    check("'total_packages' > 0",  (result.get("total_packages") or 0) > 0)
    check("risk_score in [0,100]",
          0 <= result.get("risk_score", -1) <= 100)
    for lic in result.get("licenses", []):
        check(
            f"  license classification valid ({lic['package']})",
            lic.get("classification") in ("safe", "copyleft", "commercial_restricted", "unknown"),
        )
    for vuln in result.get("vulnerabilities", []):
        check(
            f"  vuln severity valid ({vuln['vuln_id']})",
            vuln.get("severity") in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"),
        )


# ── Runner ────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    repo = sys.argv[1] if len(sys.argv) > 1 else "psf/requests"

    test_license_classification()
    test_risk_scoring()
    test_error_handling()
    test_live_scan(repo)

    print(f"\n{'─' * 40}")
    print(f"Results: {_PASS} passed, {_FAIL} failed.")
    if _FAIL:
        sys.exit(1)
    else:
        print("All tests passed.")
