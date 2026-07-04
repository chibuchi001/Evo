"""
remediation_core.py — Deterministic remediation advisor engine.

CAP-agnostic: no SDK, no network calls. Takes a scan result dict from
risk_core.scan() and returns structured fix recommendations.

No LLM needed — all advice is derived deterministically from the data:
  - Vulnerability: recommend upgrading to the fixed_in version (from OSV.dev)
  - Copyleft license: flag the issue + suggest known MIT alternatives
  - Commercial-restricted license: hard warning

Entry point:  advise(scan_result) -> dict
"""

from __future__ import annotations

import logging
from typing import Any

log = logging.getLogger("evo.remediation")

# ── Static license alternative table ─────────────────────────────────────────
# Maps packages with problematic licenses to known MIT/Apache alternatives.
# Extend this as needed.

_LICENSE_ALTERNATIVES: dict[str, list[str]] = {
    # MPL-2.0 (copyleft)
    "certifi":    ["truststore (MIT) — uses OS trust store, no bundled certs"],
    # GPL packages
    "mysql-python": ["mysqlclient (LGPL-2.1)", "PyMySQL (MIT)", "aiomysql (MIT)"],
    "mysqlclient":  ["PyMySQL (MIT)", "aiomysql (MIT)"],
    "pycurl":       ["httpx (BSD)", "requests (Apache-2.0)"],
    "chardet":      ["charset-normalizer (MIT) — drop-in replacement"],
    # LGPL
    "pymysql":      ["asyncpg (Apache-2.0) — if switching to Postgres"],
    "cffi":         ["Use ctypes (stdlib) for simple C bindings"],
    # GPL npm packages
    "node-forge":   ["@peculiar/webcrypto (MIT)", "forge (MIT fork)"],
    "tls":          ["Built-in Node.js 'tls' module (no package needed)"],
}

_GENERIC_COPYLEFT_MSG = (
    "This package uses a copyleft license which may require you to open-source "
    "your application. Consider a MIT/Apache-licensed alternative or verify "
    "your use-case is compliant."
)
_GENERIC_RESTRICTED_MSG = (
    "This license restricts commercial use. Review the terms carefully before "
    "shipping in a commercial product. Consider an alternative or a commercial license."
)


# ── Severity ordering ─────────────────────────────────────────────────────────

_SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


def _priority_from_severity(severity: str) -> str:
    return severity if severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "LOW"


# ── Upgrade recommendations ───────────────────────────────────────────────────

def _build_upgrades(vulnerabilities: list[dict]) -> list[dict]:
    """
    For each vulnerable package, recommend the highest fixed_in version across
    all its CVEs. Groups by package so the buyer gets one actionable line per package.
    """
    # Collect: package -> {fixed_in versions, vuln_ids, worst severity}
    pkg_data: dict[str, dict[str, Any]] = {}
    for vuln in vulnerabilities:
        pkg = vuln["package"]
        if pkg not in pkg_data:
            pkg_data[pkg] = {
                "current_version": vuln["version"],
                "fixed_versions":  set(),
                "vuln_ids":        [],
                "worst_severity":  "UNKNOWN",
            }
        if vuln.get("fixed_in"):
            pkg_data[pkg]["fixed_versions"].add(vuln["fixed_in"])
        pkg_data[pkg]["vuln_ids"].append(vuln["vuln_id"])
        if _SEV_ORDER.get(vuln["severity"], 0) > _SEV_ORDER.get(pkg_data[pkg]["worst_severity"], 0):
            pkg_data[pkg]["worst_severity"] = vuln["severity"]

    upgrades: list[dict] = []
    for pkg, data in pkg_data.items():
        # Pick the highest fixed_in version (simple lexicographic; good enough for semver)
        fixed_versions = sorted(data["fixed_versions"])
        recommended    = fixed_versions[-1] if fixed_versions else None
        upgrades.append({
            "package":             pkg,
            "current_version":     data["current_version"],
            "recommended_version": recommended or "check project releases",
            "fix_available":       bool(fixed_versions),
            "vulns_fixed":         data["vuln_ids"],
            "vuln_count":          len(data["vuln_ids"]),
            "priority":            _priority_from_severity(data["worst_severity"]),
        })

    # Sort: fix_available first, then by priority desc
    upgrades.sort(key=lambda u: (
        not u["fix_available"],
        -_SEV_ORDER.get(u["priority"], 0),
    ))
    return upgrades


# ── License remediation ───────────────────────────────────────────────────────

def _build_license_advice(licenses: list[dict]) -> list[dict]:
    """
    Return one advisory per package with a non-safe license classification.
    """
    advice: list[dict] = []
    for lic in licenses:
        classification = lic.get("classification", "safe")
        if classification == "safe" or classification == "unknown":
            continue

        pkg         = lic["package"]
        license_str = lic["license"]
        alternatives = _LICENSE_ALTERNATIVES.get(pkg.lower(), [])

        if classification == "copyleft":
            message = _GENERIC_COPYLEFT_MSG
            severity = "MEDIUM"
        else:  # commercial_restricted
            message  = _GENERIC_RESTRICTED_MSG
            severity = "HIGH"

        advice.append({
            "package":        pkg,
            "license":        license_str,
            "classification": classification,
            "issue":          message,
            "alternatives":   alternatives,
            "severity":       severity,
        })

    return advice


# ── Summary builder ───────────────────────────────────────────────────────────

def _build_summary(upgrades: list[dict], license_advice: list[dict]) -> str:
    if not upgrades and not license_advice:
        return "No remediation needed. All packages are clean."

    urgent   = sum(1 for u in upgrades      if u["priority"] in ("CRITICAL", "HIGH"))
    fixable  = sum(1 for u in upgrades      if u["fix_available"])
    total_u  = len(upgrades)
    lic_high = sum(1 for l in license_advice if l["severity"] == "HIGH")
    lic_med  = sum(1 for l in license_advice if l["severity"] == "MEDIUM")

    parts: list[str] = []
    if urgent:
        parts.append(f"{urgent} package(s) have CRITICAL/HIGH vulnerabilities — upgrade immediately.")
    elif total_u:
        parts.append(f"{total_u} package(s) have known vulnerabilities.")
    if fixable:
        parts.append(f"{fixable} have a confirmed fix version available.")
    else:
        parts.append("No pinned fix versions found — check each package's latest release.")
    if lic_high:
        parts.append(f"{lic_high} license(s) may restrict commercial use.")
    if lic_med:
        parts.append(f"{lic_med} copyleft license(s) detected — review before shipping.")
    return " ".join(parts)


# ── Main entry point ──────────────────────────────────────────────────────────

def advise(scan_result: dict) -> dict:
    """
    Takes the output of risk_core.scan() and returns remediation advice.

    Input: the full scan_result dict (or a dict with 'scan' key wrapping it).
    Output:
      {
        "repo":            str,
        "risk_level":      str,
        "upgrades":        [...],
        "license_advice":  [...],
        "summary":         str,
      }
    """
    # Support both direct scan dict and {"scan": <scan_dict>} envelope
    if "scan" in scan_result and isinstance(scan_result["scan"], dict):
        scan_result = scan_result["scan"]

    if "error" in scan_result:
        return {
            "error":   "scan_error",
            "message": f"Cannot advise on a failed scan: {scan_result.get('message', '')}",
        }

    repo          = scan_result.get("repo", "unknown")
    vulnerabilities = scan_result.get("vulnerabilities", [])
    licenses        = scan_result.get("licenses", [])

    upgrades      = _build_upgrades(vulnerabilities)
    license_advice = _build_license_advice(licenses)
    summary        = _build_summary(upgrades, license_advice)

    return {
        "repo":           repo,
        "risk_level":     scan_result.get("risk_level", "unknown"),
        "upgrades":       upgrades,
        "license_advice": license_advice,
        "summary":        summary,
    }
