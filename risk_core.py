"""
risk_core.py — Evo: pure dependency risk analysis engine.

CAP-agnostic: no CROO SDK, no WebSocket, no side effects beyond HTTP calls
to GitHub, PyPI/npm, and OSV.dev. All real work happens here.

Entry point:  scan(requirements, github_token=None) -> dict
Input:
  {
    "repo":     "owner/repo"          (required)
    "manifest": "auto"                (optional: auto | requirements.txt |
                                       pyproject.toml | Pipfile | package.json)
  }
Output:
  {
    "repo":             str,
    "ecosystem":        "pypi" | "npm",
    "total_packages":   int,
    "risk_score":       int (0-100),
    "risk_level":       "low" | "medium" | "high" | "critical",
    "summary":          str,
    "licenses":         [ { package, version, license, classification,
                            commercial_safe } ],
    "vulnerabilities":  [ { package, version, vuln_id, summary, severity,
                            fixed_in, url } ],
  }
"""

from __future__ import annotations

import base64
import json
import logging
import re
from typing import Any

import requests

log = logging.getLogger("evo.core")

GITHUB_API    = "https://api.github.com"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
PYPI_URL      = "https://pypi.org/pypi/{package}/json"
NPM_URL       = "https://registry.npmjs.org/{package}/latest"

# ── License classification sets ───────────────────────────────────────────────

SAFE_LICENSES = {
    "mit", "apache-2.0", "apache 2.0", "bsd-2-clause", "bsd-3-clause",
    "isc", "cc0-1.0", "unlicense", "wtfpl", "0bsd", "zlib", "python-2.0",
    "psf-2.0", "artistic-2.0",
}
COPYLEFT_LICENSES = {
    "gpl-2.0", "gpl-3.0", "gpl2", "gpl3", "lgpl-2.0", "lgpl-2.1",
    "lgpl-3.0", "agpl-3.0", "mpl-2.0", "eupl-1.1", "eupl-1.2",
    "cddl-1.0",
}
COMMERCIAL_RESTRICTED = {
    "cc-by-nc", "cc-by-nc-sa", "proprietary", "commercial", "sspl-1.0",
    "busl-1.1", "elastic-2.0", "server side public license",
}


# ── GitHub manifest fetching ──────────────────────────────────────────────────

def _github_headers(token: str | None) -> dict[str, str]:
    h = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def _fetch_github_file(owner: str, repo: str, path: str, token: str | None) -> str | None:
    url = f"{GITHUB_API}/repos/{owner}/{repo}/contents/{path}"
    try:
        resp = requests.get(url, headers=_github_headers(token), timeout=10)
    except requests.RequestException as e:
        log.warning("GitHub fetch failed for %s: %s", path, e)
        return None
    if resp.status_code != 200:
        return None
    data = resp.json()
    if data.get("encoding") == "base64":
        return base64.b64decode(data["content"]).decode("utf-8", errors="replace")
    return None


_MANIFEST_CANDIDATES = [
    ("requirements.txt",  "pypi"),
    ("pyproject.toml",    "pypi"),
    ("Pipfile",           "pypi"),
    ("package-lock.json", "npm"),   # exact pinned versions — preferred over package.json
    ("package.json",      "npm"),
]


def _auto_detect(owner: str, repo: str, token: str | None) -> tuple[str | None, str, str]:
    """Return (content, manifest_filename, ecosystem)."""
    for filename, ecosystem in _MANIFEST_CANDIDATES:
        content = _fetch_github_file(owner, repo, filename, token)
        if content:
            return content, filename, ecosystem
    return None, "", "unknown"


# ── Manifest parsers ──────────────────────────────────────────────────────────

def _parse_requirements_txt(content: str) -> list[tuple[str, str]]:
    packages: list[tuple[str, str]] = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "-", ".")):
            continue
        # Strip inline comments
        line = line.split("#")[0].strip()
        # Handle extras: package[extra]==version
        m = re.match(r"^([A-Za-z0-9_\-\.]+)(?:\[.*?\])?(?:[=!<>~^]+([^\s;,]+))?", line)
        if m:
            name    = m.group(1).strip()
            version = (m.group(2) or "").strip()
            packages.append((name, version))
    return packages


def _parse_package_json(content: str) -> list[tuple[str, str]]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    packages: list[tuple[str, str]] = []
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        for name, version in data.get(section, {}).items():
            # Strip range specifiers: ^1.0.0 -> 1.0.0
            clean = re.sub(r"^[\^~>=<*]", "", str(version)).strip()
            packages.append((name, clean))
    return packages


def _parse_pyproject_toml(content: str) -> list[tuple[str, str]]:
    """
    Handle two pyproject.toml formats:
      PEP 621 — [project] with  dependencies = ["pkg>=1.0", ...]
      Poetry  — [tool.poetry.dependencies] with  pkg = "^1.0"
    """
    packages: list[tuple[str, str]] = []
    lines = content.splitlines()

    # ── PEP 621: collect the inline/multi-line dependencies array ─────────
    # Find 'dependencies = [' under [project] and harvest the string items.
    in_project = False
    in_dep_array = False
    for line in lines:
        stripped = line.strip()
        if stripped == "[project]":
            in_project = True
            continue
        if stripped.startswith("[") and in_project:
            in_project = False
            in_dep_array = False
        if not in_project:
            continue
        if stripped.startswith("dependencies"):
            in_dep_array = True
        if in_dep_array:
            # Each quoted item is a PEP 508 specifier: "pkg>=1.0"
            for match in re.finditer(r'"([^"]+)"', stripped):
                spec = match.group(1).strip()
                m = re.match(r"^([A-Za-z0-9_\-\.]+)(?:\[.*?\])?(?:[=!<>~^]+([^\s;,\"]+))?", spec)
                if m:
                    name    = m.group(1).strip()
                    version = (m.group(2) or "").strip()
                    if name.lower() != "python":
                        packages.append((name, version))
            if stripped.endswith("]"):
                in_dep_array = False

    if packages:
        return packages

    # ── Poetry: [tool.poetry.dependencies] key = "^version" ──────────────
    in_deps = False
    for line in lines:
        stripped = line.strip()
        if stripped == "[tool.poetry.dependencies]":
            in_deps = True
            continue
        if stripped.startswith("[") and in_deps:
            break
        if not in_deps or not stripped or stripped.startswith("#"):
            continue
        m = re.match(r'^([A-Za-z0-9_\-\.]+)\s*=\s*["\'][\^~>=<]?([0-9][^"\']*)?', stripped)
        if m:
            name = m.group(1).strip()
            if name.lower() == "python":
                continue
            version = (m.group(2) or "").strip()
            packages.append((name, version))

    return packages


def _parse_pipfile(content: str) -> list[tuple[str, str]]:
    packages: list[tuple[str, str]] = []
    in_packages = False
    for line in content.splitlines():
        stripped = line.strip()
        if stripped in ("[packages]", "[dev-packages]"):
            in_packages = True
            continue
        if stripped.startswith("[") and in_packages:
            in_packages = False
        if not in_packages or not stripped or stripped.startswith("#"):
            continue
        m = re.match(r'^([A-Za-z0-9_\-\.]+)\s*=\s*["\']?[\*\^~>=<]?([0-9][^"\']*)?', stripped)
        if m:
            name    = m.group(1).strip()
            version = (m.group(2) or "").strip()
            packages.append((name, version))
    return packages


def _parse_package_lock_json(content: str) -> list[tuple[str, str]]:
    """
    Parse npm package-lock.json (lockfileVersion 1, 2, or 3).
    Returns exact pinned versions — more accurate for CVE matching than package.json ranges.
    """
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []

    packages: list[tuple[str, str]] = []
    lockfile_version = data.get("lockfileVersion", 1)

    if lockfile_version >= 3:
        # v3: flat "packages" dict, keys like "node_modules/express"
        for path, info in data.get("packages", {}).items():
            if not path:  # root package entry
                continue
            # Extract bare package name (handles scoped: @scope/pkg)
            name = path.split("/node_modules/")[-1]
            if not name:
                continue
            version = info.get("version", "")
            if version:
                packages.append((name, version))
    else:
        # v1/v2: nested "dependencies" dict
        for name, info in data.get("dependencies", {}).items():
            version = info.get("version", "")
            if version:
                packages.append((name, version))

    return packages


def _parse_manifest(content: str, filename: str, ecosystem: str) -> list[tuple[str, str]]:
    if ecosystem == "npm":
        if "package-lock" in filename:
            return _parse_package_lock_json(content)
        return _parse_package_json(content)
    if "pyproject" in filename:
        return _parse_pyproject_toml(content)
    if "Pipfile" in filename:
        return _parse_pipfile(content)
    return _parse_requirements_txt(content)


def fetch_packages(
    repo: str,
    manifest: str = "auto",
    github_token: str | None = None,
) -> tuple[list[tuple[str, str]], str]:
    """
    Fetch and parse dependency packages from a public GitHub repo.
    Returns ([(name, version), ...], ecosystem) where ecosystem is 'pypi' or 'npm'.
    """
    parts = repo.strip("/").split("/")
    if len(parts) < 2:
        raise ValueError(f"Invalid repo format {repo!r}. Expected 'owner/repo'.")
    owner, repo_name = parts[0], parts[1]

    if manifest == "auto":
        content, filename, ecosystem = _auto_detect(owner, repo_name, github_token)
        if not content:
            raise ValueError(
                f"No supported manifest found in {repo!r}. "
                "Checked: requirements.txt, pyproject.toml, Pipfile, "
                "package-lock.json, package.json."
            )
    else:
        ecosystem = "npm" if manifest in ("package.json", "package-lock.json") else "pypi"
        content = _fetch_github_file(owner, repo_name, manifest, github_token)
        filename = manifest
        if not content:
            raise ValueError(f"Could not fetch '{manifest}' from {repo!r}.")

    packages = _parse_manifest(content, filename, ecosystem)
    return packages, ecosystem


# ── License checking ──────────────────────────────────────────────────────────

def _normalize_license(raw: str | None) -> str | None:
    if not raw:
        return None
    s = raw.strip()
    if s.upper() in ("UNKNOWN", "N/A", "NONE", "", "OTHER"):
        return None
    return s


def _classify_license(license_str: str | None) -> str:
    if not license_str:
        return "unknown"
    n = license_str.lower().strip()
    if n in SAFE_LICENSES or any(s in n for s in SAFE_LICENSES):
        return "safe"
    if n in COPYLEFT_LICENSES or any(s in n for s in COPYLEFT_LICENSES):
        return "copyleft"
    if n in COMMERCIAL_RESTRICTED or any(s in n for s in COMMERCIAL_RESTRICTED):
        return "commercial_restricted"
    return "unknown"


def check_licenses(packages: list[tuple[str, str]], ecosystem: str) -> list[dict]:
    results: list[dict] = []
    for name, version in packages:
        license_raw: str | None = None
        try:
            if ecosystem == "pypi":
                resp = requests.get(PYPI_URL.format(package=name), timeout=8)
                if resp.status_code == 200:
                    license_raw = resp.json().get("info", {}).get("license")
            else:
                resp = requests.get(NPM_URL.format(package=name), timeout=8)
                if resp.status_code == 200:
                    lic = resp.json().get("license")
                    license_raw = lic.get("type") if isinstance(lic, dict) else lic
        except requests.RequestException as e:
            log.warning("License fetch failed for %s: %s", name, e)

        license_str    = _normalize_license(license_raw)
        classification = _classify_license(license_str)
        results.append({
            "package":         name,
            "version":         version or "unspecified",
            "license":         license_str or "unknown",
            "classification":  classification,
            "commercial_safe": classification in ("safe", "unknown"),
        })
    return results


# ── Vulnerability checking via OSV.dev batch API ──────────────────────────────

def _parse_severity(vuln: dict) -> str:
    """Extract the highest severity level from an OSV vuln entry."""
    for sev in vuln.get("severity", []):
        score_str = sev.get("score", "")
        sev_type  = sev.get("type", "")
        if sev_type == "CVSS_V3" and score_str:
            try:
                # score may be a CVSS vector; take the numeric part before "/"
                numeric = score_str.split("/")[0] if "/" in score_str else score_str
                cvss = float(numeric)
                if cvss >= 9.0:
                    return "CRITICAL"
                if cvss >= 7.0:
                    return "HIGH"
                if cvss >= 4.0:
                    return "MEDIUM"
                return "LOW"
            except ValueError:
                pass
    # Fallback: database_specific.severity
    db_sev = vuln.get("database_specific", {}).get("severity", "")
    if db_sev:
        return db_sev.upper()
    return "UNKNOWN"


def _parse_fixed_in(vuln: dict) -> str | None:
    for affected in vuln.get("affected", []):
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    return event["fixed"]
    return None


def check_vulnerabilities(packages: list[tuple[str, str]], ecosystem: str) -> list[dict]:
    if not packages:
        return []

    osv_ecosystem = "PyPI" if ecosystem == "pypi" else "npm"
    queries: list[dict[str, Any]] = []
    for name, version in packages:
        q: dict[str, Any] = {"package": {"name": name, "ecosystem": osv_ecosystem}}
        if version:
            q["version"] = version
        queries.append(q)

    try:
        resp = requests.post(OSV_BATCH_URL, json={"queries": queries}, timeout=30)
        resp.raise_for_status()
        raw_results = resp.json().get("results", [])
    except requests.RequestException as e:
        log.warning("OSV.dev batch query failed: %s", e)
        return []

    vuln_list: list[dict] = []
    for (name, version), result in zip(packages, raw_results):
        for v in result.get("vulns", []):
            vuln_id  = v.get("id", "")
            severity = _parse_severity(v)
            fixed_in = _parse_fixed_in(v)
            vuln_list.append({
                "package":  name,
                "version":  version or "unspecified",
                "vuln_id":  vuln_id,
                "summary":  (v.get("summary") or "")[:200],
                "severity": severity,
                "fixed_in": fixed_in,
                "url":      f"https://osv.dev/vulnerability/{vuln_id}",
            })

    return vuln_list


# ── Risk scoring ──────────────────────────────────────────────────────────────

_SEVERITY_WEIGHT = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 5, "LOW": 1, "UNKNOWN": 2}
_LICENSE_WEIGHT  = {"copyleft": 10, "commercial_restricted": 30}


def _compute_risk_score(licenses: list[dict], vulns: list[dict]) -> tuple[int, str]:
    score = 0
    for v in vulns:
        score += _SEVERITY_WEIGHT.get(v.get("severity", "UNKNOWN"), 2)
    for lic in licenses:
        score += _LICENSE_WEIGHT.get(lic.get("classification", ""), 0)
    score = min(score, 100)

    if score >= 80:
        level = "critical"
    elif score >= 50:
        level = "high"
    elif score >= 20:
        level = "medium"
    else:
        level = "low"

    return score, level


def _build_summary(
    repo: str,
    packages: list,
    licenses: list[dict],
    vulns: list[dict],
    score: int,
    level: str,
) -> str:
    n_pkg      = len(packages)
    n_vuln     = len(vulns)
    critical   = sum(1 for v in vulns    if v["severity"] == "CRITICAL")
    high       = sum(1 for v in vulns    if v["severity"] == "HIGH")
    copyleft   = sum(1 for l in licenses if l["classification"] == "copyleft")
    restricted = sum(1 for l in licenses if l["classification"] == "commercial_restricted")

    parts = [f"{repo} has {n_pkg} dependencies."]
    if n_vuln == 0:
        parts.append("No known vulnerabilities found.")
    else:
        parts.append(f"{n_vuln} vulnerabilities found ({critical} critical, {high} high).")
    if copyleft:
        parts.append(f"{copyleft} copyleft license(s) detected.")
    if restricted:
        parts.append(f"{restricted} commercially restricted license(s) detected.")
    parts.append(f"Overall risk: {level.upper()} (score {score}/100).")
    return " ".join(parts)


# ── Main entry point ──────────────────────────────────────────────────────────

def scan(requirements: dict, github_token: str | None = None) -> dict:
    """
    Main entry point. Called by provider.py after an order is paid.

    requirements dict:
      "repo"     (str, required) — "owner/repo"
      "manifest" (str, optional) — "auto" | "requirements.txt" |
                                    "pyproject.toml" | "Pipfile" | "package.json"

    Returns a structured risk report dict (never raises).
    """
    repo = (requirements.get("repo") or "").strip()
    if not repo:
        return {
            "error":   "missing_field",
            "message": "'repo' field is required. Send {\"repo\": \"owner/repo\"}.",
        }

    manifest = (requirements.get("manifest") or "auto").strip()

    try:
        packages, ecosystem = fetch_packages(repo, manifest, github_token)
    except ValueError as e:
        return {"error": "fetch_failed", "message": str(e)}

    if not packages:
        return {
            "error":   "no_packages",
            "message": f"No packages found in the manifest of {repo!r}.",
        }

    log.info("Scanning %d %s packages from %s ...", len(packages), ecosystem, repo)

    licenses = check_licenses(packages, ecosystem)
    vulns    = check_vulnerabilities(packages, ecosystem)
    score, level = _compute_risk_score(licenses, vulns)
    summary  = _build_summary(repo, packages, licenses, vulns, score, level)

    return {
        "repo":            repo,
        "ecosystem":       ecosystem,
        "total_packages":  len(packages),
        "risk_score":      score,
        "risk_level":      level,
        "summary":         summary,
        "licenses":        licenses,
        "vulnerabilities": vulns,
    }
