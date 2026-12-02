"""Read-only public vulnerability-intelligence tools.

Every function here only READS public data (NVD, CISA KEV, FIRST EPSS).
Nothing scans, probes or exploits any system.

The LLM agent sees these tools through TOOL_SCHEMAS (OpenAI function-calling
format) and decides for itself which ones to call, in what order, and with
which arguments. `execute_tool` is the single dispatcher the agent uses.
"""

from __future__ import annotations

import os
import time

import requests

NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
EPSS_URL = "https://api.first.org/data/v1/epss"

HEADERS = {"User-Agent": "CyberGuardAI-StudentProject/2.0"}

MAX_CVES_PER_SEARCH = 20
_KEV_CACHE: dict | None = None  # the KEV file is big; download it once per run


# --------------------------------------------------------------------------
# Low-level HTTP helper
# --------------------------------------------------------------------------
def _get(url: str, params: dict | None = None) -> dict:
    headers = dict(HEADERS)
    nvd_key = os.getenv("NVD_API_KEY")  # optional: raises NVD rate limit
    if nvd_key and "nvd.nist.gov" in url:
        headers["apiKey"] = nvd_key

    response = requests.get(url, params=params, timeout=30, headers=headers)
    response.raise_for_status()
    data = response.json()
    if not isinstance(data, dict):
        raise ValueError("API returned an unexpected response format.")
    return data


# --------------------------------------------------------------------------
# Tool 1: product name -> CPE identifier (so ANY product works, not just one)
# --------------------------------------------------------------------------
def resolve_product_cpe(product_name: str) -> dict:
    """Look up candidate CPE identifiers for a free-text product name."""
    if not isinstance(product_name, str) or not product_name.strip():
        raise ValueError("product_name must be a non-empty string.")

    data = _get(
        NVD_CPE_URL,
        {"keywordSearch": product_name.strip(), "resultsPerPage": 20},
    )

    candidates: dict[str, str] = {}
    for row in data.get("products", []):
        cpe = row.get("cpe", {})
        name = cpe.get("cpeName", "")
        if not name.startswith("cpe:2.3:"):
            continue
        prefix = ":".join(name.split(":")[:5])  # cpe:2.3:a:vendor:product
        title = next(
            (t.get("title") for t in cpe.get("titles", [])
             if t.get("lang") == "en"),
            "",
        )
        candidates.setdefault(prefix, title)

    return {
        "query": product_name,
        "candidates": [
            {"cpe_prefix": p, "example_title": t}
            for p, t in list(candidates.items())[:8]
        ],
    }


# --------------------------------------------------------------------------
# Tool 2: search CVEs in NVD
# --------------------------------------------------------------------------
def _extract_metrics(cve: dict) -> tuple:
    metrics = cve.get("metrics", {})
    for key, version in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        items = metrics.get(key, [])
        if not items:
            continue
        metric = items[0]
        cvss = metric.get("cvssData", {})
        severity = (
            cvss.get("baseSeverity")
            or metric.get("baseSeverity")
            or "Not available"
        )
        return cvss.get("baseScore"), severity, version
    return None, "Not available", "Not available"


def _extract_versions(cve: dict, cpe_prefix: str | None) -> list[dict]:
    found, seen = [], set()

    def walk(nodes):
        for node in nodes:
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable", False):
                    continue
                criteria = match.get("criteria", "")
                if cpe_prefix and (
                    cpe_prefix.split(":")[:5] != criteria.split(":")[:5]
                ):
                    continue
                info = {
                    "start_including": match.get("versionStartIncluding"),
                    "start_excluding": match.get("versionStartExcluding"),
                    "end_including": match.get("versionEndIncluding"),
                    "end_excluding": match.get("versionEndExcluding"),
                    "criteria": criteria,
                }
                key = tuple(info.values())
                if key not in seen:
                    seen.add(key)
                    found.append(info)
            walk(node.get("nodes", []))

    for configuration in cve.get("configurations", []):
        walk(configuration.get("nodes", []))
    return found[:6]  # keep the LLM's context small


def search_cves(
    cpe_prefix: str | None = None,
    keyword: str | None = None,
    limit: int = 8,
) -> dict:
    """Search NVD by CPE prefix (preferred) or by keyword; return recent CVEs."""
    if not cpe_prefix and not keyword:
        raise ValueError("Provide either cpe_prefix or keyword.")
    if cpe_prefix and not cpe_prefix.startswith("cpe:2.3:"):
        raise ValueError("cpe_prefix must start with 'cpe:2.3:'.")
    limit = max(1, min(int(limit), MAX_CVES_PER_SEARCH))

    if cpe_prefix:
        query = {"virtualMatchString": cpe_prefix}
    else:
        query = {"keywordSearch": keyword}

    # NVD lists oldest first, so find the total, then read the last page.
    count = _get(NVD_CVE_URL, {**query, "resultsPerPage": 1})
    total = count.get("totalResults", 0)
    if not isinstance(total, int) or total <= 0:
        return {"total_matches": 0, "cves": []}

    data = _get(
        NVD_CVE_URL,
        {**query, "resultsPerPage": limit, "startIndex": max(0, total - limit)},
    )

    cves = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id:
            continue
        description = next(
            (d.get("value", "") for d in cve.get("descriptions", [])
             if d.get("lang") == "en"),
            "",
        )
        score, severity, version = _extract_metrics(cve)
        cves.append({
            "cve_id": cve_id,
            "published": cve.get("published"),
            "description": description[:600],
            "cvss_score": score,
            "cvss_severity": severity,
            "cvss_version": version,
            "affected_versions": _extract_versions(cve, cpe_prefix),
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        })

    cves.sort(key=lambda c: c.get("published") or "", reverse=True)
    return {"total_matches": total, "returned": len(cves), "cves": cves}


# --------------------------------------------------------------------------
# Tool 3: CISA Known Exploited Vulnerabilities
# --------------------------------------------------------------------------
def check_cisa_kev(cve_ids: list[str]) -> dict:
    """Say which of the given CVEs are in CISA's KEV catalogue."""
    global _KEV_CACHE
    if not isinstance(cve_ids, list) or not cve_ids:
        raise ValueError("cve_ids must be a non-empty list of CVE ids.")

    if _KEV_CACHE is None:
        _KEV_CACHE = _get(KEV_URL)

    index = {v.get("cveID"): v for v in _KEV_CACHE.get("vulnerabilities", [])}
    results = {}
    for cve_id in cve_ids[:50]:
        hit = index.get(cve_id)
        results[cve_id] = (
            {
                "in_kev": True,
                "date_added": hit.get("dateAdded"),
                "due_date": hit.get("dueDate"),
                "known_ransomware_use": hit.get("knownRansomwareCampaignUse"),
                "required_action": hit.get("requiredAction"),
            }
            if hit else {"in_kev": False}
        )
    return {"catalogue_size": len(index), "results": results}


# --------------------------------------------------------------------------
# Tool 4: FIRST EPSS exploitation-probability estimates
# --------------------------------------------------------------------------
def get_epss_scores(cve_ids: list[str]) -> dict:
    """EPSS = estimated probability (0-1) of exploitation in the next 30 days."""
    if not isinstance(cve_ids, list) or not cve_ids:
        raise ValueError("cve_ids must be a non-empty list of CVE ids.")
    valid = [c for c in cve_ids if isinstance(c, str) and c.startswith("CVE-")]
    if not valid:
        raise ValueError("No valid CVE ids supplied.")

    data = _get(EPSS_URL, {"cve": ",".join(valid[:50])})
    out = {
        row["cve"]: {"epss": row.get("epss"), "percentile": row.get("percentile")}
        for row in data.get("data", [])
        if row.get("cve")
    }
    return {"scores": out, "not_found": [c for c in valid if c not in out]}


# --------------------------------------------------------------------------
# Tool registry: what the LLM is allowed to call
# --------------------------------------------------------------------------
def _schema(name, description, properties, required):
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required,
            },
        },
    }


TOOL_SCHEMAS = [
    _schema(
        "resolve_product_cpe",
        "Turn a free-text software product name (e.g. 'nginx', 'OpenSSL') "
        "into candidate CPE prefixes used by the NVD database.",
        {"product_name": {"type": "string"}},
        ["product_name"],
    ),
    _schema(
        "search_cves",
        "Search the NVD for recent CVEs. Prefer cpe_prefix (precise); use "
        "keyword only if no CPE is found. Returns CVSS, description and "
        "affected version ranges.",
        {
            "cpe_prefix": {"type": "string",
                           "description": "e.g. cpe:2.3:a:apache:http_server"},
            "keyword": {"type": "string"},
            "limit": {"type": "integer", "description": "1-20, default 8"},
        },
        [],
    ),
    _schema(
        "check_cisa_kev",
        "Check which CVE ids appear in CISA's Known Exploited "
        "Vulnerabilities catalogue (i.e. exploited in the real world).",
        {"cve_ids": {"type": "array", "items": {"type": "string"}}},
        ["cve_ids"],
    ),
    _schema(
        "get_epss_scores",
        "Get FIRST EPSS scores: the estimated probability (0-1) that each "
        "CVE is exploited in the next 30 days.",
        {"cve_ids": {"type": "array", "items": {"type": "string"}}},
        ["cve_ids"],
    ),
    _schema(
        "submit_final_report",
        "Call this ONCE when research is finished, with the complete "
        "Markdown report. This ends the task.",
        {"report_markdown": {"type": "string"}},
        ["report_markdown"],
    ),
]

DATA_TOOLS = {
    "resolve_product_cpe": resolve_product_cpe,
    "search_cves": search_cves,
    "check_cisa_kev": check_cisa_kev,
    "get_epss_scores": get_epss_scores,
}


def execute_tool(name: str, arguments: dict) -> dict:
    """Run one data tool. Raises on failure; the agent reports that to the LLM."""
    if name not in DATA_TOOLS:
        raise ValueError(f"Unknown tool '{name}'.")
    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be a JSON object.")
    time.sleep(0.7)  # be polite to the free public APIs (NVD rate limit)
    return DATA_TOOLS[name](**arguments)
