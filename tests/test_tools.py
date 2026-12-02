"""Tests for tool parsing using fake API responses (no network needed)."""
from cyberguard import tools

CVE = {"cve": {
    "id": "CVE-2026-0001", "published": "2026-01-02T00:00:00",
    "descriptions": [{"lang": "en", "value": "Bad bug"}],
    "metrics": {"cvssMetricV31": [{"cvssData": {
        "baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
    "configurations": [{"nodes": [{"cpeMatch": [{
        "vulnerable": True,
        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        "versionEndExcluding": "2.4.60"}, {
        "vulnerable": True,
        "criteria": "cpe:2.3:o:other:thing:*:*:*:*:*:*:*:*"}]}]}]}}


def test_search_cves_parses_and_filters(monkeypatch):
    calls = []

    def fake_get(url, params=None):
        calls.append(params)
        if params.get("resultsPerPage") == 1:
            return {"totalResults": 100}
        return {"vulnerabilities": [CVE]}

    monkeypatch.setattr(tools, "_get", fake_get)
    out = tools.search_cves(cpe_prefix="cpe:2.3:a:apache:http_server", limit=5)
    assert calls[1]["startIndex"] == 95
    c = out["cves"][0]
    assert c["cvss_score"] == 9.8 and c["cvss_version"] == "3.1"
    assert len(c["affected_versions"]) == 1  # unrelated product filtered out
    assert c["affected_versions"][0]["end_excluding"] == "2.4.60"


def test_search_cves_needs_a_query():
    import pytest
    with pytest.raises(ValueError):
        tools.search_cves()


def test_kev_and_epss(monkeypatch):
    monkeypatch.setattr(tools, "_KEV_CACHE", None)

    def fake_get(url, params=None):
        if "epss" in url:
            return {"data": [{"cve": "CVE-1", "epss": "0.5", "percentile": "0.9"}]}
        return {"vulnerabilities": [{"cveID": "CVE-1", "dateAdded": "2026-01-01"}]}

    monkeypatch.setattr(tools, "_get", fake_get)
    kev = tools.check_cisa_kev(["CVE-1", "CVE-2"])["results"]
    assert kev["CVE-1"]["in_kev"] and not kev["CVE-2"]["in_kev"]
    epss = tools.get_epss_scores(["CVE-1", "CVE-2"])
    assert epss["scores"]["CVE-1"]["epss"] == "0.5"
    assert epss["not_found"] == ["CVE-2"]


def test_resolve_cpe_dedupes(monkeypatch):
    rows = [{"cpe": {"cpeName": f"cpe:2.3:a:apache:http_server:2.4.{i}:*:*:*:*:*:*:*",
                     "titles": [{"lang": "en", "title": "Apache HTTP Server"}]}}
            for i in range(3)]
    monkeypatch.setattr(tools, "_get", lambda u, p=None: {"products": rows})
    out = tools.resolve_product_cpe("apache http server")
    assert [c["cpe_prefix"] for c in out["candidates"]] == [
        "cpe:2.3:a:apache:http_server"]
