# Vulnerability Research Report: Apache HTTP Server

## Executive Summary

This report provides a comprehensive vulnerability research assessment for the **Apache HTTP Server**, focusing on recent and critical CVEs identified via the National Vulnerability Database (NVD) using precise CPE matching (`cpe:2.3:a:apache:http_server`). 

A total of 10 recent CVEs were analyzed, covering severe issues such as Remote Code Execution (RCE), Authentication Bypass, Denial of Service (DoS), Privilege Management flaws, and HTTP Request/Response Smuggling. Remediation across these findings universally points to upgrading to Apache HTTP Server version **2.4.69** or **2.4.71** (depending on the module/release stream). None of the analyzed CVEs are currently listed in the CISA Known Exploited Vulnerabilities (KEV) catalog, but several exhibit high EPSS probabilities reflecting active research interest.

---

## Prioritized Findings Table

| CVE ID | CVSS Score | CVSS Severity | CVSS Version | EPSS (%) | KEV Status | Affected Versions | Primary Impact |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **CVE-2026-59797** | 9.8 | CRITICAL | 3.1 | 0.52% | False | 2.4.0 through 2.4.68 | Improper Privilege Management (mod_ssl) |
| **CVE-2026-93546** | 8.8 | HIGH | 3.1 | 0.62% | False | Through 2.4.68 | Integer Overflow / Directory Corruption (mod_dav_fs) |
| **CVE-2026-119618** | 8.1 | HIGH | 3.1 | 28.22% | False | 2.4.55 through 2.4.70 | Remote Code Execution via `mod_http2` |
| **CVE-2026-73636** | 8.1 | HIGH | 3.1 | 0.40% | False | 2.4.0 through 2.4.68 | Authentication Bypass via Capture-Replay (`mod_auth_digest`) |
| **CVE-2026-63292** | 7.5 | HIGH | 3.1 | 0.88% | False | Through 2.4.68 | Stack-based Buffer Overflow (`mod_vhost_alias`) |
| **CVE-2026-63718** | 7.5 | HIGH | 3.1 | 0.43% | False | 2.4.30 through 2.4.68 | HTTP Response Smuggling (`mod_proxy_uwsgi`) |
| **CVE-2026-63686** | 7.5 | HIGH | 3.1 | 0.57% | False | 2.4.0 through 2.4.68 | NULL Pointer Dereference / DoS (`mod_xml2enc`) |
| **CVE-2026-63045** | 7.5 | HIGH | 3.1 | 0.46% | False | Through 2.4.68 | Improper FTP PASV Address Validation (`mod_proxy_ftp`) |
| **CVE-2026-73637** | 7.3 | HIGH | 3.1 | 0.48% | False | 2.4.0 through 2.4.68 | Use-After-Free / State Corruption (`mod_auth_digest`) |
| **CVE-2026-79768** | 5.3 | MEDIUM | 3.1 | 0.55% | False | 2.4.0 through 2.4.68 | Path Equivalence (`/./`) in `mod_userdir` |

---

## Per-CVE Details

### 1. CVE-2026-59797
* **CVSS Score & Severity:** 9.8 (CRITICAL) | **CVSS Version:** 3.1
* **EPSS Score:** 0.52% (Percentile: 45.33%)
* **CISA KEV Status:** Not in KEV
* **Affected Versions:** Apache HTTP Server from 2.4.0 through 2.4.68 (Fixed in 2.4.69)
* **Description:** Improper Privilege Management vulnerability in Apache HTTP Server's `mod_ssl` via `SSLRequire` and file-related expressions.
* **NVD Reference URL:** [https://nvd.nist.gov/vuln/detail/CVE-2026-59797](https://nvd.nist.gov/vuln/detail/CVE-2026-59797)

### 2. CVE-2026-93546
* **CVSS Score & Severity:** 8.8 (HIGH) | **CVSS Version:** 3.1
* **EPSS Score:** 0.62% (Percentile: 51.10%)
* **CISA KEV Status:** Not in KEV
* **Affected Versions:** Apache HTTP Server through 2.4.68 (Fixed in 2.4.69)
* **Description:** Integer overflow in `mod_dav_fs` allows an authenticated WebDAV client with write access to crash worker processes and persistently corrupt a directory's property database via `PROPPATCH` requests declaring many XML namespaces.
* **NVD Reference URL:** [https://nvd.nist.gov/vuln/detail/CVE-2026-93546](https://nvd.nist.gov/vuln/detail/CVE-2026-93546)

### 3. CVE-2026-119618
* **CVSS Score & Severity:** 8.1 (HIGH) | **CVSS Version:** 3.1
* **EPSS Score:** 28.22% (Percentile: 98.15%)
* **CISA KEV Status:** Not in KEV
* **Affected Versions:** Apache HTTP Server from 2.4.55 through 2.4.70 (Fixed in 2.4.71); affected releases of `mod_h2` from GitHub: 2.0.8 through 2.0.42.
* **Description:** Concurrent Execution using Shared Resource with Improper Synchronization vulnerability in Apache HTTP Server's `mod_http2` in `assign_headers()` can lead to Remote Code Execution (RCE).
* **NVD Reference URL:** [https://nvd.nist.gov/vuln/detail/CVE-2026-119618](https://nvd.nist.gov/vuln/detail/CVE-2026-119618)

### 4. CVE-2026-73636
* **CVSS Score & Severity:** 8.1 (HIGH) | **CVSS Version:** 3.1
* **EPSS Score:** 0.40% (Percentile: 36.07%)
* **CISA KEV Status:** Not in KEV
* **Affected Versions:** Apache HTTP Server 2.4.x (2.4.0 through 2.4.68; Fixed in 2.4.69)
* **Description:** Authentication bypass by capture-replay in `mod_auth_digest` allows a man-in-the-middle (MITM) attacker to replay captured digest authentication credentials via crafted requests that trigger garbage collection of the client's shared memory entry when `AuthDigestNonceLifetime` is set to 0.
* **NVD Reference URL:** [https://nvd.nist.gov/vuln/detail/CVE-2026-73636](https://nvd.nist.gov/vuln/detail/CVE-2026-73636)

### 5. CVE-2026-63292
* **CVSS Score & Severity:** 7.5 (HIGH) | **CVSS Version:** 3.1
* **EPSS Score:** 0.88% (Percentile: 60.26%)
* **CISA KEV Status:** Not in KEV
* **Affected Versions:** Apache HTTP Server through 2.4.68 (Fixed in 2.4.69)
* **Description:** Stack-based buffer overflow in `mod_vhost_alias` allows a remote client to cause a denial of service or potentially execute arbitrary code via an HTTP request with a Host header exceeding 8192 bytes when `VirtualDocumentRoot` uses a hostname format specifier and `LimitRequestFieldSize` is raised above default.
* **NVD Reference URL:** [https://nvd.nist.gov/vuln/detail/CVE-2026-63292](https://nvd.nist.gov/vuln/detail/CVE-2026-63292)

### 6. CVE-2026-63718
* **CVSS Score & Severity:** 7.5 (HIGH) | **CVSS Version:** 3.1
* **EPSS Score:** 0.43% (Percentile: 39.49%)
* **CISA KEV Status:** Not in KEV
* **Affected Versions:** Apache HTTP Server from 2.4.30 through 2.4.68 (Fixed in 2.4.69)
* **Description:** Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling') vulnerability in Apache HTTP Server via `mod_proxy_uwsgi` and a crafted uwsgi response with `Transfer-Encoding`.
* **NVD Reference URL:** [https://nvd.nist.gov/vuln/detail/CVE-2026-63718](https://nvd.nist.gov/vuln/detail/CVE-2026-63718)

### 7. CVE-2026-63686
* **CVSS Score & Severity:** 7.5 (HIGH) | **CVSS Version:** 3.1
* **EPSS Score:** 0.57% (Percentile: 48.61%)
* **CISA KEV Status:** Not in KEV
* **Affected Versions:** Apache HTTP Server before 2.4.69
* **Description:** NULL pointer dereference in `mod_xml2enc` allows an untrusted backend server to cause a denial of service via a proxied response with a charset whose conversion partially succeeds then fails.
* **NVD Reference URL:** [https://nvd.nist.gov/vuln/detail/CVE-2026-63686](https://nvd.nist.gov/vuln/detail/CVE-2026-63686)

### 8. CVE-2026-63045
* **CVSS Score & Severity:** 7.5 (HIGH) | **CVSS Version:** 3.1
* **EPSS Score:** 0.46% (Percentile: 41.40%)
* **CISA KEV Status:** Not in KEV
* **Affected Versions:** Apache HTTP Server through 2.4.68 (Fixed in 2.4.69)
* **Description:** Improper validation of FTP PASV reply address in `mod_proxy_ftp` allows, in forward proxy configurations, an untrusted FTP server to cause the proxy to open a data connection to an arbitrary third-party host via a crafted PASV response.
* **NVD Reference URL:** [https://nvd.nist.gov/vuln/detail/CVE-2026-63045](https://nvd.nist.gov/vuln/detail/CVE-2026-63045)

### 9. CVE-2026-73637
* **CVSS Score & Severity:** 7.3 (HIGH) | **CVSS Version:** 3.1
* **EPSS Score:** 0.48% (Percentile: 43.33%)
* **CISA KEV Status:** Not in KEV
* **Affected Versions:** Apache HTTP Server before 2.4.69
* **Description:** Use-after-free in `mod_auth_digest` allows an unauthenticated remote client to cause authentication state corruption via concurrent Digest authentication requests when `AuthDigestNcCheck` is enabled or `AuthDigestNonceLifetime` is set to 0.
* **NVD Reference URL:** [https://nvd.nist.gov/vuln/detail/CVE-2026-73637](https://nvd.nist.gov/vuln/detail/CVE-2026-73637)

### 10. CVE-2026-79768
* **CVSS Score & Severity:** 5.3 (MEDIUM) | **CVSS Version:** 3.1
* **EPSS Score:** 0.55% (Percentile: 47.43%)
* **CISA KEV Status:** Not in KEV
* **Affected Versions:** Apache HTTP Server from 2.4.0 through 2.4.68 (Fixed in 2.4.69)
* **Description:** Path equivalence (`/./`) vulnerability in Apache HTTP Server's `mod_userdir` module when configured with an absolute non-wildcard `UserDir` directive.
* **NVD Reference URL:** [https://nvd.nist.gov/vuln/detail/CVE-2026-79768](https://nvd.nist.gov/vuln/detail/CVE-2026-79768)

---

## Priority Reasoning

1. **Critical Privilege Management (CVE-2026-59797):** Rated 9.8 CVSS v3.1, this vulnerability allows privilege boundary bypasses via `mod_ssl` expressions, posing an immediate high-risk impact to secure server configurations.
2. **High-Severity RCE via HTTP/2 (CVE-2026-119618):** Although its CVSS is 8.1, it features a significantly elevated EPSS score of **28.22%** (98th percentile), indicating a high probability of exploitation activity or exploit availability.
3. **High-Severity Authentication / Memory Corruptions (CVE-2026-93546, CVE-2026-73636, CVE-2026-63292):** These vulnerabilities affect core modules (`mod_dav_fs`, `mod_auth_digest`, `mod_vhost_alias`) and permit DoS, memory corruption, or auth bypasses with CVSS scores between 7.5 and 8.8.

---

## Recommended Next Steps

1. **Immediate Patching:** Upgrade all Apache HTTP Server deployments to version **2.4.69** (or **2.4.71** where HTTP/2 module fixes in `mod_h2` are required).
2. **Module Configuration Review:** If immediate upgrading is not feasible, review and harden module configurations (e.g., disabling `mod_dav_fs`, `mod_userdir`, or adjusting `AuthDigestNonceLifetime` settings where applicable).
3. **Continuous Monitoring:** Monitor CISA KEV feeds and EPSS updates for changes in exploit status regarding CVE-2026-119618.

---

## Data Gaps and Limitations

* Only the most recent 10 CVE entries returned by the precise CPE search (`cpe:2.3:a:apache:http_server`) were analyzed in detail out of 372 total database matches.
* Real-world exploit telemetry is limited to public EPSS estimates and CISA KEV listings; proprietary or zero-day threats are not captured by NVD data.
