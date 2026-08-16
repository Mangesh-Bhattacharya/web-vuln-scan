# 🔒 Web Vulnerability Scanner | Cybersecurity Project

**A lightweight Python-based security auditing tool for identifying OWASP Top 10 vulnerabilities in web applications**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue) 
![License](https://img.shields.io/badge/License-MIT-red) 
![OWASP](https://img.shields.io/badge/OWASP-Aligned-yellowgreen)

## 📜 Abstract
This project implements a focused web vulnerability scanner targeting four critical OWASP risks:
- **A1: Injection** (SQLi)
- **A3: XSS** (Cross-Site Scripting)
- **A5: Security Misconfiguration** (Directory Traversal)
- **A6: Sensitive Data Exposure**

Developed as part of the Coop requirements, emphasizing secure coding practices and ethical hacking methodologies.

It works by crawling forms on the target page with `requests` + `BeautifulSoup`, submitting a small
set of known SQLi/XSS payloads and directory-traversal paths, and checking responses for
error-message fingerprints, reflected payloads, or exposed common config/backup files.

> **Status:** No automated test suite or CI pipeline exists yet for this project — the table
> that previously appeared here with specific detection rates was aspirational, not measured,
> and has been removed. A real test suite (unit tests for the detection logic, plus CI) is
> planned as a follow-up.

## 🛠️ Technical Specifications
| Component        | Implementation           |
|------------------|--------------------------|
| Language         | Python 3.10+             |
| Dependencies     | Requests, BeautifulSoup4 |
| Testing          | Not yet implemented      |
| Compliance       | OWASP Testing Guide v4.2 (design reference) |

## 🚀 Installation
```bash
# Clone with security considerations
git clone https://github.com/Mangesh-Bhattacharya/web-vuln-scan
cd web-vuln-scan
```
# Create an isolated environment
```
python -m venv venv
source venv/bin/activate  # Linux/Mac
venv\Scripts\activate    # Windows
```
# Secure installation
```
pip install -r requirements.txt
```
## 🔍 Usage
```bash
# Basic scan (ethical use only) — single positional target URL
python scanner.py https://target.com
```

Runs all four checks (SQLi, XSS, directory traversal, sensitive-file exposure) against the
target and prints findings to stdout. There are currently no CLI flags for timeout, user-agent,
or JSON output — those would be a natural next feature to add via `argparse`.

# ⚠️ Ethical Notice
This tool is developed strictly for:
- Academic research
- Authorized penetration testing
- Security education

Unauthorized scanning of systems is illegal. Always obtain written permission before testing any web application.

# 📚 References
  1. OWASP Testing Guide (v4.2)
  2. NIST SP 800-115 (Technical Security Testing)
  3. MITRE ATT&CK Framework (Web TTPs)
