# CVE Vulnerability Reports

## About

All vulnerabilities in this repository were discovered and reported by us. They are original findings submitted by the repository owner, not aggregated or copied from third parties.

> 本漏洞库收录的全部漏洞均由我们自行发现并提交，并非转载或汇总第三方内容。

本页仅列出 CVSS ≥ 7.0 或 EPSS ≥ 5% 的重点漏洞；全部 95 份报告见 [INDEX.md](INDEX.md)。

This page lists only high-impact vulnerabilities (CVSS ≥ 7.0 or EPSS ≥ 5%). See [INDEX.md](INDEX.md) for the full list.

## Critical (CVSS ≥ 9.0)

| Product | CVE | Type | CVSS | EPSS | Report |
| --- | --- | --- | --- | --- | --- |
| SeaCMS | CVE-2024-29275 | Unauthenticated SQL Injection | 9.8 | 5.00% | [CVE-2024-29275_unauthenticated-sql-injection](reports/SeaCMS/CVE-2024-29275_unauthenticated-sql-injection/) |
| Atmail | CVE-2024-24133 | SQL Injection | 9.8 | 0.64% | [CVE-2024-24133_sql-injection](reports/Atmail/CVE-2024-24133_sql-injection/) |
| MTab Bookmark | CVE-2024-35361 | SQL Injection | 9.8 | 0.51% | [CVE-2024-35361_sql-injection](reports/MTab%20Bookmark/CVE-2024-35361_sql-injection/) |
| LyLme_spage | CVE-2024-36675 | SSRF | 9.1 | 1.43% | [CVE-2024-36675_ssrf](reports/LyLme_spage/CVE-2024-36675_ssrf/) |

## High (CVSS 7.0 – 8.9)

| Product | CVE | Type | CVSS | EPSS | Report |
| --- | --- | --- | --- | --- | --- |
| Lychee | CVE-2024-25807, CVE-2024-25808 | CSRF + Reflected XSS | 8.3 | 0.46% | [CVE-2024-25807_csrf-reflected-xss](reports/Lychee/CVE-2024-25807_csrf-reflected-xss/) |
| Typecho | CVE-2023-49967 | XML Blowup DoS | 7.5 | 0.75% | [CVE-2023-49967_xml-blowup-dos](reports/Typecho/CVE-2023-49967_xml-blowup-dos/) |
| DokuWiki | CVE-2026-26477 | Unauthenticated DoS (Directory Traversal) | 7.5 | 0.46% | [CVE-2026-26477_unauthenticated-dos-directory-traversal](reports/DokuWiki/CVE-2026-26477_unauthenticated-dos-directory-traversal/) |
| yapi | CVE-2024-33831 | Stored XSS | 7.4 | 0.49% | [CVE-2024-33831_stored-xss](reports/yapi/CVE-2024-33831_stored-xss/) |
| Maccms | CVE-2024-32391 | Multiple Reflected XSS | 7.3 | 0.92% | [CVE-2024-32391_multiple-reflected-xss](reports/Maccms/CVE-2024-32391_multiple-reflected-xss/) |
| Tencent WeKnora | CVE-2025-11046 | SSRF | 7.3 | 0.49% | [CVE-2025-11046_ssrf](reports/Tencent%20WeKnora/CVE-2025-11046_ssrf/) |
| StrongShop | CVE-2024-37621 | SSTI | 7.2 | 0.69% | [CVE-2024-37621_ssti](reports/StrongShop/CVE-2024-37621_ssti/) |
| AutoCMS | CVE-2024-44724, CVE-2024-8866 | XSS and RCE | 7.2 | 0.63% | [CVE-2024-44724_xss-and-rce](reports/AutoCMS/CVE-2024-44724_xss-and-rce/) |
| Osclass | CVE-2024-27515 | SQL Injection | 7.2 | 0.61% | [CVE-2024-27515_sql-injection](reports/Osclass/CVE-2024-27515_sql-injection/) |
| AutoCMS | CVE-2024-44725 | SQL Injection | 7.2 | 0.47% | [CVE-2024-44725_sql-injection](reports/AutoCMS/CVE-2024-44725_sql-injection/) |
| Discuz | CVE-2024-30884 | Reflected XSS | 7.1 | 0.53% | [CVE-2024-30884_reflected-xss](reports/Discuz/CVE-2024-30884_reflected-xss/) |

## High EPSS (EPSS ≥ 5%)

| Product | CVE | Type | CVSS | EPSS | Report |
| --- | --- | --- | --- | --- | --- |
| VvvebJs | CVE-2024-29272 | Reflected XSS | 6.5 | 9.37% | [CVE-2024-29272_reflected-xss](reports/VvvebJs/CVE-2024-29272_reflected-xss/) |

## Notable (RCE, no CVE assigned)

| Product | CVE | Type | CVSS | EPSS | Report |
| --- | --- | --- | --- | --- | --- |
| SeaCMS | — | RCE (Backup Module) | — | — | [GH-92_rce-backup-module](reports/SeaCMS/GH-92_rce-backup-module/) |
| SeaCMS | — | RCE (Code Injection) | — | — | [GH-91_rce-code-injection](reports/SeaCMS/GH-91_rce-code-injection/) |
