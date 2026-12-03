# Alfresco Community 6.0.2 (r9a538671-b197) has a redirection vulnerability

| Field | Value |
| --- | --- |
| Product | Alfresco Community |
| Version | 6.0.2 |
| CVE | — |
| Vulnerability type | Open Redirection |
| Status | closed |
| Original issue | [#23](https://github.com/Hebing123/cve/issues/23) |

---

### Summary
Alfresco Community 6.0.2 (r9a538671-b197) has been found to have a redirect vulnerability. The vulnerability allows an attacker to redirect an unsuspecting user to a malicious website by modifying the URL.

### Proof of Concept (POC)
http(s)://ip:port//baidu.com/..;/images
![image](https://github.com/Hebing123/cve/assets/66168888/aa802a0f-f5f4-4051-96a4-56a108e51ac7)

### Impact
Attackers can use this redirection vulnerability to unconsciously direct users to malicious websites, which can defraud users of personal information such as user names, passwords, and more.
