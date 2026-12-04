# Vendor contact log — mcp-python-interpreter

Target: `yzfly/mcp-python-interpreter` (PyPI `mcp-python-interpreter`, latest release v1.2.5)

## Vendor contact information found

| Source | Contact | Location |
|---|---|---|
| pyproject.toml | ethereal_ai@hotmail.com | [project] authors[0].email, line 10 |
| GitHub repository | https://github.com/yzfly/mcp-python-interpreter | Main repo |
| Bug Tracker | https://github.com/yzfly/mcp-python-interpreter/issues | [project.urls] "Bug Tracker" |

## Attempted contacts

| Date (UTC) | Channel | Address / URL | Result |
|---|---|---|---|
| 2026-11-27 | Email (author) | ethereal_ai@hotmail.com | Attempted but could not be delivered — no SMTP server configured in this environment. Email client (sendmail/mail) failed: `open /etc/postfix/main.cf: No such file or directory`. |
| 2026-11-28 01:11 UTC | Email (author) | ethereal_ai@hotmail.com | **SENT** by reporter via ProtonMail web client. Message-ID `<CrwbjuKKLvJbXwvikM5WnW1H8iqzYGDAyY67ZFGmfRYWyCPkZ8E-9TZBCYDMKRXUPSji7-61XpBgnXU8_eKL86C8jyZXryisL17XVRSSQQY=@protonmail.com>`. Attachment: `mcp-python-interpreter-cve-v4.11.zip` (full evidence bundle). Sent copy archived verbatim: `cna/vendor-notice-20261128T011131Z.eml`. Awaiting vendor response. |
| — | GitHub private vulnerability reporting | https://github.com/yzfly/mcp-python-interpreter/security/advisories | Not available — private reporting disabled on the repository |
| — | SECURITY.md | https://github.com/yzfly/mcp-python-interpreter/blob/main/SECURITY.md | Does not exist |

## Conclusion

A vendor contact email exists in pyproject.toml (`ethereal_ai@hotmail.com`). Email delivery initially failed from the authoring environment (no SMTP), but the notice was **successfully sent on 2026-11-28 01:11 UTC** via ProtonMail to `ethereal_ai@hotmail.com` with the full evidence bundle attached (see `cna/vendor-notice-20261128T011131Z.eml`). No vendor response has been received yet. Upstream re-check 2026-12-03: `main` still at `0e7b72b`; unauthenticated `run_python_code` still reproduces (HTTP 200, `uid 1000`).

Vendor notification has been delivered. If no response is received within a reasonable window, this submission will proceed as CNA of last resort (VulnCheck / VulDB / MITRE CVE form). No fixed deadline is stated to the vendor.

| 2026-12-04 | VulnCheck CNA form | n/a | report `8c676574-0a9b-4e08-8039-a4196a3b75a3` (receipt confirmed by VulnCheck email) | n/a | pending triage |
