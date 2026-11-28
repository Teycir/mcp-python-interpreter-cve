# Vendor notice — mcp-python-interpreter (template, not sent)

> This notice is prepared but has NOT been delivered — no SMTP server is configured in this environment. It is ready to send to the address above.
> No notice has been sent; no private reporting channel exists on the repository.

To: yzfly <ethereal_ai@hotmail.com> (author contact from pyproject.toml; no dedicated security contact or private reporting channel exists)
Subject: SECURITY: mcp-python-interpreter v1.2.5 — unauthenticated RCE via run_python_code over HTTP (CWE-306)

Dear maintainer,

I am writing to report a critical vulnerability in mcp-python-interpreter (PyPI package,
latest release v1.2.5).

## Summary

The MCP tool run_python_code(code: str) executes user-supplied Python text in the server
process via eval() and exec() with __builtins__ fully exposed (server.py:66, 101-107). There
is no sandbox, no restricted builtins, no allowlist, and no timeout for inline mode. Any MCP
client or agent that can invoke run_python_code achieves arbitrary code execution in the
MCP server process, with the privileges of that process.

I verified this against a local v1.2.5 install: environment variables were disclosed,
/etc/passwd was readable, and command execution succeeded — all via read-only PoCs against
localhost. No third-party systems were contacted and no data was exfiltrated.

## Affected versions

v1.2.5 and all earlier versions. The code path is the documented default behavior and is
present in every release.

## Severity

Critical (proposed) — CVSS 3.1 9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H), applicable when the opt-in streamable-http transport is enabled and network-reachable. CWE-306 (Improper Authentication for Critical Function) primary; CWE-94 (code injection mechanism) secondary;
CWE-522 (Insufficiently Protected Credentials), CWE-73 (External Control of File Name or Path).

## Recommended fix

1. Remove in-process eval()/exec() of user input.
2. If code execution is required, run it in an isolated sandbox (container / VM / restricted
   subprocess) with a reduced __builtins__, an AST allowlist, resource limits, and a hard
   timeout.
3. Drop unnecessary supplementary groups (sudo, docker, libvirt, kvm) from the server account.

## Disclosure

Because no dedicated security contact or private reporting channel exists on the repository, I am
preparing a CNA submission (VulnCheck / VulDB / MITRE CVE form) as CNA of last resort. I
intend to follow a coordinated disclosure process once a contact channel is available
or a CVE is assigned. No fixed deadline is stated.

Please let me know the best address for security reports so I can share the full advisory
bundle (reproducible PoC, evidence, and fix recommendations) directly.

Thank you,
Teycir (github.com/Teycir)
