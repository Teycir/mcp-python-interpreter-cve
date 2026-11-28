# VulnCheck submission — mcp-python-interpreter

Submit at `https://vulncheck.com/` (or via their CNA intake). Fields below are written for the
submission form.

## Product

mcp-python-interpreter (PyPI), GitHub: yzfly/mcp-python-interpreter

## Version

v1.2.5 (latest release, verified at commit `0e7b72b`); earlier releases not individually verified

## Vulnerability type

Missing Authentication for Critical Function (CWE-306) exposing MCP tool run_python_code (CWE-94 mechanism)

## Description

mcp-python-interpreter's run_python_code MCP tool runs user-supplied Python text in the server
process via eval()/exec() with full __builtins__, no sandbox, no allowlist, no timeout.
Arbitrary code execution as the server user; environment variables and subprocesses are
accessible, and file content readable by the server user is reachable in principle via
unrestricted `open()` (the PoC demonstrated `/etc/passwd` metadata only).

## Impact

Unauthenticated RCE in the MCP server process (privileges of the server process; root inside the tested container) — arbitrary code execution and env-var disclosure demonstrated; `/etc/passwd` metadata access demonstrated (content read implied by unrestricted execution, not captured).

CVSS 3.1: 9.8 Critical — AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H

## Reproduction

pip install mcp-python-interpreter==1.2.5; call run_python_code with
`import os, subprocess; print(dict(os.environ)); print(subprocess.check_output(["id"]).decode())`;
observe env vars and `uid=...` returned as the tool result.

## Reporter

Teycir (github.com/Teycir)

## References

https://github.com/yzfly/mcp-python-interpreter/blob/main/mcp_python_interpreter/server.py
