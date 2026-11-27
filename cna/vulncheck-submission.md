# VulnCheck submission — mcp-python-interpreter

Submit at `https://vulncheck.com/` (or via their CNA intake). Fields below are written for the
submission form.

## Product

mcp-python-interpreter (PyPI), GitHub: yzfly/mcp-python-interpreter

## Version

v1.2.5 (latest release) and all earlier versions

## Vulnerability type

Code Injection (CWE-94) via MCP tool run_python_code

## Description

mcp-python-interpreter's run_python_code MCP tool runs user-supplied Python text in the server
process via eval()/exec() with full __builtins__, no sandbox, no allowlist, no timeout.
Arbitrary code execution as the server user; environment variables, arbitrary files, and
subprocesses are accessible. Server account held sudo/docker/libvirt/kvm groups (container/VM
escape surface).

## Impact

Full host compromise as the server user — credential disclosure via env vars, file read, code
execution, container/VM escape.

CVSS 3.1: 9.8 Critical — AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H

## Reproduction

pip install mcp-python-interpreter==1.2.5; call run_python_code with
`import os, subprocess; print(dict(os.environ)); print(subprocess.check_output(["id"]).decode())`;
observe env vars and `uid=...` returned as the tool result.

## Reporter

Teycir (github.com/Teycir)

## References

https://github.com/yzfly/mcp-python-interpreter/blob/main/mcp_python_interpreter/server.py
