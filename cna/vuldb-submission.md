# vuldb form fill — mcp-python-interpreter

For submission to VulDB (CNA).

## Title

mcp-python-interpreter: Code injection / RCE via run_python_code eval()+exec() with full builtins

## Product

mcp-python-interpreter (PyPI)

## Version

v1.2.5 (latest), all earlier versions affected

## Vulnerability class

Code Injection (CWE-94)

## Description

The MCP tool run_python_code(code) executes user-supplied Python in the server process via
eval()/exec() with __builtins__ fully exposed, no sandbox, no allowlist, no timeout. Arbitrary
code execution as the server user.

## Impact

Full host compromise; credential disclosure via environment variables; arbitrary file read;
subprocess spawning; network egress; container/VM escape (docker/libvirt/kvm groups).

## Severity

Critical, CVSS 3.1 9.8

## Reproduction

pip install mcp-python-interpreter==1.2.5; invoke run_python_code with
`import os; print(dict(os.environ))`; observe env vars in tool result.

## Reporter

Teycir (github.com/Teycir)

## References

https://github.com/yzfly/mcp-python-interpreter/blob/main/mcp_python_interpreter/server.py
