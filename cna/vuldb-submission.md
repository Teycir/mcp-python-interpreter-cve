# vuldb form fill — mcp-python-interpreter

For submission to VulDB (CNA).

## Title

mcp-python-interpreter: Code injection / RCE via run_python_code eval()+exec() with full builtins

## Product

mcp-python-interpreter (PyPI)

## Version

v1.2.5 (latest, verified at commit `0e7b72b`); earlier releases not individually verified

## Vulnerability class

Improper Authentication for Critical Function (CWE-306); Code Injection (CWE-94, execution mechanism)

## Description

The MCP tool run_python_code(code) executes user-supplied Python in the server process via
eval()/exec() with __builtins__ fully exposed, no sandbox, no allowlist, no timeout. Arbitrary
code execution as the server user.

## Impact

Unauthenticated remote code execution in the MCP server process, with the privileges of that process (root inside the tested container). Demonstrated: arbitrary code execution, environment-variable disclosure, subprocess execution, `/etc/passwd` metadata access (existence/readability — file *content* was not captured; content read is implied by unrestricted `open()` but not demonstrated).

## Severity

Critical, CVSS 3.1 9.8

## Reproduction

pip install mcp-python-interpreter==1.2.5; invoke run_python_code with
`import os; print(dict(os.environ))`; observe env vars in tool result.

## Reporter

Teycir (github.com/Teycir)

## References

https://github.com/yzfly/mcp-python-interpreter/blob/main/mcp_python_interpreter/server.py
