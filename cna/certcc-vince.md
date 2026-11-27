# certcc/vince style intake — mcp-python-interpreter

For submission to CERT/CC or a CNA using the Vince intake template.

## Vulnerability

Code injection in mcp-python-interpreter MCP server: run_python_code executes user Python
text via eval()/exec() with full __builtins__, no sandbox (CWE-94).

## Product

mcp-python-interpreter, v1.2.5 and all earlier versions

## Impact

Remote code execution on the host running the MCP server, as the server user. Credential
disclosure, arbitrary file read, subprocess spawning, network egress, container/VM escape
(via docker/libvirt/kvm group membership).

## CVSS

9.8 Critical — AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H

## Reproduction

Call run_python_code with `import os, subprocess; print(dict(os.environ))`; observe
environment variables returned as the tool result.

## Contact

No vendor security contact available. Submitted as CNA of last resort.

Reporter: Teycir (github.com/Teycir)
