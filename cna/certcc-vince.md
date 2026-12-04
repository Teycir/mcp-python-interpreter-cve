# certcc/vince style intake — mcp-python-interpreter

For submission to CERT/CC or a CNA using the Vince intake template.

## Vulnerability

Code injection in mcp-python-interpreter MCP server: run_python_code executes user Python
text via eval()/exec() with full __builtins__ (intended feature); the vulnerability is missing authentication on the opt-in HTTP transport (CWE-306 primary, CWE-94 mechanism).

## Product

mcp-python-interpreter, v1.2.5 (verified at commit `0e7b72b`); earlier releases not individually verified

## Impact

Remote code execution in the MCP server process, with the privileges of the server process. Credential
disclosure, subprocess spawning, network egress; file-content access implied by unrestricted execution (only /etc/passwd metadata demonstrated)
(via docker/libvirt/kvm group membership).

## CVSS

9.8 Critical — AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H

## Reproduction

Call run_python_code with `import os, subprocess; print(dict(os.environ))`; observe
environment variables returned as the tool result.

## Contact

Vendor email identified (ethereal_ai@hotmail.com, pyproject.toml); notification sent 2026-11-28 with evidence bundle, awaiting response. Fix re-check 2026-12-03: upstream `main` still `0e7b72b`; unauthenticated `run_python_code` still reproduces (HTTP 200, `uid 1000`). Submitted as CNA of last resort.

Reporter: Teycir (github.com/Teycir)
