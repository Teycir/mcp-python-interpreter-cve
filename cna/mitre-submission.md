# MITRE cveform submission — mcp-python-interpreter code injection / RCE

Submit at `https://cveform.mitre.org/`, request type **Create a CVE ID**. Use the text below
verbatim; it is written for a reviewer who has not seen the case.

## Product

```
mcp-python-interpreter (PyPI package)
```

## Vendor

```
yzfly — https://github.com/yzfly/mcp-python-interpreter
Contact attempted: none available — no SECURITY.md, no GitHub private vulnerability reporting
channel on the repository, no published security contact.
```

## Version

```
v1.2.5 (latest release at time of report, 2026-11-01) and all earlier versions.
The eval()/exec() code path is present in every release and is the documented default behavior
(execution_mode="inline").
```

## Vulnerability type

```
CWE-94: Improper Control of Generation of Code ("Code Injection")
Secondary: CWE-522: Insufficiently Protected Credentials
Secondary: CWE-73: External Control of File Name or Path
```

## Description

```
mcp-python-interpreter exposes an MCP tool run_python_code(code: str) whose default
execution_mode="inline" runs the supplied Python text in the MCP server process via eval()
then exec(), with __builtins__ fully available (mcp_python_interpreter/server.py:66, 101-107).
There is no sandbox, no restricted builtins, no AST allowlist, and no timeout for inline mode.

Any MCP client or agent that can invoke run_python_code achieves arbitrary code execution on
the host as the server user — including reading environment variables (API keys, tokens),
reading arbitrary files, and spawning processes.

Reproduced on v1.2.5: arbitrary Python executed in-process; environment variables returned;
/etc/passwd readable; supplementary groups included sudo, docker, libvirt, kvm.

No private reporting channel exists on the upstream repository.
```

## Impact

```
Arbitrary code execution in the MCP server process = full host compromise as the server user.
Credentials (LLM API keys, cloud credentials, database passwords) are disclosed via environment
variables; files (~/.ssh/id_rsa, .env, source code) are readable; subprocess spawning and
network egress are possible. The server account's docker/libvirt/kvm group membership enables
container and VM escape.
Severity: Critical (CVSS 3.1 9.8, AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).
```

## References

```
https://github.com/yzfly/mcp-python-interpreter
https://pypi.org/project/mcp-python-interpreter/
No GitHub advisory possible: private vulnerability reporting is disabled on the repository;
no SECURITY.md exists.
Reporter bundle: https://github.com/Teycir/mcp-python-interpreter-cve (private)
```

## PoC / reproducer

```
1. pip install mcp-python-interpreter==1.2.5
2. Start the MCP server on stdio, or import run_python_code from
   mcp_python_interpreter.server and call it directly.
3. Supply code such as:
   import os, subprocess
   print(dict(os.environ))
   print(os.access("/etc/passwd", os.R_OK))
   print(subprocess.check_output(["id"]).decode())
4. Observe environment variables, file readability, and command output returned as the tool
   result — code executed in the server process.
```

## Vendor contact

```
No private reporting channel exists: no SECURITY.md, private vulnerability reporting disabled
on the repository, and no published security contact email. No vendor notification attempted;
this is submitted as CNA of last resort.
```

## Disclosure timeline

```
2026-11-27  vulnerability identified in source and reproduced live against local v1.2.5 install
2026-11-27  this CVE submission
```

## Notes for the reviewer

```
The upstream repository has no security contact and no private reporting channel. The
vulnerability is in the documented default behavior of the run_python_code MCP tool and is
present in the latest release v1.2.5. Assignment as CNA of last resort is requested.
```

## After submitting

```
- Save the confirmation page and the tracking number.
- Expect an automated acknowledgement, then silence for weeks. Follow up once after 14 days
  with the same tracking number — do not open a second request.
- A CVE ID usually arrives before the public record is published.
```
