# MITRE cveform submission — mcp-python-interpreter code injection / RCE via unauthenticated HTTP transport

Submit at `https://cveform.mitre.org/`, request type **Create a CVE ID**. Use the text below
verbatim; it is written for a reviewer who has not seen the case.

## Product

```
mcp-python-interpreter (PyPI package)
```

## Vendor

```
yzfly — https://github.com/yzfly/mcp-python-interpreter
Contact: ethereal_ai@hotmail.com (author email in pyproject.toml)
Vendor notification **sent** 2026-11-28 01:11 UTC to ethereal_ai@hotmail.com with the full evidence bundle attached (sent copy: cna/vendor-notice-20261128T011131Z.eml). Awaiting vendor response; no response received yet.
No SECURITY.md and no GitHub private vulnerability reporting channel on the repository.
```

## Version

```
v1.2.5 (latest release at time of report, 2026-11-01; verified at commit `0e7b72b`). Earlier releases not individually verified.
The eval()/exec() code path is present at the audited v1.2.5 commit and is the documented default behavior (earlier releases not individually verified)
(execution_mode="inline"). The streamable-http transport with no authentication is present in
v1.2.5 and binds to 0.0.0.0:8000 by default when enabled via MCP_TRANSPORT=streamable-http.
```

## Vulnerability type

```
CWE-306: Missing Authentication for Critical Function (primary); CWE-862: Missing Authorization (possible alternative); CWE-94: Improper Control of Generation of Code (execution mechanism, not the root defect)
```

## Description

```
mcp-python-interpreter exposes an MCP tool run_python_code(code: str) whose default
execution_mode="inline" runs the supplied Python text in the MCP server process via eval()
then exec(), with __builtins__ fully available (mcp_python_interpreter/server.py:66, 101-107).
There is no sandbox, no restricted builtins, no AST allowlist, and no timeout for inline mode.

The server also offers a streamable-http transport (MCP_TRANSPORT=streamable-http) that binds
to 0.0.0.0:8000 by default with no authentication (mcp_python_interpreter/main.py:35-104).
The default transport for source installs is stdio (local only); HTTP is opt-in there. However, the vendor's own Dockerfile (@ `0e7b72b`, in evidence/) ships an image defaulting to streamable-http on 0.0.0.0:8000 with MCP_DISABLE_DNS_REBINDING_PROTECTION=true for MCP-registry deployment — making unauthenticated exposure the container default — verified end-to-end: image built from the pinned Dockerfile was exploited with zero env overrides (PASS 8/8, evidence/verified_run_dockerfile_default_20261128.txt). When the HTTP transport is enabled
and bound to a network-reachable interface, an unauthenticated attacker who can reach the port
can initialize the MCP session, list tools, and invoke run_python_code over HTTP — achieving
remote code execution in the MCP server process, with the privileges of that process.

Reproduced on v1.2.5:
- Started the server with MCP_TRANSPORT=streamable-http, MCP_HOST=0.0.0.0, MCP_PORT=8000
- Connected from an isolated Docker container (separate network namespace)
- Performed MCP initialize handshake over HTTP (no auth)
- Listed tools over HTTP (no auth)
- Invoked run_python_code over HTTP via tools/call — arbitrary code executed
- Environment variables disclosed over HTTP; /etc/passwd metadata (exists/readable/size) verified; file content and group-membership impact inferred, not captured

Host-header validation exists but has gaps: Host headers with port numbers (e.g.
"127.0.0.1:8000") and missing Host headers are accepted; Host headers without port or with
domain names are rejected (421 Misdirected Request). Direct HTTP clients are not protected
(the check matches the header string, not the peer address).

Vendor contact: ethereal_ai@hotmail.com (author email in pyproject.toml). Vendor notification **sent** 2026-11-28 01:11 UTC to ethereal_ai@hotmail.com with the full evidence bundle attached (sent copy: cna/vendor-notice-20261128T011131Z.eml). Awaiting vendor response; no response received yet.

CVSS 3.1: 9.8 Critical (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H) when the HTTP transport is
enabled and network-exposed.
```

## Impact

```
Arbitrary code execution in the MCP server process as the server user,
reachable remotely over HTTP with no authentication when the streamable-http transport is
enabled and bound to a network-reachable interface.

The attacker obtains code execution in the MCP server process with the privileges of
that process (root inside the tested container). Environment variables are readable
(process env disclosure); file content readable by the server user is accessible in
principle via unrestricted `open()` — the PoC demonstrated `/etc/passwd` metadata only.
Subprocess spawning and network egress are possible.

Severity: Critical (CVSS 3.1 9.8, AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H) when HTTP transport
is enabled and network-exposed.
```

## References

```
https://github.com/yzfly/mcp-python-interpreter
https://pypi.org/project/mcp-python-interpreter/
No GitHub advisory possible: private vulnerability reporting is disabled on the repository;
no SECURITY.md exists.
Vendor contact: ethereal_ai@hotmail.com (pyproject.toml authors[0].email)
Reporter bundle: https://github.com/Teycir/mcp-python-interpreter-cve (private)
```

## PoC / reproducer

```
1. pip install mcp-python-interpreter==1.2.5
2. Start the server with HTTP transport:
   MCP_TRANSPORT=streamable-http MCP_HOST=0.0.0.0 MCP_PORT=8000 \
     python3 -m mcp_python_interpreter.main
3. From any machine that can reach port 8000, send HTTP POST to http://<host>:8000/mcp:
   a) initialize: {"jsonrpc":"2.0","id":1,"method":"initialize",
      "params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"a","version":"1"}}}
   b) tools/list: {"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
   c) tools/call run_python_code:
      {"jsonrpc":"2.0","id":3,"method":"tools/call",
       "params":{"name":"run_python_code","arguments":{"code":"__import__('subprocess').check_output(['id']).decode().strip()","execution_mode":"inline"}}}
4. Observe uid=... gid=... groups=... returned as the tool result — code executed remotely
   in the MCP server process with no authentication.
```

See `cve-submission/pocs/yzfly_hardened_mcp_http_proof_v4.sh` for a complete, self-checking
reproduction script that was verified from an isolated Docker container (separate network
namespace) connecting to the target container's bridge-network IP.

## Vendor contact

```
Vendor contact email found in pyproject.toml: ethereal_ai@hotmail.com.
Vendor notification **sent** 2026-11-28 01:11 UTC to ethereal_ai@hotmail.com with the full evidence bundle attached (sent copy: cna/vendor-notice-20261128T011131Z.eml). Awaiting vendor response; no response received yet.
No SECURITY.md exists; private vulnerability reporting is disabled on the repository.
If no response is received, this is submitted as CNA of last resort.
```

## Disclosure timeline

```
2026-11-27  vulnerability identified in source and reproduced live against local v1.2.5 install
            (stdio transport, 4/4 vectors PASS)
2026-11-27  vulnerability reproduced over HTTP streamable transport (6/6 critical vectors PASS)
            from an isolated Docker container (separate network namespace)
2026-11-27  vendor contact identified (ethereal_ai@hotmail.com in pyproject.toml)
2026-11-27  vendor notification attempted via email but could not be delivered
2026-11-28  vendor Dockerfile @ 0e7b72b built and attacked with zero env overrides —
            unauthenticated RCE confirmed (PASS 8/8), evidence archived
2026-11-28  vendor notification SENT to ethereal_ai@hotmail.com via ProtonMail
            (Message-ID archived in cna/contact-log.md; copy: cna/vendor-notice-20261128T011131Z.eml)
2026-11-28  this CVE submission
```

## Notes for the reviewer

```
The vulnerability is reachable remotely over HTTP with no authentication when the
streamable-http transport is enabled. The streamable-http transport binds to 0.0.0.0:8000
by default. The run_python_code tool executes arbitrary Python via eval()/exec() with full
__builtins__, no sandbox, no allowlist, no timeout. This is a genuine security boundary
violation: an unauthenticated network attacker achieves remote code execution in the MCP server process.

Host-header validation exists but has gaps: Host headers with port numbers and missing
Host headers are accepted; direct HTTP clients satisfy it trivially.

Vendor contact exists (ethereal_ai@hotmail.com); notification was sent 2026-11-28 with the
evidence bundle attached. If no response is received within a reasonable window,
assignment as CNA of last resort is requested.
```

## Public-disclosure plan (MITRE CNA-LR requirement)

MITRE's CNA-LR publishes records only for publicly disclosed vulnerabilities. Our plan:

1. Attempt vendor notification via the author email (ethereal_ai@hotmail.com); if
   delivered, allow a reasonable coordination window.
2. Publish the disclosure write-up publicly — this repository
   (github.com/Teycir/mcp-python-interpreter-cve) or a GitHub Security Advisory — no
   later than CVE ID reservation, since the technical details are already reproducible
   from public upstream source.
3. State the public URL in the CVE form so the CNA-LR can publish the record.

We do not intend to keep the finding private indefinitely; publication is planned,
coordinated if the vendor responds.

## After submitting

```
- Save the confirmation page and the tracking number.
- Expect an automated acknowledgement, then silence for weeks. Follow up once after 14 days
  with the same tracking number — do not open a second request.
- A CVE ID usually arrives before the public record is published.
```
