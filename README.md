# mcp-python-interpreter — Remote Code Execution via unauthenticated MCP streamable-HTTP transport (CWE-94)

`mcp-python-interpreter` exposes an MCP tool `run_python_code` that runs user-supplied Python
code in the server process via `eval()` + `exec()` with full `__builtins__`, no sandbox, no
allowlist, no timeout. The server also offers a `streamable-http` transport bound to
`0.0.0.0:8000` by default with **no authentication**, making the code-injection sink
reachable remotely.

| | |
|---|---|
| Package | `mcp-python-interpreter` (PyPI) |
| Source | `github.com/yzfly/mcp-python-interpreter` |
| Audited | v1.2.5, commit `0e7b72b` (2026-11-27) |
| Affected | v1.2.5 (latest release at time of report) |
| Fixed in | none — upstream has not responded |
| Severity | Critical — CVSS 3.1 **9.8** `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| CWE | CWE-94 |
| CVE | none assigned yet — submission in progress |
| Reported by | Teycir ([github.com/Teycir](https://github.com/Teycir)) |
| Vendor contact | ethereal_ai@hotmail.com (author email in pyproject.toml) |
| Status | Unfixed; no CVE/GHSA exists for this package; ready for CNA submission. Hardened end-to-end PoC verified through the real MCP streamable-HTTP transport (6/6 critical vectors PASS). |

## Issue

`mcp_python_interpreter/server.py:519` exposes `run_python_code(code: str, ...)` as an MCP
tool. In the default `execution_mode="inline"`, `ReplSession.execute()` (lines 101-107) calls
`eval(code, self.locals)` then `exec(code, self.locals)`. `self.locals` is seeded with
`"__builtins__": builtins` (line 66), giving the attacker the complete Python standard
library. No sandbox, no restricted builtins, no allowlist, no timeout for inline mode.

`mcp_python_interpreter/main.py:35-104` — when `MCP_TRANSPORT=streamable-http`, the server
binds to `MCP_HOST:MCP_PORT` (default `0.0.0.0:8000`) with no authentication. No token,
API key, or access control is required to invoke any tool.

An unauthenticated attacker who can reach the port can initialize the MCP session, list
tools, and invoke `run_python_code` over HTTP — achieving remote code execution on the host
as the server user.

## Reproduce

### End-to-end through the real MCP streamable-HTTP transport (definitive)

Run the hardened proof v3, which starts the server over HTTP, performs the MCP
initialize handshake, lists tools, and invokes `run_python_code` via `tools/call`:

```
python3 cve-submission/pocs/yzfly_hardened_mcp_http_proof_v3.py
```

Expected: all 6 critical confirmation vectors PASS (HTTP reachable, initialize over HTTP,
tool exposure, RCE, env disclosure, file read, group escape surface) and exit code 0.

Full working PoCs:
- `cve-submission/pocs/yzfly_hardened_mcp_http_proof_v3.py` — end-to-end through MCP streamable-HTTP (6 critical vectors, definitive)
- `cve-submission/pocs/yzfly_hardened_mcp_stdio_proof.py` — end-to-end through MCP stdio (4 vectors)
- `cve-submission/pocs/yzfly_severe_code_injection.py` — severe PoC (env, `/etc/passwd`, groups)
- `cve-submission/pocs/yzfly_code_injection_cwe94.py` — base RCE PoC

All read-only: no data exfiltration, no host modification, no network egress beyond the
local loopback pipe to the server subprocess.

## Scope

- **Affected:** v1.2.5 and all earlier releases — the `eval`/`exec` path is present in every
  version and is the documented, default behavior.
- **Not a configuration issue:** the vulnerable code path has no flag to disable it.
- **Not mitigated by `MCP_ALLOW_SYSTEM_ACCESS=0`** — that flag only gates file tools and
  `save_as` path checks (`server.py:140-149`); it does **not** protect the inline
  `eval()`/`exec()` code path (`server.py:573-606`) and does **not** add authentication to
  the HTTP transport.
- **Transport exposure:** `streamable-http` (and `sse`) bind to `0.0.0.0:8000` by default
  with no authentication. `stdio` transport is local-only.

## Fix

1. Remove in-process `eval()`/`exec()` of user input.
2. If code execution is required, run it in an isolated sandbox (container / VM / restricted
   subprocess) with a reduced `__builtins__`, an AST allowlist, resource limits, and a hard
   timeout.
3. Add authentication to the HTTP transport.
4. Do not bind to `0.0.0.0` by default; bind to `127.0.0.1` unless explicitly opted out.
5. Drop unnecessary supplementary groups (`sudo`, `docker`, `libvirt`, `kvm`) from the
   server account.

## Evidence

| Path | Contents |
|---|---|
| `cve-submission/advisory.md` | Full advisory: metadata, description, PoC, impact, fix |
| `cve-submission/attack-path-simple.md` | Plain-language attack narrative |
| `cve-submission/attacker-cost.md` | Attacker economics and triage context |
| `cve-submission/MANIFEST.txt` | sha256 of the submission pack |
| `cve-submission/pocs/yzfly_hardened_mcp_http_proof_v3.py` | Definitive end-to-end PoC v3: MCP streamable-HTTP handshake + tools/call → code injection via eval()+exec(), 6 critical confirmation vectors (HTTP reachable, initialize, tool exposure, RCE, env disclosure, file read, group escape surface), PASS/FAIL self-check |
| `cve-submission/pocs/yzfly_hardened_mcp_stdio_proof.py` | End-to-end through MCP stdio (4 vectors) |
| `cve-submission/pocs/yzfly_severe_code_injection.py` | Severe PoC (env disclosure, `/etc/passwd` read, group list) |
| `cve-submission/pocs/yzfly_code_injection_cwe94.py` | Base RCE PoC |
| `report_20261127_212639.md` | Full assessment report |

## Disclosure

Vendor contact: ethereal_ai@hotmail.com (author email in pyproject.toml). No `SECURITY.md`
and no GitHub private vulnerability reporting exist on the repository. This bundle is
prepared for submission to a CNA (VulnCheck / VulDB / MITRE CVE form). Vendor notification
will be attempted via the listed email before CNA submission. No third-party systems were
contacted; all verification used read-only PoCs against a local install with dummy data only.
