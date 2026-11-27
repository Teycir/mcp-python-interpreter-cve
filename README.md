# mcp-python-interpreter — Inline code injection / RCE via eval() + exec() with full builtins

`mcp-python-interpreter`'s `run_python_code` tool passes the user-controlled `code` argument to
`eval()` and `exec()` in-process with `__builtins__` fully exposed. No sandbox, no restricted
builtins, no allowlist, no timeout for inline mode. Arbitrary Python code executes in the MCP
server process — full host compromise as the server user.

| | |
|---|---|
| Package | `mcp-python-interpreter` (PyPI) |
| Source | `github.com/yzfly/mcp-python-interpreter` |
| Audited | v1.2.5, commit `0e7b72b` (2026-11-27) |
| Affected | v1.2.5 (latest release at time of report) |
| Fixed in | none — upstream has not responded |
| Severity | Critical — CVSS 3.1 **9.8** `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| CWE | CWE-94, CWE-522, CWE-73, CWE-672 |
| CVE | none assigned yet — submission in progress |
| Reported by | Teycir ([github.com/Teycir](https://github.com/Teycir)) |
| Status | Unfixed; no CVE/GHSA exists for this package; ready for CNA submission. Hardened end-to-end PoC verified through the real MCP stdio transport (4/4 vectors PASS). |

## Issue

`mcp_python_interpreter/server.py:519` exposes `run_python_code(code: str, ...)` as an MCP
tool. In the default `execution_mode="inline"`, `ReplSession.execute()` (lines 101-107) calls
`eval(code, self.locals)` then `exec(code, self.locals)`. `self.locals` is seeded with
`"__builtins__": builtins` (line 66), giving the attacker the complete Python standard library.
There is no sandbox, no `__builtins__` restriction, no AST allowlist, and no timeout for inline
mode (docstring line 79: "not enforced for inline execution").

Because inline execution runs in the MCP server process itself, an MCP client or agent that can
call `run_python_code` achieves arbitrary code execution on the host as the server user. The
server user here carried supplementary groups `sudo`, `docker`, `libvirt`, `kvm` — a container
and VM escape surface.

## Reproduce

### Direct (in-process)

1. Install the package:
   ```
   pip install mcp-python-interpreter==1.2.5
   ```
2. Import and call `run_python_code(code=..., execution_mode="inline")` directly, or start
the MCP server on stdio and invoke the tool via `tools/call`.
3. Observe code executing in the server process.

### End-to-end through the real MCP stdio transport (definitive)

Run the hardened proof, which starts the server as a subprocess, performs the MCP
initialize handshake, lists tools, and invokes `run_python_code` via `tools/call`:

```
python3 cve-submission/pocs/yzfly_hardened_mcp_stdio_proof.py
```

Expected: all critical confirmation vectors PASS (RCE, env disclosure, file read, group
escape surface, mitigation-ineffective) and exit code 0. Additional vectors confirm
cloud credential readability, Docker socket reachability, and SSH key readability.

Full working PoCs:
- `cve-submission/pocs/yzfly_hardened_mcp_stdio_proof.py` — end-to-end through MCP stdio (9 vectors, definitive)
- `cve-submission/pocs/yzfly_severe_code_injection.py` — severe PoC (env, `/etc/passwd`, groups)
- `cve-submission/pocs/yzfly_code_injection_cwe94.py` — base RCE PoC

All read-only: no data exfiltration, no host modification, no network egress beyond the
local stdio pipe.

## Scope

- **Affected:** v1.2.5 and all earlier releases — the `eval`/`exec` path is present in every
  version and is the documented, default behavior.
- **Not a configuration issue:** the vulnerable code path has no flag to disable it; `save_as`
  and `MCP_ALLOW_SYSTEM_ACCESS` only gate file tools, not inline code execution.
- **Root cause:** user-controlled text reaches `eval()`/`exec()` with full builtins in the
  server process.

## Fix

Run untrusted code only in an isolated sandbox:

1. Never `eval()`/`exec()` user input in the MCP server process.
2. If code execution is required, run it in a restricted subprocess/container with a reduced
   `__builtins__`, an AST allowlist, no `__import__`/`open`/`eval`/`exec`, resource limits, and
   a hard timeout.
3. Drop unnecessary supplementary groups (`sudo`, `docker`, `libvirt`, `kvm`) from the server
   account to shrink the container/VM escape surface.

## Evidence

| Path | Contents |
|---|---|
| `cve-submission/advisory.md` | Full advisory: metadata, description, PoC, impact, fix |
| `cve-submission/attack-path-simple.md` | Plain-language attack narrative |
| `cve-submission/attacker-cost.md` | Attacker economics and triage context |
| `cve-submission/MANIFEST.txt` | sha256 of the submission pack |
| `cve-submission/pocs/yzfly_hardened_mcp_stdio_proof.py` | Definitive end-to-end PoC v2: MCP stdio handshake + tools/call → code injection via eval()+exec(), 9 confirmation vectors (RCE, env disclosure, file read, SSH key, cloud creds, Docker socket, group escape surface, mitigation-ineffective), PASS/FAIL self-check |
| `cve-submission/pocs/yzfly_severe_code_injection.py` | Severe PoC (env disclosure, `/etc/passwd` read, group list) |
| `report_20261127_212639.md` | Full assessment report |

## Disclosure

No private reporting channel exists on `yzfly/mcp-python-interpreter` (no `SECURITY.md`, no
GitHub private vulnerability reporting). This bundle is prepared for submission to a CNA
(VulnCheck / VulDB / MITRE CVE form). No third-party systems were contacted; all verification
used read-only PoCs against a local install with dummy data only.
