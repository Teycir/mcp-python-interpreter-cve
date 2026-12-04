# mcp-python-interpreter — Unauthenticated remote code execution via MCP streamable-HTTP transport (CWE-306)

`mcp-python-interpreter` exposes an MCP tool `run_python_code` that runs user-supplied Python
code in the server process via `eval()` + `exec()` with full `__builtins__`, no sandbox, no
allowlist, no timeout. The server also offers a `streamable-http` transport bound to
`0.0.0.0:8000` by default with **no authentication**, making the code-injection sink
reachable remotely when the HTTP transport is explicitly enabled (upstream default
verified at commit `0e7b72b` / v1.2.5, `main.py:50`).

| | |
|---|---|
| Package | `mcp-python-interpreter` (PyPI) |
| Source | `github.com/yzfly/mcp-python-interpreter` |
| Audited | v1.2.5, commit `0e7b72b901bab9a245865e0e334d4e8c6bee1699` (2026-11-27) |
| Affected | v1.2.5 (latest release at time of report) |
| Fixed in | none — upstream `main` unchanged at 2026-12-03 re-check (HEAD `0e7b72b`); no authentication added |
| Severity | Critical **when HTTP transport is enabled and exposed** — CVSS 3.1 **9.8 (proposed)** `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| Severity | Underlying code injection exists in stdio (default transport, local-only) — not scored separately as a remote vulnerability |
| CWE | CWE-306 (Missing Authentication for Critical Function) — primary; CWE-94 (Improper Control of Generation of Code) — execution mechanism; CWE-862 (Missing Authorization) — secondary |
| CVE | VulnCheck report `8c676574-0a9b-4e08-8039-a4196a3b75a3` submitted 2026-12-04; CVE ID pending |
| Reported by | Teycir ([github.com/Teycir](https://github.com/Teycir)) |
| Vendor contact | ethereal_ai@hotmail.com (author email in pyproject.toml) |
| Status | Unfixed; no CVE/GHSA exists for this package; VulnCheck submitted 2026-12-04 (report `8c676574-0a9b-4e08-8039-a4196a3b75a3`). Hardened end-to-end PoC verified through the real MCP streamable-HTTP transport (6/6 critical vectors PASS). Re-checked 2026-12-03: live unauthenticated `run_python_code` still reproduces at upstream HEAD. |

## Issue

`mcp_python_interpreter/server.py:519` exposes `run_python_code(code: str, ...)` as an MCP
tool. In the default `execution_mode="inline"`, `ReplSession.execute()` (lines 101-107) calls
`eval(code, self.locals)` then `exec(code, self.locals)`. `self.locals` is seeded with
`"__builtins__": builtins` (line 66), giving the attacker the complete Python standard
library. No sandbox, no restricted builtins, no allowlist, no timeout for inline mode.

`mcp_python_interpreter/main.py:35-104` — when `MCP_TRANSPORT=streamable-http`, the server
binds to `MCP_HOST:MCP_PORT` (default `0.0.0.0:8000`, `main.py:50` @ `0e7b72b`) with no authentication. No token,
API key, or access control is required to invoke any tool.

The default transport is **stdio** (local only). The HTTP transport is **opt-in** via
`MCP_TRANSPORT=streamable-http`. When enabled with the default bind `0.0.0.0:8000` (upstream default, `main.py:50` — verbatim source in `evidence/upstream_defaults_v1.2.5.txt`), the
code-execution sink is reachable remotely with no authentication.

**Vendor deployment default:** the upstream `Dockerfile` (@ `0e7b72b`, verbatim in
`evidence/upstream_dockerfile_v1.2.5.txt`) ships an image defaulting to
`MCP_TRANSPORT=streamable-http`, `MCP_HOST=0.0.0.0`, `EXPOSE 8000` for bifrost
MCP-registry compatibility — and sets `MCP_DISABLE_DNS_REBINDING_PROTECTION=true`.
For container deployments the unauthenticated exposure is the shipping default — **verified end-to-end**: image built from the pinned Dockerfile exploited with zero env overrides (PASS 8/8, `evidence/verified_run_dockerfile_default_20261128.txt`).

## Host-header validation (partial defense)

The MCP SDK ships a transport-security layer that validates Host headers. Testing confirmed:

| Host header | Result |
|---|---|
| `127.0.0.1:8000` (with port) | ACCEPTED |
| `127.0.0.1` (without port) | REJECTED (421) |
| `attacker.com` | REJECTED (421) |
| No Host header | ACCEPTED |

This provides partial protection against browser-based attacks but does **not** protect
against direct HTTP clients (curl, Python, custom tools) that send `Host: <ip>:<port>` or
no Host header. Note: this is a Host-header allowlist check, not a full DNS-rebinding
defense — it is bypassable by any non-browser client.

**Host-header validation bypass (direct clients):** The server accepts `Host: 127.0.0.1:8000`
even when the TCP connection targets a non-loopback IP (e.g., a Docker container IP). Any
direct HTTP client can satisfy the check by sending `Host: 127.0.0.1:8000` while connecting
to the target's actual address — the validation inspects the header, not the peer address.

## Reproduce

### End-to-end through the real MCP streamable-HTTP transport (definitive)

Run the hardened proof v4, which starts the server over HTTP in a Docker container,
then connects from a **separate Docker container** (separate network namespace) to
perform the MCP initialize handshake, list tools, and invoke `run_python_code` via
`tools/call`:

```
bash cve-submission/pocs/yzfly_hardened_mcp_http_proof_v4.sh
```

Expected: six counted confirmation checks PASS (initialize, tool exposure, RCE,
env disclosure, file metadata check, mitigation bypass) after a network-reachability
preflight, exit code 0.

**Reproduction environment:** the PoCs use `python:3.12-slim` Docker images (both
target and attacker), pin `mcp==1.28.1` inside the containers, verify the upstream
checkout is at commit `0e7b72b901bab9a245865e0e334d4e8c6bee1699` (v1.2.5), and mount
the source tree read-only into the target container. Remaining dependencies resolve
from the mounted source/`pyproject.toml`; the PoC installs only the MCP SDK explicitly.
Requires Docker; no KVM or host privileges needed.

**Remote accessibility:** The proof was verified from an isolated Docker container
(separate network namespace) connecting to the target container's IP, confirming the
vulnerability is reachable from a different network context.

Full working PoCs:
- `cve-submission/pocs/yzfly_hardened_mcp_dockerfile_default_proof.sh` — **vendor-default image proof**: builds upstream Dockerfile @ pinned commit, attacks with zero env overrides (canonical for the deployment-default claim)
- `cve-submission/pocs/yzfly_hardened_mcp_http_proof_v4.sh` — **canonical reproducer**: end-to-end through MCP streamable-HTTP (6 counted checks + reachability preflight, network-separated Docker containers, hash-matched transcript)
- `cve-submission/pocs/yzfly_hardened_mcp_http_proof_v4.py` — alternative implementation of the same PoC (no equivalent transcript)
- `cve-submission/pocs/yzfly_hardened_mcp_stdio_proof.py` — end-to-end through MCP stdio (4 vectors)
- `cve-submission/pocs/yzfly_severe_code_injection.py` — severe PoC (env disclosure, `/etc/passwd` metadata, group list)
- `cve-submission/pocs/yzfly_code_injection_cwe94.py` — base RCE PoC
- `cve-submission/pocs/exfil_listener.py` — auxiliary helper from earlier PoC iterations (loopback listener simulating an exfil target); not part of the definitive proof chain

All read-only: no data exfiltration, no host modification, no network egress beyond the
Docker network between containers.

## Scope

- **Affected:** v1.2.5 verified at commit `0e7b72b`; earlier releases not individually
  audited — the `eval`/`exec` path appears longstanding and is the documented default behavior.
- **Not a missing-feature issue:** `run_python_code` executing Python is the product's
  intended function; the vulnerability is that the opt-in HTTP transport exposes this
  critical function with **no authentication** and a default `0.0.0.0` bind
  (`main.py:35,50`). Whether this constitutes a vulnerability vs. an insecure-by-default
  deployment is for the CNA to decide; we report it as missing authentication on a
  safety-critical remote function.
- **Not mitigated by `MCP_ALLOW_SYSTEM_ACCESS=0`** — that flag only gates file tools and
  `save_as` path checks (`server.py:140-149`); it does **not** protect the inline
  `eval()`/`exec()` code path (`server.py:573-606`) and does **not** add authentication to
  the HTTP transport.
- **Transport exposure:** `streamable-http` binds to `0.0.0.0:8000` by default
  with no authentication (`sse` shares the same transport code path but was not
  separately tested). `stdio` transport is local-only.

## Fix

1. Remove in-process `eval()`/`exec()` of user input.
2. If code execution is required, run it in an isolated sandbox (container / VM / restricted
   subprocess) with a reduced `__builtins__`, an AST allowlist, resource limits, and a hard
   timeout.
3. Add authentication to the HTTP transport.
4. Do not bind to `0.0.0.0` by default; bind to `127.0.0.1` unless explicitly opted out.
5. Drop unnecessary supplementary groups (`sudo`, `docker`, `libvirt`, `kvm`) from the
   server account.
6. Strengthen Host-header validation to compare against the actual peer address, not
   just pattern-match localhost strings.

## Evidence

| Path | Contents |
|---|---|
| `cve-submission/advisory.md` | Full advisory: metadata, description, PoC, impact, fix |
| `cve-submission/attack-path-simple.md` | Plain-language attack narrative |
| `cve-submission/attacker-cost.md` | Attacker economics and triage context |
| `cve-submission/MANIFEST.txt` | sha256 of **all** repo files (except `.git/` and itself) — regenerate with `find . -type f ! -path './.git/*' ! -name MANIFEST.txt | sort | xargs sha256sum` from repo root, then prefix paths |
| `cve-submission/pocs/yzfly_hardened_mcp_dockerfile_default_proof.sh` | Builds vendor Dockerfile @ `0e7b72b`, verifies image env defaults, unauthenticated RCE from separate container — PASS 8/8 |
| `cve-submission/pocs/yzfly_hardened_mcp_http_proof_v4.sh` | **Canonical reproducer** — end-to-end MCP streamable-HTTP PoC; 6 counted checks + reachability preflight; hash-matched run transcript in `evidence/` |
| `cve-submission/pocs/yzfly_hardened_mcp_http_proof_v4.py` | Alternative implementation (no equivalent transcript) |
| `cve-submission/pocs/yzfly_hardened_mcp_stdio_proof.py` | End-to-end through MCP stdio (4 vectors) |
| `cve-submission/pocs/yzfly_severe_code_injection.py` | Severe PoC (env disclosure, `/etc/passwd` access, group list) |
| `cve-submission/pocs/yzfly_code_injection_cwe94.py` | Base RCE PoC |
| `cve-submission/pocs/exfil_listener.py` | Auxiliary helper (earlier exfil simulation); not part of the definitive chain |
| `REPRODUCE.md` | Complete reproduction environment: Docker setup, pinned commit, dependency inventory (`mcp>=1.8.0,<3` only + stdlib), expected output, known limitations |
| `report_20261127_212639.md` | Full assessment report |
| `evidence/upstream_dockerfile_v1.2.5.txt` | Verbatim upstream `Dockerfile` @ `0e7b72b`: image defaults to streamable-http on `0.0.0.0:8000`, `EXPOSE 8000`, `MCP_DISABLE_DNS_REBINDING_PROTECTION=true`. (Its comment mentions `fastmcp>=2.0.0` deps — a stale comment; the pinned `pyproject.toml` requires only `mcp>=1.8.0,<3`.) |
| `evidence/upstream_defaults_v1.2.5.txt` | Verbatim upstream source at pinned commit `0e7b72b`: transport default `stdio`, bind default `0.0.0.0:8000` (`main.py:35,50`), dependency spec |
| `evidence/` | Request/response **transcripts** (reconstructed status lines + selected headers + bodies — not raw wire captures), plus `verified_run_v4sh_20261128d.txt` (v4 PoC) and `verified_run_dockerfile_default_20261128.txt` (vendor-default image, PASS 8/8) run logs — banner `HARDENED PROOF v4`, records the exact PoC sha256 matching the distributed script, image digest `python@sha256:191083cd…`, Python 3.12.16, pip freeze, target log tail. Older transcripts archived under `evidence/archive/` (superseded labels/provenance) and `capture_http_traffic.*` capture scripts |

## Evidence limitations

The `evidence/http_request_*.txt` / `http_response_*.txt` files are request/response
**transcripts**: the capture scripts record the request bytes and **reconstruct** the
status line and selected headers rather than preserving raw wire bytes — these
are reconstructed HTTP transcripts, not packet captures. They demonstrate the
protocol exchange but are not packet-level captures. The `verified_run_v4sh_*.txt` log is
a terminal transcript of a live PoC run. For stronger evidence, re-run
`cve-submission/pocs/yzfly_hardened_mcp_http_proof_v4.sh` in your own environment and
preserve container logs, image digests, and raw HTTP dumps (e.g. `curl -v` or tcpdump).

## Timeline

| Date (UTC) | Event |
|---|---|
| 2026-11-27 | Audit of v1.2.5 @ `0e7b72b`; hardened PoC suite passes |
| 2026-11-28 01:11 | Vendor notice emailed to `ethereal_ai@hotmail.com` (sent copy `cna/vendor-notice-20261128T011131Z.eml`) |
| 2026-12-03 14:35 | Fix re-check: upstream `main` still `0e7b72b`; unauthenticated MCP `initialize` + `run_python_code` HTTP 200, unique token returned, `uid 1000`; no auth code added |
| **2026-12-04** | **VulnCheck submission received** — tracker `8c676574-0a9b-4e08-8039-a4196a3b75a3` (unauthenticated RCE via streamable-http, CWE-306 primary) |

## Disclosure

Vendor contact: ethereal_ai@hotmail.com (author email in pyproject.toml). No `SECURITY.md`
and no GitHub private vulnerability reporting exist on the repository. Vendor notification sent 2026-11-28 01:11 UTC to ethereal_ai@hotmail.com with the full evidence bundle attached; awaiting response, none received yet.
This bundle is prepared for submission to a CNA (VulnCheck / VulDB / MITRE CVE form). No third-party systems were contacted; all verification used read-only PoCs
against a local install with dummy data only. Remote accessibility was verified from an
isolated Docker container connecting to the target container's IP, confirming the
vulnerability is reachable from a different network context.
