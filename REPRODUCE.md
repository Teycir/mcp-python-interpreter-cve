# Reproduction environment

## Prerequisites

- Docker (any recent version; no KVM required — the PoC stubs nothing VM-related, it only
  runs the Python MCP server in a container)
- `git` (to verify the upstream checkout)
- The upstream source at the pinned commit:

```bash
git clone https://github.com/yzfly/mcp-python-interpreter
cd mcp-python-interpreter
git checkout 0e7b72b901bab9a245865e0e334d4e8c6bee1699   # tag: v1.2.5
export YZFLY_REPO=$PWD
```

## Vendor-default image proof (strongest evidence)

```bash
bash cve-submission/pocs/yzfly_hardened_mcp_dockerfile_default_proof.sh
```

Builds the upstream `Dockerfile` at the pinned commit into
`mcp-interpreter-upstream:v1.2.5`, launches it with **no environment overrides**,
verifies the image's env defaults (`MCP_TRANSPORT=streamable-http`,
`MCP_HOST=0.0.0.0`, `MCP_DISABLE_DNS_REBINDING_PROTECTION=true`), then runs the
unauthenticated MCP attack from a separate-network attacker container.
Expected: PASS 8/8. Note the builder resolves `mcp>=1.8.0,<3` to the latest 1.x/2.x
SDK (observed: mcp 2.3.0) — the finding holds across SDK versions.

## What the PoC does

`cve-submission/pocs/yzfly_hardened_mcp_http_proof_v4.sh` (or `.py`):

1. Verifies `$YZFLY_REPO` is at commit `0e7b72b901bab9a245865e0e334d4e8c6bee1699`.
2. Creates an isolated Docker network `mcp-v4-net`.
3. **Target container** (`python:3.12-slim`): `pip install mcp==1.28.1`, mounts the source
   read-only at `/app`, runs `python3 -m mcp_python_interpreter.main` with
   `MCP_TRANSPORT=streamable-http MCP_HOST=0.0.0.0 MCP_PORT=8000 MCP_JSON_RESPONSE=1`.
4. **Attacker container** (`python:3.12-slim`, separate network namespace): installs
   `mcp==1.28.1`, performs the MCP handshake / `tools/list` / `tools/call` over HTTP
   against the target container's bridge IP — no authentication.
5. A second target container with `MCP_ALLOW_SYSTEM_ACCESS=0` tests whether that flag
   mitigates the inline exec path (it does not).
6. Prints PASS/FAIL per vector, target pip freeze, image digest, container log tail,
   and the PoC script's own sha256. Cleans up containers/network on exit.

## Dependency inventory

Complete runtime dependencies of the target (from `pyproject.toml` @ `0e7b72b`):

```
dependencies = ["mcp>=1.8.0,<3"]   # PoC pins mcp==1.28.1
requires-python = ">=3.10"
```

`server.py` imports only the Python standard library plus the `mcp` SDK — no other
third-party packages are required. The PoC installs `mcp==1.28.1` explicitly inside both
containers; transitive dependencies (httpx, pydantic, starlette, etc.) are resolved by pip
and recorded via `pip freeze` in the run transcript.

## Expected result

```
RESULT: PASS — all confirmation vectors demonstrated the vulnerability.
  Passed: 6   Failed: 0
```

Vectors: HTTP reachable, MCP initialize (no auth), `run_python_code` in tools/list,
RCE (`id` → `uid=0(root)` inside the target container), env disclosure,
`/etc/passwd` metadata check, `MCP_ALLOW_SYSTEM_ACCESS=0` bypass.

## Known limitations

- Evidence HTTP files are **reconstructed transcripts**, not raw packet captures.
- The `/etc/passwd` check demonstrates metadata (exists/readable/size), not content.
- Execution is demonstrated inside the target container as its process user (root in the
  PoC image); host-level impact depends on deployment and is not claimed.
