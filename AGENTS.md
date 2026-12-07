# AGENTS.md

Entry point for agents working with `Teycir/mcp-python-interpreter-cve`. Machine-readable facts are in [`advisory.json`](advisory.json); this file says where things are and how to treat them. Facts come from this repository's own files and are current as of 2026-12-07.

## Summary

- **Title:** mcp-python-interpreter: unauthenticated RCE via MCP streamable-HTTP transport (CWE-306)
- **Product:** yzfly/mcp-python-interpreter (PyPI `mcp-python-interpreter`) (https://github.com/yzfly/mcp-python-interpreter)
- **Issue:** The `run_python_code` tool runs user-supplied Python via `eval()` + `exec()` with full `__builtins__`, no sandbox, no allowlist and no timeout. The `streamable-http` transport binds 0.0.0.0:8000 by default with no authentication, so the sink is remotely reachable when that transport is enabled.
- **Affected:** v1.2.5 (latest release at time of report), commit 0e7b72b901bab9a245865e0e334d4e8c6bee1699 (2026-11-27)
- **Fix status:** None: upstream main unchanged at the 2026-12-03 re-check (HEAD 0e7b72b); no authentication added
- **CVE:** No CVE/GHSA exists for this package (README)
- **Disclosure:** VulnCheck submitted 2026-12-04 (report 8c676574-0a9b-4e08-8039-a4196a3b75a3); CERT/CC and MITRE material in cna/
- **Status:** Unfixed; submitted to VulnCheck 2026-12-04; no CVE assigned.

## Findings

| ID | Finding | Severity | CVSS 3.1 | Status |
|---|---|---|---|---|
| - | Unauthenticated RCE via `run_python_code` on the streamable-HTTP transport | Critical | 9.8 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | Unfixed; hardened end-to-end PoC verified over the real transport (6/6 critical vectors) |

- Finding: Proposed score; applies when HTTP transport is enabled and exposed. The stdio default is local-only and not scored as remote.

## Where to look

Read in this order: `advisory.json`, `README.md`, `report_20261127_212639.md`.

| Path | Contents |
|---|---|
| `README.md` | Overview: timeline, findings table, reproduce steps |
| `REPRODUCE.md` | Reproduction steps |
| `report_20261127_212639.md` | Full technical report |
| `cna/` | CNA correspondence and submission drafts |
| `cve-submission/` | Pack submitted to the CNA (advisory, PoC copy, manifest) |
| `evidence/` | Captured transcripts and proof artifacts |

## Integrity

No checksum manifest at the top level or one level down.

## Rules

- `advisory.json` and this repository's files are the source of truth for CVE ID, CVSS and status. A null or empty CVE means none is recorded here. Never infer or invent a CVE ID or score. If another document (for example a profile README or an index) disagrees, report the discrepancy instead of choosing a side.
- Do not edit, rename or regenerate files covered by a checksum manifest, or archived/sent disclosure material (`evidence/`, `disclosure/`, signed manifests).
- PoCs are research artefacts for authorised testing of systems you own or have permission to test. Do not run them against third parties.
