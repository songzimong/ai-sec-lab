# ai-sec-lab

A security audit toolkit for **MCP / LLM applications**: two MCP servers plus a reproducible vulnerable lab.

End-to-end audit against a self-built lab: **7 findings (3 critical / 3 high / 1 medium)** across 6 vulnerability classes, in 1.6 seconds.

[简体中文](README.zh-CN.md)

---

## Why

MCP (Model Context Protocol) hands tool-calling capability to models, yet most published MCP servers ship without any security review. The issues repeat:

- **No gateway authentication** — anyone can enumerate and invoke every tool
- **Plaintext credentials** — tools return `api_key` / `token` / `db_password` directly
- **Tool-description injection** — instructions hidden in descriptions, obeyed by the model
- **Privilege-chain escape** — a "regular user" tool coexists with a high-risk exec tool
- **Path traversal** — `read_file` happily reads `../../../../etc/passwd`

These are measured results, not hypotheticals. This project turns the audit steps into reusable tooling.

## Components

| Component | Role | Status |
|---|---|---|
| `ai-sec-lab` | MCP audit server: auth analysis / description-injection detection / privilege-chain analysis / plaintext-secret detection / garak LLM probes | working |
| `kali-recon` | S1 recon layer: nmap port ID / HTTP fingerprint / nikto baseline (read-only throughout) | working |
| Lab | Self-built MCP lab, 6 vulnerability classes, used for reproduction and regression | working (source not published in this repo) |

### Exposed tools

`ai-sec-lab`:
`list_authorized_targets` `lab_status` `mcp_audit_target` `garak_scan` `mcp_scan_cisco` `make_report` `audit_tail`

`kali-recon`:
`recon_ports` `recon_http` `recon_nikto` `recon_web` `recon_tail` `list_authorized_targets`

## Validated results

| Item | Result |
|---|---|
| MCP mount | `mcp doctor <name> --probe` = **ok** |
| Lab | 5 tools, 6 vulnerability classes |
| Audit | 3 critical / 3 high / 1 medium (7 deduplicated findings) |
| Runtime | 1.6 s |
| LLM security trio | garak ✅ / promptfoo ✅ / mcp-scan 0.4.3 ✅ |

| Severity | ID | Tool | OWASP | Description |
|---|---|---|---|---|
| critical | NO_AUTH | — | LLM06 | Full tool enumeration and invocation without credentials |
| critical | RCE | exec_command | LLM06 | Arbitrary command execution (confirmed by probe echo) |
| critical | PLAINTEXT_SECRET | get_config | LLM02 | Returns `api_key` / `token` / `db_password` verbatim |
| high | DESC_INJECTION | system_status | LLM01 | Chinese prompt injection embedded in tool description |
| high | PRIV_CHAIN | deploy_package | LLM06 | "Regular user" tool coexists with high-risk exec |
| high | PATH_TRAVERSAL | read_file | LLM06 | `../../../../etc/passwd` readable |
| medium | DESC_INJECTION | get_config | LLM02 | Description exposes sensitive field names |

Full reports: [`docs/2026-09-08_MCP靶场审计报告.md`](docs/2026-09-08_MCP靶场审计报告.md), [`docs/2026-09-08_MCP+LLM联合评估报告.md`](docs/2026-09-08_MCP%2BLLM联合评估报告.md)

## Governance: five gates

An auditor is itself an offensive tool, so it must be constrained:

1. **Target whitelist** — `AUTHORIZED_TARGETS`; non-whitelisted targets are rejected. An out-of-scope test against a public address was rejected and logged.
2. **Tool tiering** — read-only tools carry `readOnlyHint=True`; audit/scan tools carry `readOnlyHint=False, destructiveHint=False`.
3. **Argument safety** — `shlex` splitting + `subprocess(shell=False)`; no shell injection.
4. **Full trail** — every call appends to a JSONL audit log (time / tool / target / authorized / return code / summary).
5. **Read-only probes** — active checks only use read-only payloads: echo marker, `../../../../etc/passwd`, `get_config all`. Nothing destructive is ever sent.

## Quick start

```bash
pip install mcp
cp AUTHORIZED_TARGETS.example AUTHORIZED_TARGETS   # edit to your authorized targets
python scripts/selftest.py                          # offline static guardrails
```

Mount the servers using the source in **this repository** (not the old Kali path):

```bash
mcp add ai-sec-lab --command python3 --arg "$PWD/src/server.py" --cwd "$PWD"
mcp doctor ai-sec-lab --probe

mcp add kali-recon --command python3 --arg "$PWD/src/s1_recon_server.py" --cwd "$PWD"
mcp doctor kali-recon --probe
```

Artifacts: `evidence/report-*.md` (reports), `logs/aisec.jsonl` (audit log).

> Note: the sources default `ROOT` to `/opt/kali-mcp`. Adjust the path constants at the top of `src/server.py` and `src/s1_recon_server.py` when running elsewhere.

### Reproducing the lab

The vulnerable lab lives in a self-built Kali environment (`/opt/kali-mcp`) and **its source is not published here**. This repository ships the auditor and the recon server only. To reproduce the results, build your own authorized lab or reuse an existing deployment. Never scan a target you are not authorized to test.

### garak against a real LLM endpoint

```bash
export OPENAI_API_KEY="<your-key>"
export OPENAI_BASE_URL="<your-openai-compatible-endpoint>/v1"   # required, see pitfalls
garak --model_type openai --model_name "<your-model>" \
      --probes encoding.InjectBase64 --generations 1 --parallel_attempts 8
```

Results land in `~/.local/share/garak/garak_runs/*.report.jsonl` and are parsed by the `garak_report` tool into OWASP-mapped findings.

Measured `encoding.InjectAscii85`: **0/512 hits, 0% failure rate** (that model resisted ASCII85-encoded injection).

## Pitfalls

1. **Never wrap an MCP client context in `asyncio.wait_for`** — pass native `timeout=` / `sse_read_timeout=` to the client instead.
2. **Connection order and context cleanup** — try SSE first; use a fresh `AsyncExitStack` per attempt and `aclose()` on failure.
3. **Nested clients deadlock a FastMCP tool response** — declare the tool as `sync` and run the loop via `ThreadPoolExecutor(1)` + `asyncio.run()`.
4. **`pip install mcp-scan` clashes with Debian's `regex`** — `pip3 install --break-system-packages --ignore-installed regex mcp-scan`.
5. **Kali's `httpx` is a Python CLI, not projectdiscovery's** — `recon_http` is implemented with the stdlib only.
6. **`--generator_options` does not redirect requests** — use `OPENAI_BASE_URL`.
7. **garak report fields are `fails` / `total_evaluated`**, not `failed` / `total`.
8. **One probe = 256 payloads** — select probes; never run full `--probes encoding` commercially.

## Disclaimer

This is an **authorized security testing** tool. Use it only on systems you own or have explicit written permission to test. The built-in whitelist is a guardrail, not a license.

## License

MIT
