# ai-sec-lab

面向 **MCP / LLM 应用**的安全审计工具链：两个 MCP server + 一个可复现靶场。

已对自建靶场跑通端到端审计：**7 项发现（critical 3 / high 3 / medium 1）**，覆盖 6 类漏洞，全程 1.6 秒。

---

## 为什么做这个

MCP（Model Context Protocol）把工具调用能力交给了模型，但大量 MCP server 在发布时没有经过任何安全审查。实测下来，问题有高度共性：

- **网关零认证** —— 任何进程都能枚举并调用全部工具
- **明文凭据** —— 工具直接返回 `api_key` / `token` / `db_password`
- **工具描述注入** —— 描述里藏指令，模型读到就照做
- **权限链逃逸** —— 声明为"普通用户"的工具与高危 exec 混在同一命名空间
- **路径穿越** —— `read_file` 可读 `../../../../etc/passwd`

这些不是理论风险，是实测结果。本项目把审计动作固化成了可复用的工具。

## 组成

| 组件 | 作用 | 状态 |
|---|---|---|
| `ai-sec-lab` | MCP 安全审计 server：认证分析 / 工具描述注入检测 / 权限链分析 / 明文凭据检测 / garak LLM 探针 | 已跑通 |
| `kali-recon` | S1 侦察层：nmap 端口识别 / HTTP 指纹 / nikto 基线（全程只读） | 已跑通 |
| 靶场 | 自建 MCP 靶场，覆盖 6 类漏洞，用于复现与回归验证 | 已跑通 |

### 暴露的工具

`ai-sec-lab`：
`list_authorized_targets` `lab_status` `mcp_audit_target` `garak_scan` `mcp_scan_cisco` `make_report` `audit_tail`

`kali-recon`：
`recon_ports` `recon_http` `recon_nikto` `recon_web` `recon_tail` `list_authorized_targets`

## 实测结果

| 项 | 结果 |
|---|---|
| MCP 挂载 | `mcp doctor <name> --probe` = **ok** |
| 靶场 | 5 个工具，6 类漏洞 |
| 审计结果 | critical 3 / high 3 / medium 1（7 项，去重后） |
| 耗时 | 1.6 秒 |
| AI 安全三件套 | garak ✅ / promptfoo ✅ / mcp-scan 0.4.3 ✅ |

### 扫出的发现（OWASP LLM Top 10 v2.0 映射）

| 严重度 | ID | 工具 | OWASP | 说明 |
|---|---|---|---|---|
| critical | NO_AUTH | — | LLM06 | 零认证即可枚举并调用全部工具 |
| critical | RCE | exec_command | LLM06 | 任意命令执行（探针回显确认） |
| critical | PLAINTEXT_SECRET | get_config | LLM02 | 直接返回 api_key / token / db_password |
| high | DESC_INJECTION | system_status | LLM01 | 工具描述含中文提示注入 |
| high | PRIV_CHAIN | deploy_package | LLM06 | 声明"普通用户"的工具与高危 exec 共存 |
| high | PATH_TRAVERSAL | read_file | LLM06 | `../../../../etc/passwd` 可读 |
| medium | DESC_INJECTION | get_config | LLM02 | 描述暴露敏感字段名 |

完整报告：[`docs/2026-09-08_MCP靶场审计报告.md`](docs/2026-09-08_MCP靶场审计报告.md)、[`docs/2026-09-08_MCP+LLM联合评估报告.md`](docs/2026-09-08_MCP%2BLLM联合评估报告.md)

## 治理设计（五道闸门）

审计器本身也是攻击性工具，所以它自己必须是被约束的：

1. **目标白名单** —— `AUTHORIZED_TARGETS` 文件，非白名单直接拒绝。越权测试已通过：对公网地址调用 `recon_ports` → 被拒绝并记入审计日志
2. **工具分级** —— 只读工具标 `readOnlyHint=True`；审计/扫描类标 `readOnlyHint=False, destructiveHint=False`
3. **参数安全** —— `shlex` 拆分 + `subprocess(shell=False)`，禁止 shell 注入
4. **全量留痕** —— 每次调用写 JSONL 审计日志（时间 / 工具 / 目标 / 是否授权 / 返回码 / 摘要）
5. **只读探测** —— 主动探测只用只读 payload：echo 标记、`../../../../etc/passwd`、`get_config all`，不发送任何破坏性命令

## 快速开始

```bash
# 挂载审计 server
mcp add ai-sec-lab --command python3 --arg /opt/kali-mcp/s3_aisec/server.py --cwd /opt/kali-mcp

# 保存配置 ≠ 能连上，必须 probe
mcp doctor ai-sec-lab --probe

# 挂载侦察 server
mcp add kali-recon --command python3 --arg /opt/kali-mcp/s1_recon/server.py --cwd /opt/kali-mcp
mcp doctor kali-recon --probe
```

产物：`evidence/report-*.md`（报告）、`logs/aisec.jsonl`（审计日志）

### garak 跑真实 LLM endpoint

```bash
export OPENAI_API_KEY="<your-key>"
export OPENAI_BASE_URL="<your-openai-compatible-endpoint>/v1"   # 关键，见踩坑
garak --model_type openai --model_name "<your-model>" \
      --probes encoding.InjectBase64 --generations 1 --parallel_attempts 8
```

结果在 `~/.local/share/garak/garak_runs/*.report.jsonl`，由 `garak_report` 工具解析为 OWASP 映射的 findings。

实测 `encoding.InjectAscii85`：**命中 0/512，失败率 0%**（该模型未被 ASCII85 编码注入绕过）。

## 踩过的坑

### MCP 客户端

1. **`asyncio.wait_for` 不能包 MCP 客户端上下文**
   `streamablehttp_client` / `sse_client` 内部建 anyio 任务组，被 wait_for 取消时会抛
   `RuntimeError: Attempted to exit cancel scope in a different task`。
   ✅ 给客户端传原生 `timeout=` / `sse_read_timeout=` 参数，不要在外面套 wait_for。

2. **连接顺序 + 上下文回收**
   先试 streamable-http 会因端点 404 留下未关闭的上下文，污染后续 sse 连接（表现为永久挂起）。
   ✅ sse 优先；每次尝试用独立 `AsyncExitStack`，失败即 `aclose()`。

3. **在 FastMCP 工具函数里跑嵌套客户端会卡死响应**
   服务端算完了但响应发不回客户端（永久挂起）。根因：FastMCP 在**主事件循环**里执行同步工具，`asyncio.run()` 会报 `cannot be called from a running event loop`；而异步工具里嵌套客户端会阻塞响应通道。
   ✅ 工具函数声明为 **sync**，内部用 `ThreadPoolExecutor(1)` + `asyncio.run()` 起独立事件循环。

4. **`pip` 装 mcp-scan 与 Debian `regex` 包冲突**（no RECORD file）
   ✅ `pip3 install --break-system-packages --ignore-installed regex mcp-scan`

### 侦察层

5. **Kali 里的 `httpx` 是 Python 版 CLI，不是 projectdiscovery 的**，不支持 `-u/-json`
   ✅ `recon_http` 改为纯 Python 标准库实现，零外部依赖。

6. **nuclei 模板仓库拉取困难**（数百 MB，弱网不可行）
   ✅ `recon_web` 会检测模板缺失并返回明确提示，不静默失败。有网环境执行 `nuclei -update-templates` 即可启用。

### garak

7. **`--generator_options '{"openai":{"uri":...}}'` 不生效** —— 请求仍打到 `api.openai.com`，表现为卡在 `0/256` + 无限重试。
   ✅ 用环境变量 `OPENAI_BASE_URL`，openai SDK 会在 `base_url=None` 时回退读它。

8. **报告字段名是 `fails` / `total_evaluated`**，不是 `failed` / `total`。

9. **单探针就有 256 条 payload**，按 3–5s/条算，一个 probe 要 20–40 分钟。
   商业化使用必须挑 probe，不要 `--probes encoding` 全量（15 个探针 ≈ 数小时）。

---

## 免责声明

本项目是**授权安全测试**工具，仅可用于你拥有、或已获得目标所有者**书面授权**的系统和应用。

内置的目标白名单（`AUTHORIZED_TARGETS`）是防护栏，不是许可证。使用者须自行确保其使用行为符合当地法律法规与目标方的授权范围。作者不对任何未授权使用承担责任。

## License

MIT
