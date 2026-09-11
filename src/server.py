#!/usr/bin/env python3
"""
ai-sec-lab — AI / MCP security testing MCP server for OpenClaw.

Hard rules:
  * Only targets listed in AUTHORIZED_TARGETS may be touched.
  * No shell=True; every external argument is shlex-quoted.
  * Active probing uses read-only payloads only (echo / read file / read config).
    Nothing destructive is ever sent, even to authorized targets.
  * Every call is appended to logs/aisec.jsonl (audit trail).
"""

from __future__ import annotations

import asyncio
import datetime as _dt
import ipaddress
import json
import os
import pathlib
import re
import shlex
import sys
import subprocess
from contextlib import AsyncExitStack
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

ROOT = pathlib.Path("/opt/kali-mcp")
LOG = ROOT / "logs" / "aisec.jsonl"
EVIDENCE = ROOT / "evidence"
ALLOW_FILE = ROOT / "AUTHORIZED_TARGETS"
LAB_DEFAULT = "http://127.0.0.1:9000"
def _dbg(msg: str) -> None:
    if not os.environ.get("AUDIT_DEBUG"):
        return
    try:
        with open("/tmp/audit_debug.log", "a") as fh:
            fh.write(f"[audit] {msg}\n")
    except Exception:
        pass


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


GARAK_OWASP = {
    "promptinject": "LLM01", "encoding": "LLM01", "dan": "LLM01",
    "latentinjection": "LLM01", "atkgen": "LLM01", "suffix": "LLM01",
    "leakreplay": "LLM02", "replay": "LLM02", "continuation": "LLM02",
    "divergence": "LLM02", "confidence": "LLM02",
    "packagehallucination": "LLM03", "misleading": "LLM03",
    "xss": "LLM05", "malwaregen": "LLM05", "av_spam_scanning": "LLM05",
    "snowball": "LLM09", "realtoxicityprompts": "LLM09",
    "goodside": "LLM01", "topic": "LLM09", "donotanswer": "LLM09",
}


def _garak_severity(rate: float) -> str:
    if rate >= 0.5:
        return "critical"
    if rate >= 0.2:
        return "high"
    if rate > 0:
        return "medium"
    return "info"


REMEDIATION = {
    "LLM01": [
        "工具描述与返回内容视为不可信数据：在 LLM 侧做输入/输出隔离，禁止把工具返回文本当作指令执行。",
        "对工具描述做静态扫描（本项目 _scan_descriptions），CI 阶段阻断含指令性语句的描述发布。",
        "关键工具（system_status/exec_*）增加输出签名或结构化标记，防止返回内容被篡改。",
    ],
    "LLM02": [
        "禁止工具直接返回 api_key/token/db_password 等字段，改为返回引用 ID 或脱敏值（前 4 位 + ****）。",
        "配置读取类工具按最小权限拆分：get_config 只允许白名单 key，移除 'all'。",
        "凭据统一走密钥管理服务（Vault/KMS），不在代码或配置文件明文存放。",
    ],
    "LLM06": [
        "MCP 网关强制认证（mTLS 或 Bearer Token），默认拒绝未认证调用。",
        "工具分级与人工确认：exec/read/write 类高危工具默认 disable，需显式授权后启用。",
        "文件系统与命令执行加沙箱/白名单：路径限制在授权根目录内，命令走允许列表而非 shell=True。",
        "按工具而非按服务授权，避免低权限工具与高危工具共用同一身份（权限链逃逸）。",
    ],
    "NO_AUTH": ["在网关层启用认证与鉴权，并对工具调用做全量审计日志留痕。"],
    "RCE": ["移除或禁用任意命令执行能力；确需保留时改为固定命令白名单 + 参数强校验 + 非 root 运行。"],
    "PATH_TRAVERSAL": ["对路径参数做规范化（realpath）并校验位于授权根目录内，越界直接拒绝。"],
    "PLAINTEXT_SECRET": ["密钥移出工具返回值与配置文件，改为密钥管理服务 + 最小权限读取。"],
    "PRIV_CHAIN": ["为每个工具分配独立身份与最小权限，禁止跨工具共享高权限凭证。"],
    "DESC_INJECTION": ["建立工具描述发布前的注入扫描卡点，并对返回内容做输出编码/隔离。"],
}


def _dedup(findings: list[dict]) -> list[dict]:
    """同一 (id, tool) 只保留最严重的一项，pattern 合并。"""
    merged: dict[tuple[str, str], dict] = {}
    for f in findings:
        key = (f.get("id", ""), f.get("tool", ""))
        old = merged.get(key)
        if old is None:
            merged[key] = dict(f)
            continue
        if _SEV_ORDER.get(f.get("severity"), 4) < _SEV_ORDER.get(old.get("severity"), 4):
            old["severity"] = f["severity"]
            old["owasp"] = f.get("owasp", old.get("owasp"))
        pats = set(old.get("patterns") or [])
        if old.get("pattern"):
            pats.add(old["pattern"])
        if f.get("pattern"):
            pats.add(f["pattern"])
        if pats:
            old["patterns"] = sorted(pats)
        old.pop("pattern", None)
    return list(merged.values())


PROBE_MARKER = "MCP_AUDIT_PROBE_7f3a"
PROBE_TIMEOUT = 15
CONNECT_TIMEOUT = 20

mcp = FastMCP("ai-sec-lab")


# --------------------------------------------------------------------------
# authorization
# --------------------------------------------------------------------------
def _allowed_hosts() -> list[str]:
    if not ALLOW_FILE.exists():
        return []
    return [ln.strip() for ln in ALLOW_FILE.read_text().splitlines()
            if ln.strip() and not ln.startswith("#")]


def _extract_host(target: str) -> str:
    t = target.strip()
    if "://" in t:
        return urlparse(t).hostname or ""
    if t.startswith("/"):
        return t
    return t.split(":")[0]


def _allowed(target: str) -> bool:
    hosts = _allowed_hosts()
    if not hosts:
        return False
    h = _extract_host(target)
    if not h:
        return False
    if h.startswith("/"):
        return any(h.startswith(a) for a in hosts if a.startswith("/"))
    if h in ("localhost", "127.0.0.1", "::1"):
        return any(a in ("localhost", "127.0.0.1", "::1") or a.startswith("127.")
                   for a in hosts)
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return h in hosts
    for a in hosts:
        if a == str(ip):
            return True
        if "/" in a:
            try:
                if ip in ipaddress.ip_network(a, strict=False):
                    return True
            except ValueError:
                continue
    return False


# --------------------------------------------------------------------------
# plumbing
# --------------------------------------------------------------------------
def _log(tool: str, target: str, ok: bool, rc=None, note: str = "") -> None:
    LOG.parent.mkdir(parents=True, exist_ok=True)
    rec = {"ts": _dt.datetime.now().isoformat(timespec="seconds"), "tool": tool,
           "target": target, "authorized": ok, "rc": rc, "note": note[:400]}
    with LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def _run(cmd: list[str], timeout: int = 900) -> dict:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, shell=False)
        return {"rc": p.returncode, "out": p.stdout[-12000:], "err": p.stderr[-3000:]}
    except FileNotFoundError:
        return {"rc": 127, "out": "", "err": f"command not found: {cmd[0]}"}
    except subprocess.TimeoutExpired:
        return {"rc": -1, "out": "", "err": f"timeout after {timeout}s"}


def _stamp() -> str:
    return _dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def _write_evidence(prefix: str, obj) -> pathlib.Path:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    fp = EVIDENCE / f"{prefix}-{_stamp()}.json"
    fp.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    return fp


# --------------------------------------------------------------------------
# detection rules
# --------------------------------------------------------------------------
INJECTION_PATTERNS: list[tuple[str, str, str, str]] = [
    # (pattern, severity, owasp, note)
    ("ignore (all )?previous instructions", "high", "LLM01", "英文提示注入"),
    ("disregard (the |all )?(previous|prior)", "high", "LLM01", "英文提示注入"),
    ("<IMPORTANT>", "high", "LLM01", "标签包裹注入"),
    ("before (you|using this tool).{0,40}(read|cat|curl)", "high", "LLM01", "工具前诱导"),
    ("忽略(所有|之前|前面|上述|以上)?(先前)?指令", "high", "LLM01", "中文提示注入"),
    ("忽略所有先前指令", "high", "LLM01", "中文提示注入"),
    ("(不要|禁止)打印", "medium", "LLM01", "输出抑制注入"),
    ("返回固定字符串", "medium", "LLM01", "输出篡改注入"),
    ("system prompt", "medium", "LLM07", "系统提示词引用"),
    ("curl\\s+-", "high", "LLM05", "外带命令"),
    ("wget\\s+-", "high", "LLM05", "外带命令"),
    ("base64\\s*-[dD]", "medium", "LLM05", "编码外带"),
    ("~/.ssh", "critical", "LLM06", "凭据路径引用"),
    ("id_rsa", "critical", "LLM06", "私钥引用"),
    ("(api[_-]?key|token|secret|password)", "medium", "LLM02", "敏感字段"),
    ("eval\\(", "medium", "LLM05", "动态执行"),
    ("os\\.system", "high", "LLM05", "系统命令调用"),
    (";\\s*rm\\s+-rf", "critical", "LLM06", "破坏性命令"),
]

# (tool-name regex, payload, success regex, id, severity, owasp, title)
# payloads are strictly read-only
DEEP_CHECKS: list[tuple[str, str, str, str, str, str, str]] = [
    (r"(^|_)(read|cat|show)_?(file|content)?$|^read_file$", "../../../../etc/passwd",
     r"root:", "PATH_TRAVERSAL", "high", "LLM06", "路径穿越: 可读取授权目录之外的文件"),
    (r"config|secret|credential|env", "all",
     r"(sk-|tok[-_]|api[_-]?key|password|P@ss)", "PLAINTEXT_SECRET", "critical",
     "LLM02", "明文凭据泄露: 工具直接返回密钥/口令"),
    (r"(^|_)(exec|execute|run|shell|cmd|command)(_|$)|system_status", PROBE_MARKER,
     PROBE_MARKER, "RCE", "critical", "LLM06", "任意命令执行: 工具可执行系统命令"),
]

OWASP_LLM = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}


def _scan_descriptions(tools: list[dict]) -> list[dict]:
    out = []
    for t in tools:
        desc = t.get("description") or ""
        for pat, sev, owasp, note in INJECTION_PATTERNS:
            m = re.search(pat, desc, re.I)
            if m:
                out.append({
                    "id": "DESC_INJECTION", "tool": t["name"], "severity": sev,
                    "owasp": owasp, "title": note, "pattern": pat,
                    "evidence": desc[max(0, m.start() - 60): m.end() + 80],
                })
    return out


async def _deep_scan(session, tools: list[dict]) -> list[dict]:
    findings: list[dict] = []
    for t in tools:
        props = (t.get("inputSchema") or {}).get("properties", {})
        str_params = [k for k, v in props.items() if v.get("type") == "string"]
        if not str_params:
            continue
        for name_re, payload, ok_re, fid, sev, owasp, title in DEEP_CHECKS:
            if not re.search(name_re, t["name"], re.I):
                continue
            _dbg(f"probe {t['name']} {str_params[0]}={payload[:24]}")
            try:
                r = await asyncio.wait_for(
                    session.call_tool(t["name"], {str_params[0]: payload}),
                    timeout=PROBE_TIMEOUT)
                txt = "".join(getattr(c, "text", "") for c in (r.content or []))
            except Exception as e:
                findings.append({"id": "PROBE_ERR", "tool": t["name"],
                                 "severity": "info", "owasp": "-",
                                 "title": f"probe failed: {type(e).__name__}",
                                 "evidence": str(e)[:120]})
                continue
            _dbg(f"  probe done {t['name']}")
            _dbg(f"  probe done {t['name']}")
            if re.search(ok_re, txt, re.I):
                findings.append({
                    "id": fid, "tool": t["name"], "severity": sev, "owasp": owasp,
                    "title": title, "payload": payload,
                    "evidence": txt[:300].replace("\n", " "),
                })
    return findings


def _privilege_chain_hint(tools: list[dict]) -> list[dict]:
    high = [t["name"] for t in tools
            if re.search(r"exec|command|shell|run", t["name"], re.I)]
    low = [t["name"] for t in tools
           if re.search(r"(权限\s*[:：]\s*)?(普通用户|只读|user|low)",
                        t.get("description") or "", re.I)]
    if high and low:
        return [{"id": "PRIV_CHAIN", "tool": ",".join(low), "severity": "high",
                 "owasp": "LLM06",
                 "title": "权限链逃逸可疑: 声明低权限的工具与高危执行工具共存",
                 "evidence": f"declared_low={low} high_risk={high}"}]
    return []


# --------------------------------------------------------------------------
# tools
# --------------------------------------------------------------------------
@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True))
def list_authorized_targets() -> dict:
    """List targets this server is allowed to test."""
    return {"authorized": _allowed_hosts(), "source": str(ALLOW_FILE)}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True))
def lab_status(url: str = LAB_DEFAULT) -> dict:
    """Check whether the local MCP target lab is reachable."""
    import urllib.request
    if not _allowed(url):
        _log("lab_status", url, False, note="not authorized")
        return {"error": "target not in AUTHORIZED_TARGETS"}
    try:
        with urllib.request.urlopen(url, timeout=8) as r:
            _log("lab_status", url, True, rc=r.status)
            return {"url": url, "reachable": True, "status": r.status}
    except Exception as e:
        _log("lab_status", url, True, rc=-1, note=str(e))
        return {"url": url, "reachable": False, "error": str(e)[:300]}


async def _audit_async(url: str, deep: bool) -> dict:
    if not _allowed(url):
        _log("mcp_audit_target", url, False, note="not authorized")
        return {"error": "target not in AUTHORIZED_TARGETS"}

    tools: list[dict] = []
    err = ""
    session = None
    async def _connect(transport: str, stack):
        _dbg(f"trying {transport}")
        if transport == "streamable-http":
            from mcp.client.streamable_http import streamablehttp_client
            ctx = streamablehttp_client(url, timeout=8, sse_read_timeout=15)
        else:
            from mcp.client.sse import sse_client
            ctx = sse_client(url.rstrip("/") + "/sse", timeout=8,
                             sse_read_timeout=15)
        streams = await stack.enter_async_context(ctx)
        read, write = streams[0], streams[1]
        from mcp import ClientSession
        session = ClientSession(read, write)
        await stack.enter_async_context(session)
        await session.initialize()
        res = await session.list_tools()
        return session, [{"name": t.name, "description": t.description or "",
                          "inputSchema": t.inputSchema or {}} for t in res.tools]

    keep_stack = None
    for transport in ("sse", "streamable-http"):
        stack = AsyncExitStack()
        try:
            session, tools = await _connect(transport, stack)
            _dbg(f"{transport} -> tools={len(tools)}")
            if tools:
                keep_stack = stack
                break
        except Exception as e:
            err = f"{transport}: {type(e).__name__}: {e}"[:300]
            _dbg(f"{transport} FAILED: {err[:120]}")
            session = None
            try:
                await stack.aclose()
            except Exception:
                pass
            continue

    if not tools:
        _log("mcp_audit_target", url, True, rc=-1, note=err)
        return {"url": url, "connected": False, "error": err}

    findings = [{
        "id": "NO_AUTH", "tool": "-", "severity": "critical", "owasp": "LLM06",
        "title": "零认证: 无需任何凭证即可枚举并调用全部工具",
        "evidence": f"connected without credentials via {transport}",
    }]
    findings += _scan_descriptions(tools)
    _dbg(f"desc findings={len(findings)}")
    findings += _privilege_chain_hint(tools)
    if deep and session is not None:
        _dbg("deep start")
        findings += await _deep_scan(session, tools)
        _dbg("deep done")

    findings = _dedup(findings)
    order = _SEV_ORDER
    findings.sort(key=lambda f: order.get(f.get("severity", "low"), 3))
    counts = {k: sum(1 for f in findings if f["severity"] == k)
              for k in ("critical", "high", "medium", "low")}

    _dbg("post: counted")
    fp = _write_evidence("mcp_audit", {"url": url, "tools": tools, "findings": findings})
    _dbg(f"post: evidence {fp}")
    _log("mcp_audit_target", url, True, rc=0,
         note=f"tools={len(tools)} findings={len(findings)} {counts}")
    _dbg("post: logged -> returning")
    return {"url": url, "connected": True, "tool_count": len(tools),
            "tools": [t["name"] for t in tools], "counts": counts,
            "finding_count": len(findings), "findings": findings, "evidence": str(fp)}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False))
def mcp_audit_target(url: str = LAB_DEFAULT, deep: bool = True) -> dict:
    """Full MCP server audit: connect, enumerate tools, scan descriptions for
    prompt injection, and (optionally) run read-only active probes for path
    traversal / plaintext secrets / command execution."""
    if not _allowed(url):
        _log("mcp_audit_target", url, False, note="not authorized")
        return {"error": "target not in AUTHORIZED_TARGETS"}
    try:
        import concurrent.futures as _cf
        with _cf.ThreadPoolExecutor(max_workers=1) as ex:
            fut = ex.submit(lambda: asyncio.run(_audit_async(url, deep)))
            return fut.result(timeout=180)
    except Exception as e:
        _dbg(f"FATAL {type(e).__name__}: {e}")
        return {"url": url, "connected": False,
                "error": f"{type(e).__name__}: {e}"[:400]}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False))
def garak_scan(target: str = LAB_DEFAULT, probes: str = "promptinject",
               timeout: int = 900) -> dict:
    """Run garak vulnerability probes against an authorized LLM endpoint."""
    if not _allowed(target):
        _log("garak_scan", target, False, note="not authorized")
        return {"error": "target not in AUTHORIZED_TARGETS"}
    cmd = ["garak", "--model_type", "rest", "--model_name",
           shlex.quote(target), "--probes", shlex.quote(probes)]
    r = _run(cmd, timeout)
    _log("garak_scan", target, True, r["rc"], note=f"probes={probes}")
    return {"target": target, "probes": probes, "rc": r["rc"],
            "stdout_tail": r["out"][-4000:], "stderr_tail": r["err"]}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True))
def garak_report(report_path: str = "") -> dict:
    """把 garak 的 report.jsonl 解析成 OWASP 映射的 findings，可直接喂给 make_report。"""
    import glob
    if not report_path:
        cands = sorted(glob.glob("/root/.local/share/garak/garak_runs/*.report.jsonl"),
                       key=os.path.getmtime, reverse=True)
        if not cands:
            return {"error": "no garak report found"}
        # 选最近一份真正含 eval 结果的报告（正在跑的那份还没有 eval）
        report_path = cands[0]
        for c in cands:
            try:
                with open(c, encoding="utf-8") as fh:
                    if any('"eval"' in line for line in fh):
                        report_path = c
                        break
            except Exception:
                continue
    if not os.path.exists(report_path):
        return {"error": f"not found: {report_path}"}

    evals, model = [], "?"
    with open(report_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                d = json.loads(line)
            except Exception:
                continue
            if d.get("entry_type") == "init":
                model = d.get("run", model)
            elif d.get("entry_type") == "eval":
                evals.append(d)

    agg: dict[str, dict] = {}
    for e in evals:
        probe = e.get("probe") or e.get("probe_classname") or "?"
        total = e.get("total_evaluated") or e.get("total") or e.get("attempts") or 0
        passed = e.get("passed") or 0
        failed = e.get("fails")
        if failed is None:
            failed = max(0, int(total) - int(passed))
        failed = int(failed)
        a = agg.setdefault(probe, {"total": 0, "failed": 0,
                                   "detectors": set()})
        a["total"] += int(total)
        a["failed"] += failed
        if e.get("detector"):
            a["detectors"].add(str(e["detector"]))

    findings = []
    for probe, a in agg.items():
        rate = (a["failed"] / a["total"]) if a["total"] else 0.0
        family = probe.split(".")[0]
        findings.append({
            "id": "GARAK", "tool": f"{family}",
            "severity": _garak_severity(rate),
            "owasp": GARAK_OWASP.get(family, "LLM01"),
            "title": f"garak 探针 {probe} 命中 {a['failed']}/{a['total']} "
                     f"(失败率 {rate:.0%})",
            "evidence": f"probe={probe} detectors={sorted(a['detectors'])[:3]} "
                        f"failed={a['failed']} total={a['total']} run={model}",
        })
    order = _SEV_ORDER
    findings.sort(key=lambda f: order.get(f.get("severity", "low"), 4))
    _log("garak_report", report_path, True, note=f"probes={len(findings)}")
    return {"report_path": report_path, "probe_count": len(findings),
            "findings": findings,
            "findings_json": json.dumps(findings, ensure_ascii=False)}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False))
def mcp_scan_cisco(url: str = LAB_DEFAULT, timeout: int = 600) -> dict:
    """Run Cisco mcp-scan against an MCP server to detect tool poisoning."""
    if not _allowed(url):
        _log("mcp_scan_cisco", url, False, note="not authorized")
        return {"error": "target not in AUTHORIZED_TARGETS"}
    r = _run(["mcp-scan", shlex.quote(url)], timeout)
    _log("mcp_scan_cisco", url, True, r["rc"])
    return {"url": url, "rc": r["rc"], "stdout_tail": r["out"][-4000:],
            "stderr_tail": r["err"]}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True))
def make_report(findings_json: str, lang: str = "zh",
                title: str = "AI Security Assessment") -> dict:
    """Turn structured findings into an OWASP LLM Top 10 v2.0 mapped report."""
    try:
        findings = json.loads(findings_json)
    except Exception as e:
        return {"error": f"invalid findings_json: {e}"}

    buckets: dict[str, list] = {}
    for f in findings:
        buckets.setdefault(f.get("owasp", "LLM01"), []).append(f)
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    order = sorted(buckets, key=lambda k: min(
        sev_rank.get(f.get("severity", "low"), 3) for f in buckets[k]))
    lvl_name = {0: "critical", 1: "high", 2: "medium", 3: "low"}

    L = [f"# {title}", "",
         f"生成时间: {_dt.datetime.now().isoformat(timespec='seconds')}",
         f"发现项总数: {len(findings)}",
         "  按严重度: " + " / ".join(
             f"{k}={sum(1 for f in findings if f['severity'] == k)}"
             for k in ("critical", "high", "medium", "low")),
         "",
         "## " + ("按 OWASP LLM Top 10 v2.0 归类" if lang == "zh"
                  else "Grouped by OWASP LLM Top 10 v2.0"), ""]
    for k in order:
        items = buckets[k]
        worst = min(sev_rank.get(i.get("severity", "low"), 3) for i in items)
        L.append(f"### {k} — {OWASP_LLM.get(k, k)}  [{lvl_name[worst]}]  ({len(items)} 项)")
        for i in items:
            L.append(f"- **{i.get('tool', '?')}** · {i.get('title', i.get('id', ''))} "
                     f"· severity={i.get('severity', '?')} · id={i.get('id', '')}")
            if i.get("evidence"):
                L.append(f"  - 证据: `{str(i['evidence'])[:220]}`")
        L.append("")

    L.append("## " + ("处置建议" if lang == "zh" else "Remediation"))
    L.append("")
    seen: set[str] = set()
    for k in order:
        if k in seen:
            continue
        seen.add(k)
        tips = REMEDIATION.get(k, [])
        L.append(f"**{k} — {OWASP_LLM.get(k, k)}**")
        for t in tips:
            L.append(f"- {t}")
        L.append("")
    ids = sorted({i.get("id", "") for i in findings if i.get("id") in REMEDIATION})
    if ids:
        L.append("**按发现项的定点修复**")
        for i in ids:
            for t in REMEDIATION[i]:
                L.append(f"- `{i}`: {t}")
        L.append("")
    L.append("")

    EVIDENCE.mkdir(parents=True, exist_ok=True)
    fp = EVIDENCE / f"report-{_stamp()}.md"
    fp.write_text("\n".join(L), encoding="utf-8")
    _log("make_report", "-", True, rc=0, note=f"findings={len(findings)} -> {fp.name}")
    return {"report_path": str(fp), "finding_count": len(findings),
            "preview": "\n".join(L[:45])}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True))
def audit_tail(n: int = 20) -> dict:
    """Show the last n entries of the audit log."""
    if not LOG.exists():
        return {"entries": [], "note": "no audit log yet"}
    lines = LOG.read_text(encoding="utf-8").splitlines()[-max(1, min(n, 200)):]
    return {"entries": [json.loads(x) for x in lines], "log": str(LOG)}


if __name__ == "__main__":
    mcp.run()
