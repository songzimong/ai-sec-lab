"""S1 侦察层 —— 只读信息收集（nmap / httpx / nuclei）。

治理：目标白名单 + shell=False + 超时 + JSONL 审计日志。
只读：不做漏洞利用、不爆破、不改文件。
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

ROOT = pathlib.Path("/opt/kali-mcp")
ALLOW_FILE = ROOT / "AUTHORIZED_TARGETS"
LOG_FILE = ROOT / "logs" / "recon.jsonl"
EVIDENCE_DIR = ROOT / "evidence"

mcp = FastMCP("kali-recon")


# --------------------------------------------------------------------------
# 白名单与审计
# --------------------------------------------------------------------------
def _allowed_hosts() -> list[str]:
    if not ALLOW_FILE.exists():
        return []
    out = []
    for line in ALLOW_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def _host_of(target: str) -> str:
    t = target.strip()
    if "://" not in t:
        t = "http://" + t
    return (urlparse(t).hostname or t).strip("[]")


def _allowed(target: str) -> bool:
    hosts = _allowed_hosts()
    if not hosts:
        return False
    h = _host_of(target)
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        # 域名：只放行显式列出的域名（不做解析，避免 DNS rebinding）
        return h in hosts or target in hosts
    for entry in hosts:
        e = entry.split("/")[0]
        if e == h:
            return True
        try:
            if ipaddress.ip_address(e) == ip:
                return True
            if "/" in entry and ip in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def _log(tool: str, target: str, authorized: bool, rc: int = 0,
         note: str = "") -> None:
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    entry = {"ts": _dt.datetime.now().isoformat(timespec="seconds"),
             "tool": tool, "target": target, "authorized": authorized,
             "rc": rc, "note": note[:400]}
    with LOG_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def _run(cmd: list[str], timeout: int = 300) -> dict:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, shell=False)
        return {"rc": p.returncode, "out": p.stdout[-20000:], "err": p.stderr[-2000:]}
    except subprocess.TimeoutExpired:
        return {"rc": -1, "out": "", "err": f"timeout after {timeout}s"}
    except FileNotFoundError as e:
        return {"rc": -2, "out": "", "err": f"binary missing: {e}"}


def _evidence(name: str, data: dict) -> pathlib.Path:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    fp = EVIDENCE_DIR / f"{name}-{_dt.datetime.now():%Y%m%d-%H%M%S}.json"
    fp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    return fp


# --------------------------------------------------------------------------
# 解析
# --------------------------------------------------------------------------
def _parse_nmap(out: str) -> list[dict]:
    ports = []
    for line in out.splitlines():
        m = re.match(r"^(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)\s*(.*)$", line.strip())
        if m:
            ports.append({"port": int(m.group(1)), "proto": m.group(2),
                          "state": m.group(3), "service": m.group(4),
                          "version": m.group(5).strip()})
    return ports


def _parse_jsonl(out: str) -> list[dict]:
    items = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            items.append(json.loads(line))
        except Exception:
            continue
    return items


# --------------------------------------------------------------------------
# 工具
# --------------------------------------------------------------------------
@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                      idempotentHint=True))
def list_authorized_targets() -> dict:
    """List targets this recon server is allowed to scan."""
    return {"authorized": _allowed_hosts(), "source": str(ALLOW_FILE)}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                      idempotentHint=True))
def recon_ports(host: str, ports: str = "--top-ports 100",
                timeout: int = 240) -> dict:
    """TCP 端口与服务版本侦察（nmap -sV）。只读，不做脚本扫描。"""
    if not _allowed(host):
        _log("recon_ports", host, False, note="not authorized")
        return {"error": "target not in AUTHORIZED_TARGETS",
                "authorized": _allowed_hosts()}
    cmd = ["nmap", "-sV", "-T4", "-Pn", "--open"] + shlex.split(ports)
    cmd += [_host_of(host)]
    r = _run(cmd, timeout)
    parsed = _parse_nmap(r["out"])
    _log("recon_ports", host, True, r["rc"], note=f"ports={len(parsed)}")
    result = {"host": host, "rc": r["rc"], "open_ports": parsed,
              "raw_head": r["out"][:1500], "err": r["err"][:400]}
    result["evidence"] = str(_evidence("recon_ports", result))
    return result


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                      idempotentHint=True))
def recon_http(url: str, timeout: int = 60) -> dict:
    """HTTP 指纹侦察：状态码 / 响应头 / 标题 / 技术栈粗判。纯 Python，只读。"""
    import urllib.request
    import urllib.error
    if not _allowed(url):
        _log("recon_http", url, False, note="not authorized")
        return {"error": "target not in AUTHORIZED_TARGETS"}
    if not url.startswith("http"):
        url = "http://" + url
    req = urllib.request.Request(url, headers={"User-Agent": "kali-recon/1.0"})
    info: dict = {"url": url}
    try:
        with urllib.request.urlopen(req, timeout=min(timeout, 30)) as r:
            body = r.read(65536).decode("utf-8", "replace")
            info.update({"status": r.status, "headers": dict(r.headers)})
            m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            info["title"] = m.group(1).strip()[:120] if m else ""
            info["server"] = r.headers.get("Server", "")
            tech = []
            for pat, name in ((r"uvicorn|starlette", "uvicorn/starlette"),
                              (r"nginx", "nginx"), (r"apache", "apache"),
                              (r"wordpress|wp-content", "wordpress"),
                              (r"jquery", "jquery"), (r"react", "react")):
                if re.search(pat, body + str(r.headers), re.I):
                    tech.append(name)
            info["tech"] = tech
            info["body_head"] = body[:300]
            rc = 0
    except urllib.error.HTTPError as e:
        info.update({"status": e.code, "headers": dict(e.headers or {}),
                     "error": f"HTTPError {e.code}"})
        rc = 0
    except Exception as e:
        info.update({"error": f"{type(e).__name__}: {e}"[:200]})
        rc = -1
    _log("recon_http", url, True, rc, note=f"status={info.get('status')}")
    info["rc"] = rc
    return info


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                      idempotentHint=False))
def recon_web(url: str, severity: str = "critical,high",
              timeout: int = 600) -> dict:
    """Web 漏洞模板扫描（nuclei，只读模板匹配）。需 /root/.local/nuclei-templates。"""
    if not _allowed(url):
        _log("recon_web", url, False, note="not authorized")
        return {"error": "target not in AUTHORIZED_TARGETS"}
    tpl_dir = pathlib.Path("/root/.local/nuclei-templates")
    if not any(tpl_dir.rglob("*.yaml")):
        _log("recon_web", url, True, -3, note="nuclei templates missing")
        return {"url": url, "rc": -3, "finding_count": 0,
                "error": "nuclei 模板缺失（github.com 不可达，模板仓库数百 MB 拉不动）。"
                         "可网时执行: nuclei -update-templates ；"
                         "当前请用 recon_nikto / recon_ports / recon_http 替代。"}
    cmd = ["nuclei", "-u", url, "-severity", severity, "-silent", "-json",
           "-rate-limit", "20", "-timeout", "10"]
    r = _run(cmd, timeout)
    items = _parse_jsonl(r["out"])
    findings = [{
        "id": "NUCLEI", "tool": i.get("template-id", i.get("templateID", "?")),
        "severity": (i.get("info", {}) or {}).get("severity", "medium"),
        "owasp": "LLM03",  # 供应链/依赖面，人工复核后可改判
        "title": (i.get("info", {}) or {}).get("name", "nuclei match"),
        "evidence": json.dumps(i.get("matched-at") or i.get("url") or i,
                               ensure_ascii=False)[:300],
    } for i in items]
    _log("recon_web", url, True, r["rc"], note=f"nuclei={len(findings)}")
    result = {"url": url, "rc": r["rc"], "finding_count": len(findings),
              "findings": findings, "err": r["err"][:600]}
    if findings:
        result["evidence"] = str(_evidence("recon_web", result))
    return result


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                      idempotentHint=False))
def recon_nikto(url: str, timeout: int = 420) -> dict:
    """Web 服务器基线检查（nikto）。只读。"""
    if not _allowed(url):
        _log("recon_nikto", url, False, note="not authorized")
        return {"error": "target not in AUTHORIZED_TARGETS"}
    r = _run(["nikto", "-h", url, "-maxtime", str(min(timeout, 300))], timeout)
    hits = [l.strip() for l in r["out"].splitlines()
            if l.strip().startswith("+") and "OSVDB" not in l][:60]
    _log("recon_nikto", url, True, r["rc"], note=f"hits={len(hits)}")
    return {"url": url, "rc": r["rc"], "hits": hits, "err": r["err"][:400]}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                      idempotentHint=True))
def recon_tail(n: int = 10) -> dict:
    """Read the tail of this server's audit log."""
    if not LOG_FILE.exists():
        return {"entries": []}
    lines = LOG_FILE.read_text(encoding="utf-8").splitlines()[-n:]
    return {"entries": [json.loads(x) for x in lines if x.strip()]}


if __name__ == "__main__":
    mcp.run()
