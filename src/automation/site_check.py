# -*- coding: utf-8 -*-
"""kixiao.cn 定时巡检：三域可访问性（含关键词校验）、SSL 证书分级有效期、DNS 解析、GitHub 仓库状态。

域名覆盖:
  - kixiao.cn (主站, 腾讯云 COS)
  - xuanpin.kixiao.cn (分销选品, CloudBase)
  - work.kixiao.cn (网格化站点查询, CloudBase)

证书分级:
  30 天以上 = 正常
  14-30 天  = 注意
  7-14 天   = 警告
  < 7 天    = 紧急
  已过期    = 紧急

GitHub 监控:
  - mrjiangrong-spec/kixiao-ops
  - star / fork / 最近提交时间 / 开放 Issue 数
"""

import json
import os
import socket
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

# ---- 多域名配置 ----
DOMAINS = [
    {
        "name": "kixiao.cn",
        "url": "https://kixiao.cn",
        "label": "主站 (COS)",
        "keyword": "山海拾光",
    },
    {
        "name": "xuanpin.kixiao.cn",
        "url": "https://xuanpin.kixiao.cn",
        "label": "分销选品 (CloudBase)",
        "keyword": "分销选品",
    },
    {
        "name": "work.kixiao.cn",
        "url": "https://work.kixiao.cn",
        "label": "网格化站点 (CloudBase)",
        "keyword": "网点+站点",
    },
]

# ---- GitHub 监控配置 ----
GITHUB_REPOS = [
    {"owner": "mrjiangrong-spec", "repo": "kixiao-ops", "label": "运维工作台"},
]

# 日志输出目录
LOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "logs")
LOG_FILE = os.path.join(LOG_DIR, "checks.jsonl")

TIMEOUT = 15
SLOW_MS = 5000

# 证书分级阈值 (天)
CERT_LEVELS = [
    (7, "紧急"),
    (14, "警告"),
    (30, "注意"),
]


def _cert_level(days):
    """返回 (level_str, emoji) 元组。"""
    if days is None:
        return ("未知", "⚪")
    if days <= 0:
        return ("已过期", "🔴")
    for threshold, label in CERT_LEVELS:
        if days < threshold:
            return (label, {"紧急": "🔴", "警告": "🟠", "注意": "🟡"}[label])
    return ("正常", "🟢")


def check_site(url, keyword=None):
    """检查站点可访问性，可选校验响应内容中包含 keyword（防"200 但白屏/错误页"）。

    返回结果中：
      - ok: HTTP 2xx/3xx 且（若指定 keyword）响应内容包含 keyword
      - keywordFound: 未指定 keyword 时为 None；指定时为 True/False
    """
    result = {
        "ok": False, "statusCode": None, "responseMs": None, "finalUrl": None,
        "keyword": keyword, "keywordFound": None, "error": None,
    }
    req = urllib.request.Request(url, headers={"User-Agent": "kixiao-ops-check/1.0"})
    start = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            result["statusCode"] = resp.status
            result["finalUrl"] = resp.geturl()
            result["responseMs"] = int((time.monotonic() - start) * 1000)
            http_ok = 200 <= resp.status < 400
            if keyword:
                body = resp.read(16384).decode("utf-8", "ignore")
                result["keywordFound"] = keyword in body
            result["ok"] = http_ok and (result["keywordFound"] is not False)
    except urllib.error.HTTPError as e:
        result["statusCode"] = e.code
        result["responseMs"] = int((time.monotonic() - start) * 1000)
        result["error"] = "HTTP %s" % e.code
    except Exception as e:
        result["responseMs"] = int((time.monotonic() - start) * 1000)
        result["error"] = "%s: %s" % (type(e).__name__, e)
    return result


def check_ssl(domain):
    result = {"ok": False, "daysLeft": None, "validTo": None, "issuer": None, "level": None, "levelEmoji": None, "error": None}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter")
        if not_after:
            expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            result["validTo"] = expires.strftime("%Y-%m-%d")
            result["daysLeft"] = (expires - datetime.now(timezone.utc)).days
        issuer = cert.get("issuer") or []
        for rdn in issuer:
            for key, value in rdn:
                if key == "organizationName":
                    result["issuer"] = value
        result["ok"] = result["daysLeft"] is not None and result["daysLeft"] > 0
        level, emoji = _cert_level(result["daysLeft"])
        result["level"] = level
        result["levelEmoji"] = emoji
    except Exception as e:
        result["error"] = "%s: %s" % (type(e).__name__, e)
        result["level"] = "检查失败"
        result["levelEmoji"] = "❌"
    return result


def check_dns(domain):
    result = {"ok": False, "addresses": [], "error": None}
    try:
        infos = socket.getaddrinfo(domain, 443, socket.AF_INET)
        seen = []
        for info in infos:
            addr = info[4][0]
            if addr not in seen:
                seen.append(addr)
        result["addresses"] = seen
        result["ok"] = len(seen) > 0
    except Exception as e:
        result["error"] = "%s: %s" % (type(e).__name__, e)
    return result


def check_github(owner, repo):
    """通过 GitHub REST API 拉取仓库状态（公开仓库无需 token）。"""
    result = {
        "repo": "%s/%s" % (owner, repo),
        "ok": False,
        "stars": None,
        "forks": None,
        "openIssues": None,
        "lastCommit": None,
        "pushedAt": None,
        "error": None,
    }
    token = os.environ.get("GITHUB_TOKEN", "")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "kixiao-ops-check/1.0"}
    if token:
        headers["Authorization"] = "Bearer %s" % token

    # 1. 仓库基本信息
    api_url = "https://api.github.com/repos/%s/%s" % (owner, repo)
    try:
        req = urllib.request.Request(api_url, headers=headers)
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            data = json.loads(resp.read().decode())
        result["stars"] = data.get("stargazers_count")
        result["forks"] = data.get("forks_count")
        result["openIssues"] = data.get("open_issues_count")
        result["pushedAt"] = data.get("pushed_at")
        result["ok"] = True
    except Exception as e:
        result["error"] = "repo: %s: %s" % (type(e).__name__, e)
        return result

    # 2. 最近提交（只取最新一条）
    commits_url = "https://api.github.com/repos/%s/%s/commits?per_page=1" % (owner, repo)
    try:
        req = urllib.request.Request(commits_url, headers=headers)
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            commits = json.loads(resp.read().decode())
        if commits:
            sha = commits[0].get("sha", "")[:7]
            commit_date = commits[0].get("commit", {}).get("author", {}).get("date", "")
            result["lastCommit"] = "%s (%s)" % (sha, commit_date[:10] if commit_date else "unknown")
    except Exception as e:
        # 提交查询失败不阻塞整体，只记录
        result["lastCommit"] = "查询失败"
    return result


def save_log(artifact):
    """将巡检结果追加写入 JSONL 日志文件。"""
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(artifact, ensure_ascii=False) + "\n")
    except Exception:
        pass  # 日志写入失败不阻塞巡检


def run(ctx=None):
    sites = []
    alerts = []
    checked_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

    for d in DOMAINS:
        site = check_site(d["url"], d.get("keyword"))
        cert = check_ssl(d["name"])
        dns = check_dns(d["name"])

        entry = {
            "name": d["name"],
            "label": d["label"],
            "url": d["url"],
            "site": site,
            "ssl": cert,
            "dns": dns,
        }
        sites.append(entry)

        # 收集告警
        prefix = "[%s] " % d["name"]
        if not site["ok"]:
            alerts.append(prefix + "网站访问异常：%s" % (site["error"] or ("HTTP %s" % site["statusCode"]) or "未知错误"))
        elif site["keywordFound"] is False:
            alerts.append(prefix + "网站响应 200 但未包含关键内容「%s」（疑似白屏/错误页）" % site["keyword"])
        elif site["responseMs"] is not None and site["responseMs"] > SLOW_MS:
            alerts.append(prefix + "网站响应偏慢：%d ms" % site["responseMs"])
        if not cert["ok"]:
            if cert["daysLeft"] is not None and cert["daysLeft"] <= 0:
                alerts.append(prefix + "SSL 证书已过期！（%s 到期）" % cert["validTo"])
            else:
                alerts.append(prefix + "SSL 证书检查失败：%s" % (cert["error"] or "未知"))
        elif cert["daysLeft"] is not None and cert["daysLeft"] < 30:
            emoji, level = _cert_level(cert["daysLeft"])
            alerts.append("%s%s SSL 证书%s：剩余 %d 天（%s 到期）" % (prefix, emoji, level, cert["daysLeft"], cert["validTo"]))
        if not dns["ok"]:
            alerts.append(prefix + "DNS 解析异常：%s" % (dns["error"] or "未解析到任何 A 记录"))

    # GitHub 仓库检查
    github_results = []
    for g in GITHUB_REPOS:
        gh = check_github(g["owner"], g["repo"])
        gh["label"] = g["label"]
        github_results.append(gh)
        if not gh["ok"]:
            alerts.append("[GitHub %s/%s] 仓库检查失败：%s" % (g["owner"], g["repo"], gh["error"]))

    # 汇总
    if alerts:
        summary = "⚠️ 巡检发现 %d 项异常" % len(alerts)
    else:
        summary = "✅ 三域 + GitHub 全部正常"

    artifact = {
        "checkedAt": checked_at,
        "sites": sites,
        "github": github_results,
        "alerts": alerts,
        "summary": summary,
    }

    # 持久化日志
    save_log(artifact)

    return {"artifact": artifact}


def format_report(artifact):
    """将巡检结果格式化为人类可读的文本报告。"""
    lines = []
    lines.append("🔍 kixiao.cn 定时巡检报告")
    lines.append("时间: %s" % artifact["checkedAt"])
    lines.append("")

    for s in artifact["sites"]:
        icon = "✅" if (s["site"]["ok"] and s["ssl"]["ok"] and s["dns"]["ok"]) else "❌"
        lines.append("%s %s (%s)" % (icon, s["name"], s["label"]))

        site = s["site"]
        if site["ok"]:
            kw = " · 关键词✅" if site.get("keywordFound") is True else (
                " · 关键词❌" if site.get("keywordFound") is False else "")
            lines.append("   站点: HTTP %s · %d ms%s" % (site["statusCode"], site["responseMs"] or 0, kw))
        else:
            lines.append("   站点: ❌ %s" % (site["error"] or "访问失败"))

        cert = s["ssl"]
        if cert["ok"]:
            lines.append("   证书: %s %s 剩余 %d 天 (到期 %s, %s)" % (
                cert.get("levelEmoji", ""), cert.get("level", ""),
                cert["daysLeft"], cert["validTo"], cert["issuer"] or ""))
        else:
            lines.append("   证书: ❌ %s" % (cert["error"] or "检查失败"))

        dns = s["dns"]
        if dns["ok"]:
            lines.append("   DNS: %d 条记录 (%s)" % (len(dns["addresses"]), ", ".join(dns["addresses"][:3])))
        else:
            lines.append("   DNS: ❌ %s" % (dns["error"] or "解析失败"))
        lines.append("")

    # GitHub 仓库区块
    gh_list = artifact.get("github", [])
    if gh_list:
        lines.append("📦 GitHub 仓库")
        for gh in gh_list:
            if gh["ok"]:
                lines.append("  ✅ %s (%s)" % (gh["repo"], gh.get("label", "")))
                lines.append("     Star: %s · Fork: %s · 开放 Issue: %s" % (
                    gh["stars"], gh["forks"], gh["openIssues"]))
                lines.append("     最近提交: %s · 推送时间: %s" % (
                    gh.get("lastCommit", "-"), (gh.get("pushedAt") or "-")[:10]))
            else:
                lines.append("  ❌ %s — %s" % (gh["repo"], gh["error"] or "检查失败"))
        lines.append("")

    if artifact["alerts"]:
        lines.append("🚨 异常项 (%d):" % len(artifact["alerts"]))
        for a in artifact["alerts"]:
            lines.append("   %s" % a)
    else:
        lines.append("全部检查通过，无异常。")

    lines.append("")
    lines.append("巡检完成。")
    return "\n".join(lines)


# 本地直接运行入口（方便手动验证）
if __name__ == "__main__":
    result = run()
    print(format_report(result["artifact"]))
