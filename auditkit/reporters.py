"""报告输出：Markdown / HTML / JSON / SARIF / CSV。"""
from __future__ import annotations

import csv
import html
import io
import json
import os
from datetime import datetime, timezone
from typing import Any

from .models import (
    CATEGORY_LABELS, SEVERITY_COLORS, SEVERITY_LABELS, SEVERITY_ORDER,
    Finding, ScanResult, Severity,
)

SEVERITY_TO_SARIF = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
SEVERITY_TO_CVSS = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
    "info": "0.0",
}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _short_path(path: str, limit: int = 68) -> str:
    return path if len(path) <= limit else "..." + path[-(limit - 3):]


# ==================== Markdown ====================

def render_markdown(result: ScanResult, meta: dict[str, Any] | None = None) -> str:
    meta = meta or {}
    counts = result.counts()
    out: list[str] = []
    out.append("# 代码安全审计报告")
    out.append("")
    out.append("> 扫描目标：`%s`  " % result.root)
    out.append("> 生成时间：%s  " % _now())
    out.append("> 工具版本：auditkit %s" % result.tool_version)
    out.append("")

    out.append("## 一、概览")
    out.append("")
    out.append("| 指标 | 数值 |")
    out.append("| --- | --- |")
    out.append("| 风险评分 | **%d / 100**（%s） |" % (
        result.risk_score(), SEVERITY_LABELS[result.risk_level()]))
    out.append("| 发现总数 | %d |" % len(result.findings))
    out.append("| 扫描文件 | %d（跳过 %d） |" % (result.files_scanned, result.files_skipped))
    out.append("| 代码行数 | %d |" % result.lines_scanned)
    out.append("| 加载规则 | %d 条 |" % result.rules_loaded)
    out.append("| 耗时 | %.2f 秒 |" % result.duration)
    if result.baseline_filtered:
        out.append("| 基线忽略 | %d |" % result.baseline_filtered)
    out.append("")

    out.append("| 严重级别 | 数量 |")
    out.append("| --- | --- |")
    for name in SEVERITY_ORDER:
        out.append("| %s | %d |" % (SEVERITY_LABELS[name], counts[name]))
    out.append("")

    if result.by_category():
        out.append("检测来源分布：")
        out.append("")
        for key, value in sorted(result.by_category().items(), key=lambda kv: -kv[1]):
            out.append("- %s：%d" % (CATEGORY_LABELS.get(key, key), value))
        out.append("")

    if meta.get("manifests"):
        out.append("识别到的依赖清单：%s（解析组件 %d 个）" % (
            "、".join("`%s`" % m for m in meta["manifests"]), meta.get("dependencies", 0)))
        out.append("")

    out.append("## 二、发现详情")
    out.append("")
    if not result.findings:
        out.append("未发现匹配的问题。建议结合人工审计确认业务逻辑缺陷与权限设计。")
        out.append("")
    for name in SEVERITY_ORDER:
        group = [f for f in result.findings if f.severity.value == name]
        if not group:
            continue
        out.append("### %s（%d）" % (SEVERITY_LABELS[name], len(group)))
        out.append("")
        for idx, finding in enumerate(group, start=1):
            out.append("#### %d. %s" % (idx, finding.title))
            out.append("")
            out.append("- **位置**：`%s:%d`" % (finding.path, finding.line))
            out.append("- **规则**：`%s`（%s，置信度 %.0f%%）" % (
                finding.rule_id, finding.category_label, finding.confidence * 100))
            if finding.cwe:
                out.append("- **CWE**：%s" % finding.cwe)
            if finding.owasp:
                out.append("- **OWASP**：%s" % finding.owasp)
            out.append("")
            out.append("**问题说明**：%s" % finding.message)
            out.append("")
            if finding.snippet:
                out.append("```%s" % _fence_lang(finding.language))
                out.append(finding.snippet)
                out.append("```")
                out.append("")
            if finding.remediation:
                out.append("**修复建议**：%s" % finding.remediation)
                out.append("")

    out.append("## 三、说明")
    out.append("")
    out.append("- 检测结果由规则匹配、污点分析与依赖比对自动生成，需人工复核后定级。")
    out.append("- 污点分析覆盖 Python 的请求参数到危险函数的数据流，跨函数仅追踪一层。")
    out.append("- 依赖漏洞基于声明版本评估，不反映实际安装版本；建议配合锁文件与 SBOM。")
    out.append("")
    return "\n".join(out)


def _fence_lang(language: str) -> str:
    return {
        "python": "python", "java": "java", "php": "php", "javascript": "javascript",
        "typescript": "typescript", "go": "go", "ruby": "ruby", "csharp": "csharp",
        "yaml": "yaml", "docker": "dockerfile", "shell": "bash", "sql": "sql",
    }.get(language, "")


# ==================== HTML ====================

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>代码安全审计报告 · {root_name}</title>
<style>
  :root {{
    --bg: #f5f6f8; --card: #ffffff; --line: #e4e7ec; --text: #101828;
    --muted: #667085; --brand: #1d4ed8; --brand-soft: #eef2ff;
    --critical: #b42318; --high: #d92d20; --medium: #dc6803; --low: #175cd3; --info: #475467;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 32px 20px 64px; background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", "PingFang SC", sans-serif;
    font-size: 14px; line-height: 1.65;
  }}
  .wrap {{ max-width: 1080px; margin: 0 auto; }}
  header.top {{ margin-bottom: 24px; }}
  .eyebrow {{ font-size: 12px; letter-spacing: .12em; text-transform: uppercase; color: var(--muted); }}
  h1 {{ font-size: 26px; margin: 6px 0 10px; letter-spacing: -.01em; }}
  .meta {{ display: flex; flex-wrap: wrap; gap: 6px 18px; color: var(--muted); font-size: 13px; }}
  .meta code {{ background: #fff; border: 1px solid var(--line); border-radius: 5px; padding: 1px 6px; }}
  .grid {{ display: grid; grid-template-columns: 1.1fr 2fr; gap: 16px; margin-bottom: 16px; }}
  @media (max-width: 820px) {{ .grid {{ grid-template-columns: 1fr; }} }}
  .card {{ background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 18px 20px; }}
  .card h2 {{ font-size: 13px; margin: 0 0 14px; color: var(--muted); font-weight: 600; letter-spacing: .04em; }}
  .score {{ display: flex; align-items: baseline; gap: 10px; }}
  .score .num {{ font-size: 52px; font-weight: 700; line-height: 1; letter-spacing: -.03em; }}
  .score .unit {{ color: var(--muted); font-size: 13px; }}
  .badge {{ display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }}
  .score-note {{ color: var(--muted); font-size: 12px; margin-top: 10px; }}
  .bars {{ display: grid; gap: 9px; }}
  .bar-row {{ display: grid; grid-template-columns: 52px 1fr 38px; align-items: center; gap: 10px; font-size: 13px; }}
  .bar-track {{ background: #f1f3f7; border-radius: 6px; height: 10px; overflow: hidden; }}
  .bar-fill {{ height: 100%; border-radius: 6px; }}
  .bar-num {{ text-align: right; font-variant-numeric: tabular-nums; color: var(--muted); }}
  .stats {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px; }}
  @media (max-width: 700px) {{ .stats {{ grid-template-columns: repeat(2, 1fr); }} }}
  .stat {{ background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px; }}
  .stat .k {{ font-size: 12px; color: var(--muted); }}
  .stat .v {{ font-size: 20px; font-weight: 650; margin-top: 2px; font-variant-numeric: tabular-nums; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin: 22px 0 12px; }}
  .filter {{
    border: 1px solid var(--line); background: #fff; color: var(--muted); border-radius: 999px;
    padding: 5px 13px; font-size: 13px; cursor: pointer; font-family: inherit;
  }}
  .filter.active {{ background: var(--brand); border-color: var(--brand); color: #fff; }}
  .search {{
    margin-left: auto; border: 1px solid var(--line); border-radius: 8px; padding: 6px 11px;
    font-size: 13px; min-width: 210px; font-family: inherit; color: var(--text); background: #fff;
  }}
  details.finding {{
    background: var(--card); border: 1px solid var(--line); border-radius: 10px;
    margin-bottom: 10px; overflow: hidden;
  }}
  details.finding[open] {{ border-color: #c7d2fe; }}
  summary {{ display: flex; gap: 12px; align-items: flex-start; padding: 13px 16px; cursor: pointer; list-style: none; }}
  summary::-webkit-details-marker {{ display: none; }}
  .sev {{ flex: 0 0 auto; font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 5px; color: #fff; margin-top: 2px; }}
  .title-block {{ flex: 1; min-width: 0; }}
  .title {{ font-weight: 600; font-size: 14.5px; }}
  .loc {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; color: var(--muted); margin-top: 2px; word-break: break-all; }}
  .body {{ padding: 0 16px 16px 16px; border-top: 1px solid var(--line); }}
  .tags {{ display: flex; flex-wrap: wrap; gap: 6px; margin: 12px 0; }}
  .tag {{ font-size: 11.5px; border: 1px solid var(--line); border-radius: 5px; padding: 1px 7px; color: var(--muted); background: #fafbfc; }}
  pre.code {{
    background: #0f172a; color: #e2e8f0; border-radius: 8px; padding: 12px 14px; overflow-x: auto;
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12.5px; line-height: 1.7; margin: 12px 0;
  }}
  pre.code .hit {{ background: rgba(248, 113, 113, .18); display: block; }}
  .block-label {{ font-size: 12px; font-weight: 650; color: var(--muted); letter-spacing: .03em; margin: 14px 0 4px; }}
  .message {{ margin: 4px 0 0; }}
  .fix {{ background: #f6f8ff; border-left: 3px solid var(--brand); border-radius: 0 6px 6px 0; padding: 10px 13px; margin-top: 6px; }}
  footer {{ margin-top: 30px; color: var(--muted); font-size: 12px; text-align: center; line-height: 1.9; }}
  .empty {{ background: var(--card); border: 1px dashed var(--line); border-radius: 10px; padding: 40px; text-align: center; color: var(--muted); }}
  .cat-chips {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .chip {{ font-size: 12px; background: var(--brand-soft); color: var(--brand); border-radius: 6px; padding: 3px 9px; }}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="eyebrow">SECURITY CODE AUDIT</div>
    <h1>代码安全审计报告</h1>
    <div class="meta">
      <span>扫描目标 <code>{root}</code></span>
      <span>生成时间 {now}</span>
      <span>auditkit {version}</span>
    </div>
  </header>

  <div class="grid">
    <div class="card">
      <h2>风险评分</h2>
      <div class="score">
        <span class="num" style="color:{score_color}">{score}</span>
        <span class="unit">/ 100</span>
        <span class="badge" style="background:{score_color}1a;color:{score_color}">{score_label}</span>
      </div>
      <div class="score-note">评分综合严重级别与置信度，越高越危险；单条严重问题即可显著拉高。</div>
    </div>
    <div class="card">
      <h2>严重级别分布</h2>
      <div class="bars">{bars}</div>
    </div>
  </div>

  <div class="stats">
    <div class="stat"><div class="k">发现总数</div><div class="v">{total}</div></div>
    <div class="stat"><div class="k">扫描文件</div><div class="v">{files}</div></div>
    <div class="stat"><div class="k">代码行数</div><div class="v">{lines}</div></div>
    <div class="stat"><div class="k">耗时</div><div class="v">{duration}</div></div>
  </div>

  <div class="card" style="margin-bottom:16px">
    <h2>检测来源</h2>
    <div class="cat-chips">{category_chips}</div>
    <div class="score-note">{extra_note}</div>
  </div>

  <div class="toolbar">
    <button class="filter active" data-sev="all">全部 {total}</button>
    {filter_buttons}
    <input class="search" id="q" type="search" placeholder="搜索标题 / 文件 / 规则">
  </div>

  <div id="list">
    {findings}
  </div>

  <footer>
    由 auditkit {version} 自动生成 · 结果需人工复核后定级<br>
    静态分析存在误报与漏报，建议与代码评审、动态测试结合使用
  </footer>
</div>
<script>
(function () {{
  var cards = Array.prototype.slice.call(document.querySelectorAll('details.finding'));
  var buttons = Array.prototype.slice.call(document.querySelectorAll('.filter'));
  var search = document.getElementById('q');
  var sev = 'all';
  function apply() {{
    var q = (search.value || '').toLowerCase();
    cards.forEach(function (card) {{
      var okSev = sev === 'all' || card.dataset.sev === sev;
      var okText = !q || card.dataset.text.indexOf(q) !== -1;
      card.style.display = (okSev && okText) ? '' : 'none';
    }});
  }}
  buttons.forEach(function (btn) {{
    btn.addEventListener('click', function () {{
      buttons.forEach(function (b) {{ b.classList.remove('active'); }});
      btn.classList.add('active');
      sev = btn.dataset.sev;
      apply();
    }});
  }});
  search.addEventListener('input', apply);
}})();
</script>
</body>
</html>
"""


def _esc(text: str) -> str:
    return html.escape(text or "", quote=True)


def render_html(result: ScanResult, meta: dict[str, Any] | None = None) -> str:
    meta = meta or {}
    counts = result.counts()
    total = len(result.findings)
    score = result.risk_score()
    level = result.risk_level()
    score_color = SEVERITY_COLORS.get(level, "#475467")

    max_count = max(counts.values()) or 1
    bars = []
    for name in SEVERITY_ORDER:
        value = counts[name]
        width = (value / max_count) * 100 if max_count else 0
        bars.append(
            '<div class="bar-row"><span>{label}</span>'
            '<span class="bar-track"><span class="bar-fill" style="width:{w:.0f}%;background:{color}"></span></span>'
            '<span class="bar-num">{value}</span></div>'.format(
                label=SEVERITY_LABELS[name], w=width, color=SEVERITY_COLORS[name], value=value
            )
        )

    filter_buttons = []
    for name in SEVERITY_ORDER:
        if counts[name] == 0:
            continue
        filter_buttons.append(
            '<button class="filter" data-sev="%s">%s %d</button>' % (
                name, SEVERITY_LABELS[name], counts[name])
        )

    category_chips = []
    for key, value in sorted(result.by_category().items(), key=lambda kv: -kv[1]):
        category_chips.append('<span class="chip">%s %d</span>' % (
            _esc(CATEGORY_LABELS.get(key, key)), value))

    extra_parts = []
    if meta.get("manifests"):
        extra_parts.append("依赖清单 %d 个，解析组件 %d 个" % (
            len(meta["manifests"]), meta.get("dependencies", 0)))
    if result.baseline_filtered:
        extra_parts.append("基线忽略 %d 条" % result.baseline_filtered)
    if result.suppressed:
        extra_parts.append("代码内标记忽略 %d 条" % result.suppressed)
    if meta.get("sca_online"):
        extra_parts.append("已启用 OSV 在线查询")
    elif meta.get("sca_error"):
        extra_parts.append(meta["sca_error"])

    blocks = []
    for finding in result.findings:
        blocks.append(_render_finding_html(finding))

    if not blocks:
        blocks.append(
            '<div class="empty">未发现匹配的问题。<br>'
            '静态规则无法覆盖业务逻辑缺陷，建议结合人工审计与动态测试。</div>'
        )

    return _HTML_TEMPLATE.format(
        root_name=_esc(os.path.basename(result.root) or result.root),
        root=_esc(result.root),
        now=_now(),
        version=_esc(result.tool_version),
        score=score,
        score_color=score_color,
        score_label=SEVERITY_LABELS[level],
        bars="".join(bars),
        total=total,
        files=result.files_scanned,
        lines="%d" % result.lines_scanned,
        duration="%.2f 秒" % result.duration,
        category_chips="".join(category_chips) or '<span class="chip">无</span>',
        extra_note=" ｜ ".join(_esc(x) for x in extra_parts) or "未配置额外数据源",
        filter_buttons="".join(filter_buttons),
        findings="\n".join(blocks),
    )


def _render_finding_html(finding: Finding) -> str:
    color = SEVERITY_COLORS[finding.severity.value]
    tags = []
    tags.append('<span class="tag">%s</span>' % _esc(finding.rule_id))
    if finding.cwe:
        tags.append('<span class="tag">%s</span>' % _esc(finding.cwe))
    if finding.owasp:
        tags.append('<span class="tag">%s</span>' % _esc(finding.owasp))
    tags.append('<span class="tag">%s</span>' % _esc(finding.category_label))
    tags.append('<span class="tag">置信度 %.0f%%</span>' % (finding.confidence * 100))
    if finding.language:
        tags.append('<span class="tag">%s</span>' % _esc(finding.language))

    code_html = ""
    if finding.snippet:
        lines = []
        for line in finding.snippet.splitlines():
            escaped = _esc(line)
            lines.append('<span class="hit">%s</span>' % escaped if line.startswith(">>") else escaped)
        code_html = '<pre class="code">%s</pre>' % "\n".join(lines)

    fix_html = ('<div class="block-label">修复建议</div><div class="fix">%s</div>'
                % _esc(finding.remediation)) if finding.remediation else ""

    search_text = " ".join([finding.title, finding.path, finding.rule_id,
                            finding.message, finding.cwe]).lower()

    return (
        '<details class="finding" data-sev="{sev}" data-text="{text}">'
        '<summary><span class="sev" style="background:{color}">{label}</span>'
        '<span class="title-block"><span class="title">{title}</span>'
        '<div class="loc">{path}:{line}</div></span></summary>'
        '<div class="body"><div class="tags">{tags}</div>'
        '<div class="block-label">问题说明</div><div class="message">{message}</div>'
        '{code}{fix}</div></details>'
    ).format(
        sev=finding.severity.value,
        text=_esc(search_text),
        color=color,
        label=finding.severity.label,
        title=_esc(finding.title),
        path=_esc(_short_path(finding.path)),
        line=finding.line,
        tags="".join(tags),
        message=_esc(finding.message),
        code=code_html,
        fix=fix_html,
    )


# ==================== JSON ====================

def render_json(result: ScanResult, meta: dict[str, Any] | None = None) -> str:
    payload = {
        "tool": {"name": "auditkit", "version": result.tool_version},
        "generated_at": _now(),
        "scan": {
            "root": result.root,
            "files_scanned": result.files_scanned,
            "files_skipped": result.files_skipped,
            "lines_scanned": result.lines_scanned,
            "duration_seconds": round(result.duration, 2),
            "rules_loaded": result.rules_loaded,
        },
        "summary": {
            "risk_score": result.risk_score(),
            "risk_level": result.risk_level(),
            "total": len(result.findings),
            "counts": result.counts(),
            "by_category": result.by_category(),
            "baseline_filtered": result.baseline_filtered,
            "suppressed": result.suppressed,
        },
        "findings": [f.to_dict() for f in result.findings],
    }
    if meta:
        payload["meta"] = meta
    if result.errors:
        payload["errors"] = result.errors[:50]
    return json.dumps(payload, indent=2, ensure_ascii=False)


# ==================== SARIF ====================

def render_sarif(result: ScanResult, meta: dict[str, Any] | None = None) -> str:
    rules_index: dict[str, int] = {}
    rules: list[dict[str, Any]] = []
    for finding in result.findings:
        if finding.rule_id in rules_index:
            continue
        rules_index[finding.rule_id] = len(rules)
        rule: dict[str, Any] = {
            "id": finding.rule_id,
            "name": finding.rule_id,
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.message},
            "defaultConfiguration": {
                "level": SEVERITY_TO_SARIF[finding.severity.value]
            },
            "properties": {
                "tags": [t for t in [finding.cwe, finding.owasp, finding.category] if t],
                "security-severity": SEVERITY_TO_CVSS[finding.severity.value],
                "precision": "high" if finding.confidence >= 0.85 else "medium",
            },
        }
        if finding.remediation:
            rule["help"] = {"text": finding.remediation, "markdown": finding.remediation}
        rules.append(rule)

    results = []
    for finding in result.findings:
        result_item: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "ruleIndex": rules_index[finding.rule_id],
            "level": SEVERITY_TO_SARIF[finding.severity.value],
            "message": {"text": "%s：%s" % (finding.title, finding.message)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.path, "uriBaseId": "SRCROOT"},
                    "region": {
                        "startLine": max(1, finding.line),
                        "startColumn": max(1, finding.column or 1),
                        "endLine": max(1, finding.end_line or finding.line),
                    },
                }
            }],
            "partialFingerprints": {"primaryLocationLineHash": finding.fingerprint},
            "properties": {
                "security-severity": SEVERITY_TO_CVSS[finding.severity.value],
                "confidence": round(finding.confidence, 2),
                "category": finding.category,
                **({"cwe": finding.cwe} if finding.cwe else {}),
            },
        }
        results.append(result_item)

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "auditkit",
                    "version": result.tool_version,
                    "informationUri": "https://github.com/",
                    "rules": rules,
                }
            },
            "originalUriBaseIds": {"SRCROOT": {"uri": "file:///"}},
            "results": results,
            "invocations": [{
                "executionSuccessful": not result.errors,
                "endTimeUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }],
        }],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


# ==================== CSV ====================

def render_csv(result: ScanResult, meta: dict[str, Any] | None = None) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "rule_id", "severity", "category", "path", "line", "cwe", "owasp",
        "title", "message", "remediation", "confidence",
    ])
    for finding in result.findings:
        writer.writerow([
            finding.rule_id, finding.severity.value, finding.category, finding.path,
            finding.line, finding.cwe, finding.owasp, finding.title,
            finding.message, finding.remediation, "%.2f" % finding.confidence,
        ])
    return buffer.getvalue()


# ==================== 写盘 ====================

WRITERS = {
    "md": (render_markdown, "audit-report.md"),
    "html": (render_html, "audit-report.html"),
    "json": (render_json, "audit-report.json"),
    "sarif": (render_sarif, "audit-report.sarif"),
    "csv": (render_csv, "audit-report.csv"),
}


def write_reports(
    result: ScanResult,
    formats: list[str],
    out_dir: str,
    meta: dict[str, Any] | None = None,
) -> dict[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    written: dict[str, str] = {}
    for fmt in formats:
        fmt = fmt.lower()
        if fmt not in WRITERS:
            continue
        renderer, filename = WRITERS[fmt]
        path = os.path.join(out_dir, filename)
        content = renderer(result, meta)
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
        written[fmt] = os.path.abspath(path)
    return written
