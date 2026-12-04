"""扫描调度：遍历文件 -> 逐文件分析 -> 聚合、去重、评分、导出。"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional

from . import files as fileutil
from . import rules as rulelib
from .model import (SEVERITY_LABEL, SEVERITY_RANK, FileReport, Finding,
                    score_of, summarize)
from .pyast import analyze_python

ProgressCb = Callable[[str, int, int, str], None]  # stage, done, total, current


@dataclass
class ScanOptions:
    max_files: int = 4000
    min_severity: str = "info"
    excludes: List[str] = field(default_factory=list)
    skip_vendor: bool = True  # 跳过 plugins/vendor 目录与 >200KB 的第三方单文件


def scan_file_text(relpath: str, text: str, lang: Optional[str] = None) -> List[Finding]:
    """分析单个文件的文本内容（供增量重扫复用）。"""
    lang = lang or fileutil.language_of(relpath)
    found: List[Finding] = []

    # 1) 模式规则（全语言）
    found.extend(rulelib.scan_text(text, lang, relpath))

    # 2) Python 语义分析（AST + 污点），同 uid 覆盖正则结果
    if lang == "python":
        ast_findings = analyze_python(text, relpath)
        if ast_findings:
            merged = {f.uid: f for f in found}
            for f in ast_findings:
                old = merged.get(f.uid)
                if old is None or SEVERITY_RANK.get(f.severity, 0) >= SEVERITY_RANK.get(old.severity, 0):
                    merged[f.uid] = f
            found = list(merged.values())

    # 3) 文件级检查
    if relpath.endswith((".pem", ".key", ".p12", ".pfx")) or os.path.basename(relpath) in ("id_rsa", "id_ed25519"):
        found.append(Finding(
            rule_id="file.private_key", title="私钥文件被纳入版本管理", severity="critical",
            file=relpath, line=1, column=1,
            message="密钥类文件不应出现在代码仓库中，任何能读取仓库的人都可冒用该身份。",
            fix="从仓库移除并加入 .gitignore，同时在服务端轮换密钥。",
            cwe="CWE-798", category="凭据泄露", confidence="high", engine="file",
            snippet=os.path.basename(relpath),
        ))
    if os.path.basename(relpath) == ".env":
        found.append(Finding(
            rule_id="file.env_committed", title=".env 文件被提交", severity="high",
            file=relpath, line=1, column=1,
            message=".env 通常保存数据库口令与第三方密钥，提交后等同泄露。",
            fix="加入 .gitignore，并提供 .env.example 作为模板。",
            cwe="CWE-538", category="凭据泄露", confidence="high", engine="file",
            snippet=".env",
        ))
    return found


def _dedupe(findings: List[Finding]) -> List[Finding]:
    merged: Dict[str, Finding] = {}
    for f in findings:
        old = merged.get(f.uid)
        if old is None or SEVERITY_RANK.get(f.severity, 0) >= SEVERITY_RANK.get(old.severity, 0):
            merged[f.uid] = f
    return list(merged.values())


def scan_project(root: str, options: ScanOptions | None = None,
                 progress: Optional[ProgressCb] = None) -> dict:
    options = options or ScanOptions()
    root = os.path.abspath(root)
    started = time.time()
    if progress:
        progress("discover", 0, 0, "")

    targets = fileutil.walk_source_files(
        root, max_files=options.max_files, excludes=set(options.excludes or []),
        skip_vendor=options.skip_vendor,
    )
    total = len(targets)
    reports: List[FileReport] = []
    all_findings: List[Finding] = []
    truncated = total >= options.max_files

    for idx, (abspath, relpath) in enumerate(targets, start=1):
        text = fileutil.read_text(abspath)
        lang = fileutil.language_of(relpath)
        findings = scan_file_text(relpath, text, lang)
        if findings:
            reports.append(FileReport(
                path=relpath, language=lang,
                lines=text.count("\n") + 1, findings=findings,
            ))
            all_findings.extend(findings)
        if progress and (idx % 10 == 0 or idx == total):
            progress("scan", idx, total, relpath)

    findings = _dedupe(all_findings)
    min_rank = SEVERITY_RANK.get(options.min_severity, 1)
    findings = [f for f in findings if SEVERITY_RANK.get(f.severity, 0) >= min_rank]
    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.file, f.line))

    # 重新挂载到文件报告上（过滤后）
    by_file: Dict[str, List[Finding]] = {}
    for f in findings:
        by_file.setdefault(f.file, []).append(f)
    for r in reports:
        r.findings = by_file.get(r.path, [])
    reports = [r for r in reports if r.findings]
    reports.sort(key=lambda r: (-r.risk, r.path))

    stats = summarize(findings)
    result = {
        "root": root,
        "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "duration_ms": int((time.time() - started) * 1000),
        "files_total": total,
        "files_with_issues": len(reports),
        "lines_total": sum(r.lines for r in reports) if reports else 0,
        "findings": [f.to_dict() for f in findings],
        "files": [r.to_dict() for r in reports],
        "stats": stats,
        "score": score_of(findings, total),
        "truncated": truncated,
        "tree": build_tree(root, [t[1] for t in targets], by_file),
    }
    if progress:
        progress("done", total, total, "")
    return result


def build_tree(root: str, rel_paths: List[str],
               findings_by_file: Dict[str, List[Finding]]) -> dict:
    """构建目录树，文件节点带告警数量与风险分。"""
    top = {"name": os.path.basename(root) or root, "path": "", "type": "dir",
           "children": [], "total": 0, "worst": ""}
    index: Dict[str, dict] = {"": top}

    for rel in sorted(rel_paths):
        parts = rel.split("/")
        parent_path = ""
        for i, part in enumerate(parts[:-1]):
            cur = f"{parent_path}{part}/"
            if cur not in index:
                node = {"name": part, "path": cur.rstrip("/"), "type": "dir",
                        "children": [], "total": 0, "worst": ""}
                index[parent_path]["children"].append(node)
                index[cur] = node
            parent_path = cur

        fs = findings_by_file.get(rel, [])
        worst = ""
        if fs:
            worst = max(fs, key=lambda f: SEVERITY_RANK.get(f.severity, 0)).severity
        node = {"name": parts[-1], "path": rel, "type": "file",
                "children": [], "total": len(fs), "worst": worst,
                "lang": fileutil.language_of(rel),
                "mode": fileutil.CM_MODE.get(fileutil.language_of(rel), "null")}
        index[parent_path]["children"].append(node)

        # 回填祖先计数
        parent_path = ""
        for part in parts[:-1]:
            parent_path = f"{parent_path}{part}/"
            if parent_path in index:
                index[parent_path]["total"] += len(fs)
                if worst and (not index[parent_path]["worst"]
                              or SEVERITY_RANK[worst] > SEVERITY_RANK[index[parent_path]["worst"]]):
                    index[parent_path]["worst"] = worst

    def sort_children(node: dict) -> None:
        node["children"].sort(key=lambda c: (c["type"] != "dir", -c["total"], c["name"].lower()))
        for c in node["children"]:
            if c["type"] == "dir":
                sort_children(c)

    sort_children(top)
    return top


# ------------------------------ 报告导出 ------------------------------

def to_markdown(result: dict) -> str:
    stats = result["stats"]
    sc = result["score"]
    out = [
        f"# 代码审计报告 · {os.path.basename(result['root']) or result['root']}",
        "",
        f"- 扫描路径：`{result['root']}`",
        f"- 扫描时间：{result['scanned_at']}（耗时 {result['duration_ms']} ms）",
        f"- 文件数量：{result['files_total']}（有问题 {result['files_with_issues']}）",
        f"- 安全评分：**{sc['score']} / 100（{sc['grade']}）**",
        "",
        "| 严重 | 高危 | 中危 | 低危 | 合计 |",
        "| --- | --- | --- | --- | --- |",
        f"| {stats.get('critical',0)} | {stats.get('high',0)} | {stats.get('medium',0)} "
        f"| {stats.get('low',0)} | {stats['total']} |",
        "",
        "## 告警明细",
        "",
    ]
    for f in result["findings"]:
        out += [
            f"### [{SEVERITY_LABEL.get(f['severity'], f['severity'])}] {f['title']}",
            f"- 位置：`{f['file']}:{f['line']}`",
            f"- 规则：`{f['rule_id']}`　{f['cwe']}　置信度：{f['confidence']}",
            f"- 代码：`{f['snippet']}`",
            f"- 风险：{f['message']}",
            f"- 修复：{f['fix']}",
            "",
        ]
    return "\n".join(out)


def to_html(result: dict) -> str:
    stats, sc = result["stats"], result["score"]
    color = {"critical": "#b3261e", "high": "#d9480f", "medium": "#b26b00", "low": "#2b6cb0"}
    rows = []
    for f in result["findings"]:
        c = color.get(f["severity"], "#555")
        rows.append(f"""
      <tr>
        <td><span class="sev" style="background:{c}">{SEVERITY_LABEL.get(f['severity'])}</span></td>
        <td class="t">{f['title']}<div class="meta">{f['rule_id']} · {f['cwe']} · 置信度 {f['confidence']}</div></td>
        <td class="p">{f['file']}:{f['line']}</td>
        <td class="m">{f['message']}<div class="fix">修复：{f['fix']}</div></td>
      </tr>""")
    return f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<title>代码审计报告</title><style>
body{{font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;margin:0;background:#f6f7f9;color:#1b1f24}}
.wrap{{max-width:1080px;margin:0 auto;padding:32px 24px 64px}}
h1{{font-size:24px;margin:0 0 6px}}
.sub{{color:#667085;font-size:13px;margin-bottom:24px}}
.cards{{display:flex;gap:12px;margin-bottom:24px;flex-wrap:wrap}}
.card{{background:#fff;border:1px solid #e6e8ec;border-radius:10px;padding:14px 18px;min-width:120px}}
.card b{{display:block;font-size:22px}}
.card span{{color:#667085;font-size:12px}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e6e8ec;border-radius:10px;overflow:hidden;font-size:13px}}
th{{background:#fafbfc;text-align:left;padding:10px 12px;font-weight:600;color:#475467;border-bottom:1px solid #e6e8ec}}
td{{padding:12px;border-bottom:1px solid #f0f1f4;vertical-align:top}}
.sev{{color:#fff;border-radius:5px;padding:2px 8px;font-size:12px;white-space:nowrap}}
.t{{font-weight:600;min-width:180px}} .meta{{font-weight:400;color:#8b93a1;font-size:11px;margin-top:3px}}
.p{{font-family:ui-monospace,Consolas,monospace;color:#475467;font-size:12px;min-width:200px;word-break:break-all}}
.m{{color:#344054}} .fix{{color:#0f7b3f;font-size:12px;margin-top:4px}}
</style></head><body><div class="wrap">
<h1>代码审计报告</h1>
<div class="sub">{result['root']} · {result['scanned_at']} · {result['files_total']} 个文件 · 耗时 {result['duration_ms']} ms</div>
<div class="cards">
  <div class="card"><b>{sc['score']}</b><span>安全评分（{sc['grade']}）</span></div>
  <div class="card"><b style="color:#b3261e">{stats.get('critical',0)}</b><span>严重</span></div>
  <div class="card"><b style="color:#d9480f">{stats.get('high',0)}</b><span>高危</span></div>
  <div class="card"><b style="color:#b26b00">{stats.get('medium',0)}</b><span>中危</span></div>
  <div class="card"><b style="color:#2b6cb0">{stats.get('low',0)}</b><span>低危</span></div>
</div>
<table><thead><tr><th>级别</th><th>问题</th><th>位置</th><th>说明与修复</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
</div></body></html>"""
