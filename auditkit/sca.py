"""软件成分分析（SCA）：解析依赖清单并匹配已知漏洞。

支持：requirements.txt / package.json / pom.xml / go.mod / Gemfile / composer.json
离线库默认为内置精选语料，可通过 --vulndb 替换，或 --online 查询 OSV。
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Iterable

from .models import Finding, Severity
from .utils import compare_versions, match_constraint


def _resource_base() -> str:
    """源码运行时取包目录；PyInstaller 单文件运行时取解压出的临时目录。"""
    if getattr(sys, "frozen", False):
        return getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


DEFAULT_DB_PATH = os.path.join(_resource_base(), "vulndb.json")

OSV_ENDPOINT = "https://api.osv.dev/v1/querybatch"

MANIFEST_NAMES = {
    "requirements.txt": "PyPI",
    "pipfile": "PyPI",
    "package.json": "npm",
    "pom.xml": "Maven",
    "go.mod": "Go",
    "gemfile": "RubyGems",
    "composer.json": "Packagist",
}


@dataclass
class Dependency:
    name: str
    version: str
    ecosystem: str
    file: str
    line: int
    scope: str = "runtime"
    declared: str = ""


@dataclass
class Advisory:
    cve: str
    severity: str
    summary: str
    cwe: str = ""
    fixed: str = ""
    affected: str = ""
    source: str = "builtin"


@dataclass
class ScaResult:
    dependencies: list[Dependency] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    online_used: bool = False
    online_failed: str = ""


# ==================== 清单解析 ====================

_REQ_LINE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*([^#;]*)(?:;.*)?$"
)
_VERSION_IN_SPEC = re.compile(r"(\d+(?:\.\d+)*(?:[-._]?(?:alpha|beta|rc|a|b|dev|post)\d*)?)")


def _extract_version(spec: str) -> str:
    if not spec:
        return ""
    spec = spec.strip()
    match = re.search(r"===?\s*([0-9][^\s,;]*)", spec)
    if match:
        return match.group(1).strip()
    match = _VERSION_IN_SPEC.search(spec)
    return match.group(1) if match else ""


def parse_requirements(path: str, rel_path: str) -> list[Dependency]:
    deps: list[Dependency] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            lines = handle.readlines()
    except OSError:
        return deps
    for index, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith(("#", "-", "--")):
            continue
        if line.startswith(("git+", "http://", "https://", "file:")):
            continue
        match = _REQ_LINE.match(line)
        if not match:
            continue
        name, spec = match.group(1), (match.group(2) or "").strip()
        version = _extract_version(spec)
        if not version:
            continue
        deps.append(Dependency(name=name.lower(), version=version, ecosystem="PyPI",
                               file=rel_path, line=index, declared=line))
    return deps


def parse_package_json(path: str, rel_path: str) -> list[Dependency]:
    deps: list[Dependency] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            raw = handle.read()
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return deps
    lines = raw.splitlines()

    def find_line(name: str) -> int:
        needle = '"%s"' % name
        for idx, text in enumerate(lines, start=1):
            if needle in text and ":" in text:
                return idx
        return 0

    for section, scope in (("dependencies", "runtime"), ("devDependencies", "dev")):
        for name, spec in (data.get(section) or {}).items():
            version = _extract_version(str(spec))
            if not version:
                continue
            deps.append(Dependency(name=str(name).lower(), version=version, ecosystem="npm",
                                   file=rel_path, line=find_line(name), scope=scope,
                                   declared=str(spec)))
    return deps


def parse_pom(path: str, rel_path: str) -> list[Dependency]:
    deps: list[Dependency] = []
    try:
        tree = ET.parse(path)
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            raw_text = handle.read()
    except (OSError, ET.ParseError):
        return deps
    root = tree.getroot()
    prefix = ""
    if root.tag.startswith("{"):
        prefix = root.tag.split("}")[0] + "}"

    def find_line(artifact: str) -> int:
        needle = "<artifactId>%s</artifactId>" % artifact
        position = raw_text.find(needle)
        return raw_text.count("\n", 0, position) + 1 if position >= 0 else 0

    properties: dict[str, str] = {}
    for prop in root.findall("%sproperties" % prefix):
        for child in list(prop):
            key = child.tag.replace(prefix, "")
            properties[key] = (child.text or "").strip()

    def resolve(value: str) -> str:
        if not value:
            return ""
        for _ in range(3):
            match = re.search(r"\$\{([^}]+)\}", value)
            if not match:
                break
            replacement = properties.get(match.group(1), "")
            if not replacement:
                break
            value = value.replace(match.group(0), replacement)
        return value

    for node in root.iter():
        if node.tag.replace(prefix, "") != "dependency":
            continue
        group = artifact = version = ""
        for child in list(node):
            tag = child.tag.replace(prefix, "")
            if tag == "groupId":
                group = (child.text or "").strip()
            elif tag == "artifactId":
                artifact = (child.text or "").strip()
            elif tag == "version":
                version = (child.text or "").strip()
        if not group or not artifact:
            continue
        version = resolve(version)
        clean = _extract_version(version)
        if not clean:
            continue
        deps.append(Dependency(name=("%s:%s" % (group, artifact)).lower(), version=clean,
                               ecosystem="Maven", file=rel_path, line=find_line(artifact),
                               declared=version))
    return deps


def parse_go_mod(path: str, rel_path: str) -> list[Dependency]:
    deps: list[Dependency] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            lines = handle.readlines()
    except OSError:
        return deps
    in_block = False
    for index, raw in enumerate(lines, start=1):
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line.startswith(")"):
            in_block = False
            continue
        target = line
        if line.startswith("require "):
            target = line[len("require "):].strip()
        elif not in_block:
            continue
        match = re.match(r"^([A-Za-z0-9._\-/]+)\s+v([0-9][^\s]*)", target)
        if not match:
            continue
        scope = "dev" if "// indirect" in target else "runtime"
        deps.append(Dependency(name=match.group(1).lower(), version=match.group(2),
                               ecosystem="Go", file=rel_path, line=index, scope=scope,
                               declared=target))
    return deps


def parse_gemfile(path: str, rel_path: str) -> list[Dependency]:
    deps: list[Dependency] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            lines = handle.readlines()
    except OSError:
        return deps
    for index, raw in enumerate(lines, start=1):
        match = re.match(r"^\s*gem\s+[\"']([^\"']+)[\"']\s*(?:,\s*[\"']([^\"']+)[\"'])?", raw)
        if not match:
            continue
        version = _extract_version(match.group(2) or "")
        if not version:
            continue
        deps.append(Dependency(name=match.group(1).lower(), version=version,
                               ecosystem="RubyGems", file=rel_path, line=index,
                               declared=raw.strip()))
    return deps


def parse_composer(path: str, rel_path: str) -> list[Dependency]:
    deps: list[Dependency] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            raw = handle.read()
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return deps
    lines = raw.splitlines()
    for section, scope in (("require", "runtime"), ("require-dev", "dev")):
        for name, spec in (data.get(section) or {}).items():
            if name.startswith("php") or name.startswith("ext-"):
                continue
            version = _extract_version(str(spec))
            if not version:
                continue
            line = 0
            for idx, text in enumerate(lines, start=1):
                if '"%s"' % name in text:
                    line = idx
                    break
            deps.append(Dependency(name=name.lower(), version=version, ecosystem="Packagist",
                                   file=rel_path, line=line, scope=scope, declared=str(spec)))
    return deps


PARSERS = {
    "requirements.txt": parse_requirements,
    "pipfile": parse_requirements,
    "package.json": parse_package_json,
    "pom.xml": parse_pom,
    "go.mod": parse_go_mod,
    "gemfile": parse_gemfile,
    "composer.json": parse_composer,
}


def is_manifest(name: str) -> bool:
    lowered = name.lower()
    if lowered in MANIFEST_NAMES:
        return True
    return bool(re.match(r"^requirements[-_.\w]*\.txt$", lowered))


def parse_manifest(path: str, rel_path: str) -> list[Dependency]:
    name = os.path.basename(path).lower()
    if name not in PARSERS:
        if re.match(r"^requirements[-_.\w]*\.txt$", name):
            return parse_requirements(path, rel_path)
        return []
    return PARSERS[name](path, rel_path)


# ==================== 漏洞匹配 ====================

def load_vulndb(path: str | None = None) -> dict[str, dict[str, list[dict[str, Any]]]]:
    target = path or DEFAULT_DB_PATH
    with open(target, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    data.pop("_meta", None)
    return data


def _normalize(name: str, ecosystem: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()


def lookup(dep: Dependency, db: dict[str, dict[str, list[dict[str, Any]]]]) -> list[Advisory]:
    ecosystem_db = db.get(dep.ecosystem) or {}
    candidates = [dep.name, _normalize(dep.name, dep.ecosystem)]
    entries: list[dict[str, Any]] = []
    for key in candidates:
        if key in ecosystem_db:
            entries = ecosystem_db[key]
            break
    if not entries:
        # Maven 允许用 artifactId 兜底匹配（部分项目省略 groupId 前缀）
        if dep.ecosystem == "Maven" and ":" in dep.name:
            artifact = dep.name.split(":", 1)[1]
            for key, value in ecosystem_db.items():
                if key.endswith(":" + artifact):
                    entries = value
                    break

    advisories: list[Advisory] = []
    for entry in entries:
        affected = str(entry.get("affected") or "")
        if affected and not match_constraint(dep.version, affected):
            continue
        advisories.append(
            Advisory(
                cve=str(entry.get("id") or "UNKNOWN"),
                severity=str(entry.get("severity") or "medium"),
                summary=str(entry.get("summary") or ""),
                cwe=str(entry.get("cwe") or ""),
                fixed=str(entry.get("fixed") or ""),
                affected=affected,
            )
        )
    return advisories


# ==================== OSV 在线查询 ====================

def query_osv(deps: Iterable[Dependency], timeout: float = 8.0) -> tuple[dict[str, list[Advisory]], str]:
    """批量查询 OSV，返回 {(name, version): advisories} 与错误信息。"""
    deps = list(deps)
    if not deps:
        return {}, ""
    queries = [
        {"package": {"name": dep.name, "ecosystem": dep.ecosystem}, "version": dep.version}
        for dep in deps
    ]
    payload = json.dumps({"queries": queries}).encode("utf-8")
    request = urllib.request.Request(
        OSV_ENDPOINT,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "auditkit/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError, OSError) as exc:
        return {}, "OSV 查询失败：%s" % exc

    results: dict[str, list[Advisory]] = {}
    for dep, item in zip(deps, data.get("results") or []):
        advisories: list[Advisory] = []
        for vuln in item.get("vulns") or []:
            severity = "medium"
            db_specific = vuln.get("database_specific") or {}
            if isinstance(db_specific, dict) and db_specific.get("severity"):
                severity = str(db_specific["severity"]).lower()
            fixed = ""
            for affected in vuln.get("affected") or []:
                for rng in affected.get("ranges") or []:
                    for event in rng.get("events") or []:
                        if event.get("fixed"):
                            fixed = str(event["fixed"])
            advisories.append(
                Advisory(
                    cve=str(vuln.get("id") or "UNKNOWN"),
                    severity=severity if severity in ("critical", "high", "medium", "low") else "medium",
                    summary=str(vuln.get("summary") or vuln.get("details") or "")[:300],
                    fixed=fixed,
                    source="osv",
                )
            )
        if advisories:
            results["%s@%s" % (dep.name, dep.version)] = advisories
    return results, ""


# ==================== 主入口 ====================

def scan(
    files: list[tuple[str, str]],
    *,
    db_path: str | None = None,
    online: bool = False,
    include_dev: bool = True,
) -> ScaResult:
    """files 为 (绝对路径, 相对路径) 列表。"""
    result = ScaResult()
    try:
        db = load_vulndb(db_path)
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("加载漏洞库失败：%s" % exc) from exc

    for abs_path, rel_path in files:
        deps = parse_manifest(abs_path, rel_path)
        if deps:
            result.manifests.append(rel_path)
            result.dependencies.extend(d for d in deps if include_dev or d.scope != "dev")

    online_map: dict[str, list[Advisory]] = {}
    if online and result.dependencies:
        online_map, error = query_osv(result.dependencies)
        result.online_used = not error
        result.online_failed = error

    for dep in result.dependencies:
        advisories = lookup(dep, db)
        if online:
            for extra in online_map.get("%s@%s" % (dep.name, dep.version), []):
                if not any(a.cve == extra.cve for a in advisories):
                    advisories.append(extra)
        for advisory in advisories:
            try:
                severity = Severity.parse(advisory.severity)
            except ValueError:
                severity = Severity.MEDIUM
            fix_hint = ("修复版本 %s" % advisory.fixed) if advisory.fixed else "暂无官方修复版本"
            result.findings.append(
                Finding(
                    rule_id="SCA-%s" % advisory.cve,
                    title="依赖组件存在已知漏洞 %s" % advisory.cve,
                    severity=severity,
                    path=dep.file,
                    line=dep.line,
                    message="%s %s（%s）：%s。%s。" % (
                        dep.name, dep.version, dep.ecosystem, advisory.summary, fix_hint
                    ),
                    cwe=advisory.cwe or "CWE-1104",
                    owasp="A06:2021 易受攻击和过时的组件",
                    category="sca",
                    confidence=0.95,
                    snippet="%s:%s  %s" % (dep.file, dep.line or "-", dep.declared),
                    remediation=("升级 %s 至 %s 或更高版本；升级后回归相关功能。" % (dep.name, advisory.fixed))
                    if advisory.fixed else "关注上游公告，考虑替换该依赖或加装缓解措施。",
                    language=dep.ecosystem,
                    references=["https://osv.dev/vulnerability/%s" % advisory.cve],
                    extra={
                        "package": dep.name,
                        "installed": dep.version,
                        "fixed": advisory.fixed,
                        "cve": advisory.cve,
                        "source": advisory.source,
                        "scope": dep.scope,
                    },
                )
            )
    return result
