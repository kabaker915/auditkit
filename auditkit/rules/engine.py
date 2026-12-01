"""规则引擎：规则加载、校验、逐文件匹配与误报过滤。"""
from __future__ import annotations

import bisect
import json
import os
import re
from typing import Any, Iterable

from ..models import Finding, Severity
from ..utils import extract_snippet, matches_any, strip_comment
from ..analysis.entropy import shannon_entropy

IGNORE_MARKERS = ("auditkit:ignore", "auditkit: ignore", "ak-ignore", "nosec", "noqa: audit")

DEFAULT_ID = "CUSTOM-000"


class RuleError(ValueError):
    """规则定义非法。"""


class Rule:
    """编译后的规则对象。"""

    __slots__ = (
        "id", "title", "severity", "category", "languages", "file_pattern",
        "pattern_src", "message", "remediation", "confidence", "cwe", "owasp",
        "entropy_min", "skip_comments", "tags", "references",
        "_pattern", "_exclude", "_requires", "_absent",
    )

    def __init__(self, data: dict[str, Any]):
        try:
            self.id = str(data["id"])
            self.title = str(data["title"])
        except KeyError as exc:
            raise RuleError("规则缺少必填字段 %s" % exc) from exc

        try:
            self.severity = Severity.parse(str(data.get("severity", "medium")))
        except ValueError as exc:
            raise RuleError("规则 %s: %s" % (self.id, exc)) from exc

        self.category = str(data.get("category", "pattern"))
        self.languages = [str(x).lower() for x in data.get("languages") or []]
        self.file_pattern = [str(x) for x in data.get("file_pattern") or []]
        self.pattern_src = str(data.get("pattern", ""))
        if not self.pattern_src:
            raise RuleError("规则 %s 缺少 pattern" % self.id)
        self.message = str(data.get("message") or self.title)
        self.remediation = str(data.get("remediation") or "")
        self.cwe = str(data.get("cwe") or "")
        self.owasp = str(data.get("owasp") or "")
        self.confidence = float(data.get("confidence", 0.8))
        self.entropy_min = float(data.get("entropy_min") or 0.0)
        self.skip_comments = bool(data.get("skip_comments", True))
        self.tags = [str(x) for x in data.get("tags") or []]
        self.references = [str(x) for x in data.get("references") or []]

        self._pattern = self._compile(self.pattern_src)
        self._exclude = [self._compile(p) for p in data.get("exclude") or []]
        self._requires = [self._compile(p) for p in data.get("requires") or []]
        self._absent = [self._compile(p) for p in data.get("absent") or []]

        if not (0.0 <= self.confidence <= 1.0):
            raise RuleError("规则 %s 的 confidence 必须在 0-1 之间" % self.id)

    def _compile(self, pattern: str) -> re.Pattern:
        try:
            return re.compile(pattern, re.MULTILINE)
        except re.error as exc:
            raise RuleError("规则 %s 的正则无法编译: %s（%s）" % (self.id, pattern, exc)) from exc

    def applies_to(self, language: str, name: str) -> bool:
        if self.languages and language not in self.languages:
            return False
        if self.file_pattern and not matches_any(name, name, self.file_pattern):
            return False
        return True

    def gate(self, text: str) -> bool:
        """文件级前置判断：absent / requires。"""
        for pattern in self._absent:
            if pattern.search(text):
                return False
        for pattern in self._requires:
            if not pattern.search(text):
                return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "languages": self.languages,
            "file_pattern": self.file_pattern,
            "pattern": self.pattern_src,
            "cwe": self.cwe,
            "confidence": self.confidence,
            "tags": self.tags,
        }


class RuleSet:
    """一组规则，支持按语言快速筛选。"""

    def __init__(self, rules: Iterable[Rule]):
        self.rules = list(rules)
        self._by_language: dict[str, list[Rule]] = {}
        self._universal: list[Rule] = []
        for rule in self.rules:
            if rule.languages:
                for lang in rule.languages:
                    self._by_language.setdefault(lang, []).append(rule)
            else:
                self._universal.append(rule)
        # 同一规则可能在多个语言分桶中重复，按 id 去重
        seen: set[str] = set()
        self.rules = [r for r in self.rules if not (r.id in seen or seen.add(r.id))]

    def __len__(self) -> int:
        return len(self.rules)

    def for_language(self, language: str) -> list[Rule]:
        return self._universal + self._by_language.get(language, [])

    def filter(
        self,
        *,
        include_tags: Iterable[str] = (),
        exclude_tags: Iterable[str] = (),
        min_severity: Severity | None = None,
    ) -> "RuleSet":
        include = {t.lower() for t in include_tags}
        exclude = {t.lower() for t in exclude_tags}
        kept: list[Rule] = []
        for rule in self.rules:
            tags = {t.lower() for t in rule.tags}
            if include and not (tags & include):
                continue
            if exclude and (tags & exclude):
                continue
            if min_severity and rule.severity.rank < min_severity.rank:
                continue
            kept.append(rule)
        return RuleSet(kept)


class ScannerEngine:
    """把文本文件跑一遍规则，产出 Finding。"""

    def __init__(self, ruleset: RuleSet):
        self.ruleset = ruleset
        self.suppressed = 0

    def scan_text(
        self,
        text: str,
        rel_path: str,
        language: str,
        name: str | None = None,
    ) -> list[Finding]:
        name = name or os.path.basename(rel_path)
        lines = text.splitlines()
        line_starts = _line_offsets(text)
        findings: list[Finding] = []
        seen: set[tuple[str, int]] = set()

        for rule in self.ruleset.for_language(language):
            if not rule.applies_to(language, name):
                continue
            if not rule.gate(text):
                continue
            for match in rule._pattern.finditer(text):
                line_no = bisect.bisect_right(line_starts, match.start())
                line_text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""

                # 纯注释行、忽略标记
                if rule.skip_comments and not strip_comment(line_text, language):
                    continue
                if _is_ignored(lines, line_no):
                    self.suppressed += 1
                    continue
                if any(p.search(line_text) for p in rule._exclude):
                    continue

                key = (rule.id, line_no)
                if key in seen:
                    continue

                matched_text = match.group(0)
                if rule.entropy_min > 0:
                    payload = match.group(1) if match.groups() else matched_text
                    if shannon_entropy(payload) < rule.entropy_min:
                        continue

                seen.add(key)
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        title=rule.title,
                        severity=rule.severity,
                        path=rel_path,
                        line=line_no,
                        column=match.start() - line_starts[line_no - 1] + 1,
                        message=rule.message,
                        cwe=rule.cwe,
                        owasp=rule.owasp,
                        category=rule.category,
                        confidence=rule.confidence,
                        snippet=extract_snippet(lines, line_no),
                        remediation=rule.remediation,
                        language=language,
                        references=list(rule.references),
                        extra={"match": matched_text[:200]},
                    )
                )
        return findings


def _line_offsets(text: str) -> list[int]:
    offsets = [0]
    index = text.find("\n")
    while index != -1:
        offsets.append(index + 1)
        index = text.find("\n", index + 1)
    return offsets


def _is_ignored(lines: list[str], line_no: int) -> bool:
    """命中行或其上一行含忽略标记时跳过（支持行尾注释形式）。"""
    for idx in (line_no - 1, line_no - 2):
        if 0 <= idx < len(lines):
            lowered = lines[idx].lower()
            if any(marker in lowered for marker in IGNORE_MARKERS):
                return True
    return False


# ==================== 规则加载 ====================

def load_rules_from_file(path: str) -> list[dict[str, Any]]:
    """支持 .json 与 .yaml/.yml（YAML 需要 PyYAML）。"""
    ext = os.path.splitext(path)[1].lower()
    with open(path, "r", encoding="utf-8") as handle:
        raw = handle.read()
    if ext == ".json":
        data = json.loads(raw)
    else:
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise RuleError(
                "读取 %s 需要 PyYAML，请执行 pip install pyyaml，或把规则改写为 .json" % path
            ) from exc
        data = yaml.safe_load(raw)
    return _normalize_rule_payload(data, path)


def _normalize_rule_payload(data: Any, source: str) -> list[dict[str, Any]]:
    if isinstance(data, dict):
        if "rules" in data:
            data = data["rules"]
        elif "id" in data:
            data = [data]
        else:
            raise RuleError("规则文件 %s 结构无法识别：需要 rules 数组或单个规则对象" % source)
    if not isinstance(data, list):
        raise RuleError("规则文件 %s 的 rules 必须是数组" % source)
    result = []
    for item in data:
        if not isinstance(item, dict):
            raise RuleError("规则文件 %s 中存在非对象条目" % source)
        result.append(item)
    return result


def load_rule_dirs(paths: Iterable[str]) -> list[dict[str, Any]]:
    """加载目录下所有规则文件；同 id 后加载的覆盖先加载的。"""
    collected: dict[str, dict[str, Any]] = {}
    for base in paths:
        if not os.path.isdir(base):
            raise RuleError("规则目录不存在: %s" % base)
        for name in sorted(os.listdir(base)):
            if not name.lower().endswith((".json", ".yaml", ".yml")):
                continue
            for rule in load_rules_from_file(os.path.join(base, name)):
                collected[str(rule.get("id") or DEFAULT_ID)] = rule
    return list(collected.values())


def build_ruleset(
    rule_dicts: Iterable[dict[str, Any]],
    *,
    disable: Iterable[str] = (),
    enable_only: Iterable[str] = (),
) -> RuleSet:
    disabled = {d.lower() for d in disable}
    only = {e.lower() for e in enable_only}
    rules: list[Rule] = []
    for data in rule_dicts:
        rule_id = str(data.get("id", "")).lower()
        if rule_id in disabled:
            continue
        if only and rule_id not in only:
            continue
        rules.append(Rule(data))
    return RuleSet(rules)


def validate_rule_file(path: str) -> tuple[int, list[str]]:
    """返回（通过数量，错误列表）。"""
    errors: list[str] = []
    passed = 0
    try:
        payload = load_rules_from_file(path)
    except (RuleError, json.JSONDecodeError, OSError) as exc:
        return 0, [str(exc)]
    seen: set[str] = set()
    for item in payload:
        try:
            rule = Rule(item)
        except RuleError as exc:
            errors.append(str(exc))
            continue
        if rule.id in seen:
            errors.append("规则 id 重复: %s" % rule.id)
            continue
        seen.add(rule.id)
        passed += 1
    return passed, errors
