"""数据模型：严重级别、发现项、扫描结果。"""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

__version__ = "1.0.0"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> float:
        return _SEVERITY_WEIGHT[self.value]

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self.value]

    @property
    def label(self) -> str:
        return SEVERITY_LABELS[self.value]

    @property
    def color(self) -> str:
        return SEVERITY_COLORS[self.value]

    @classmethod
    def parse(cls, value: str) -> "Severity":
        v = (value or "").strip().lower()
        if v in _SEVERITY_RANK:
            return cls(v)
        raise ValueError(
            "未知严重级别: %r（可选 critical/high/medium/low/info）" % value
        )


_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
# 权重用于风险评分，不是线性放大，避免低危噪音淹没整体判断
_SEVERITY_WEIGHT = {"critical": 25.0, "high": 10.0, "medium": 4.0, "low": 1.5, "info": 0.3}

SEVERITY_LABELS = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "info": "提示",
}
SEVERITY_COLORS = {
    "critical": "#b91c1c",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
    "info": "#64748b",
}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

# 检测来源，报告里用于区分"规则命中 / 数据流分析 / 凭证扫描 / 依赖漏洞"
CATEGORY_LABELS = {
    "pattern": "静态规则",
    "taint": "污点追踪",
    "secret": "凭证泄露",
    "sca": "依赖漏洞",
    "config": "配置缺陷",
}


@dataclass
class Finding:
    """一条审计发现。"""

    rule_id: str
    title: str
    severity: Severity
    path: str
    line: int
    message: str = ""
    cwe: str = ""
    owasp: str = ""
    category: str = "pattern"
    confidence: float = 0.8
    column: int = 0
    end_line: int = 0
    snippet: str = ""
    remediation: str = ""
    language: str = ""
    references: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """稳定指纹：只依赖规则 + 文件 + 标题，行号漂移不影响基线匹配。"""
        key = "%s|%s|%s" % (self.rule_id, self.path, self.title)
        return "AK-" + hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]

    @property
    def category_label(self) -> str:
        return CATEGORY_LABELS.get(self.category, self.category)

    def sort_key(self) -> tuple:
        return (-self.severity.rank, self.path, self.line, self.rule_id)

    def to_dict(self) -> dict[str, Any]:
        data = {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "severity_label": self.severity.label,
            "category": self.category,
            "category_label": self.category_label,
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "end_line": self.end_line or self.line,
            "message": self.message,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "confidence": round(self.confidence, 2),
            "language": self.language,
            "snippet": self.snippet,
            "remediation": self.remediation,
            "references": list(self.references),
            "fingerprint": self.fingerprint,
        }
        if self.extra:
            data["extra"] = self.extra
        return data


@dataclass
class ScanResult:
    """一次扫描的完整结果。"""

    root: str = "."
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    lines_scanned: int = 0
    duration: float = 0.0
    errors: list[str] = field(default_factory=list)
    suppressed: int = 0
    baseline_filtered: int = 0
    rules_loaded: int = 0
    tool_version: str = __version__

    def counts(self) -> dict[str, int]:
        result = {name: 0 for name in SEVERITY_ORDER}
        for finding in self.findings:
            result[finding.severity.value] += 1
        return result

    def by_category(self) -> dict[str, int]:
        result: dict[str, int] = {}
        for finding in self.findings:
            result[finding.category] = result.get(finding.category, 0) + 1
        return result

    def risk_score(self) -> int:
        """0-100 的风险分，越高越危险。

        采用饱和函数：单条严重问题即可拉到 40 分以上，问题成堆时逼近 100，
        避免"数量堆叠"让一个小项目看起来比大项目更危险。
        """
        if not self.findings:
            return 0
        total = sum(f.severity.weight * (0.5 + 0.5 * f.confidence) for f in self.findings)
        score = 100.0 * (1.0 - math.exp(-total / 45.0))
        return int(round(min(99.0, score)))

    def risk_level(self) -> str:
        score = self.risk_score()
        if score >= 75:
            return "critical"
        if score >= 55:
            return "high"
        if score >= 30:
            return "medium"
        if score > 0:
            return "low"
        return "info"

    def sort(self) -> None:
        self.findings.sort(key=lambda f: f.sort_key())

    def worst_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)
