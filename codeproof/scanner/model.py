"""统一的风险数据模型、严重级别与项目评分。"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List

# 严重级别：数值越大越严重
SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

SEVERITY_LABEL = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "info": "提示",
}

# 扣分权重（用于项目安全评分）
SEVERITY_WEIGHT = {"critical": 18, "high": 8, "medium": 3, "low": 1, "info": 0}

CONFIDENCE_LABEL = {"high": "高", "medium": "中", "low": "低"}


@dataclass
class Finding:
    """一条告警。file 为相对项目根的 POSIX 路径。"""

    rule_id: str
    title: str
    severity: str
    file: str
    line: int
    column: int
    message: str
    fix: str = ""
    cwe: str = ""
    category: str = ""
    confidence: str = "medium"
    engine: str = "regex"
    snippet: str = ""
    end_line: int = 0

    def __post_init__(self) -> None:
        if not self.end_line:
            self.end_line = self.line

    @property
    def uid(self) -> str:
        return f"{self.file}|{self.line}|{self.rule_id}"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["uid"] = self.uid
        d["severity_label"] = SEVERITY_LABEL.get(self.severity, self.severity)
        d["rank"] = SEVERITY_RANK.get(self.severity, 0)
        return d


@dataclass
class FileReport:
    path: str
    language: str
    lines: int
    findings: List[Finding] = field(default_factory=list)

    @property
    def risk(self) -> int:
        return sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in self.findings)

    def to_dict(self) -> Dict[str, Any]:
        counts: Dict[str, int] = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return {
            "path": self.path,
            "language": self.language,
            "lines": self.lines,
            "risk": self.risk,
            "counts": counts,
            "total": len(self.findings),
        }


def summarize(findings: List[Finding]) -> Dict[str, int]:
    stats = {k: 0 for k in SEVERITY_RANK}
    for f in findings:
        stats[f.severity] = stats.get(f.severity, 0) + 1
    stats["total"] = len(findings)
    return stats


def score_of(findings: List[Finding], files: int) -> Dict[str, Any]:
    """按告警权重给出 0-100 的安全评分，并按文件数做规模平滑。"""
    if files == 0:
        return {"score": 100, "grade": "A", "deduction": 0}
    raw = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in findings)
    # 规模归一：文件越多，同样数量告警的严重性应被摊薄
    scale = max(1.0, files / 20.0)
    deduction = min(100.0, raw / scale)
    score = max(0, round(100 - deduction))
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return {"score": score, "grade": grade, "deduction": round(deduction, 1)}
