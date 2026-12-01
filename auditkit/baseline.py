"""基线管理：让存量问题不阻塞新代码。"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Iterable

from .models import Finding

BASELINE_VERSION = 1


class Baseline:
    def __init__(self, fingerprints: Iterable[str] = (), path: str = ""):
        self.fingerprints: set[str] = set(fingerprints)
        self.path = path
        self.created = ""

    def __len__(self) -> int:
        return len(self.fingerprints)

    def __contains__(self, finding: Finding) -> bool:
        return finding.fingerprint in self.fingerprints

    @classmethod
    def load(cls, path: str) -> "Baseline":
        if not os.path.isfile(path):
            return cls(path=path)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError):
            return cls(path=path)
        if isinstance(data, list):
            return cls(data, path)
        baseline = cls(data.get("fingerprints") or [], path)
        baseline.created = str(data.get("created") or "")
        return baseline

    def update(self, findings: Iterable[Finding]) -> int:
        before = len(self.fingerprints)
        for finding in findings:
            self.fingerprints.add(finding.fingerprint)
        return len(self.fingerprints) - before

    def save(self, path: str | None = None) -> str:
        target = path or self.path
        if not target:
            raise ValueError("未指定基线文件路径")
        payload = {
            "version": BASELINE_VERSION,
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "description": "auditkit 基线：命中的指纹视为已知问题，不再阻断流水线",
            "count": len(self.fingerprints),
            "fingerprints": sorted(self.fingerprints),
        }
        os.makedirs(os.path.dirname(os.path.abspath(target)) or ".", exist_ok=True)
        with open(target, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        return target

    def diff(self, findings: Iterable[Finding]) -> tuple[list[Finding], int]:
        """返回（新增问题，已忽略数量）。"""
        new_findings: list[Finding] = []
        ignored = 0
        for finding in findings:
            if finding.fingerprint in self.fingerprints:
                ignored += 1
            else:
                new_findings.append(finding)
        return new_findings, ignored
