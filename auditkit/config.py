"""配置加载：.auditkit.json / auditkit.json。"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any

CONFIG_FILENAMES = (".auditkit.json", "auditkit.json", ".auditkit.yaml")

DEFAULT_EXCLUDES = [
    "*.min.js", "*.min.css", "*.map", "*.bundle.js",
    "*.pb.go", "*.generated.*", "*_pb2.py",
    "*.lock", "package-lock.json", "yarn.lock",
]


@dataclass
class Config:
    exclude: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    exclude_rules: list[str] = field(default_factory=list)
    include_rules: list[str] = field(default_factory=list)
    exclude_tags: list[str] = field(default_factory=list)
    min_severity: str = "info"
    min_confidence: float = 0.0
    enable_taint: bool = True
    enable_sca: bool = True
    enable_secrets: bool = True
    sca_online: bool = False
    vulndb: str = ""
    jobs: int = 0
    max_file_size: int = 1_500_000
    baseline: str = ".auditkit-baseline.json"
    fail_on: str = ""
    respect_gitignore: bool = True
    source_dir: str = ""

    @classmethod
    def load(cls, path: str | None = None, root: str = ".") -> "Config":
        config = cls()
        target = path or _discover(root)
        if not target or not os.path.isfile(target):
            return config
        try:
            with open(target, "r", encoding="utf-8") as handle:
                raw = handle.read()
            if target.endswith((".yaml", ".yml")):
                import yaml  # type: ignore
                data = yaml.safe_load(raw) or {}
            else:
                data = json.loads(raw)
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError("配置文件 %s 解析失败：%s" % (target, exc)) from exc
        if not isinstance(data, dict):
            raise ValueError("配置文件 %s 必须是 JSON 对象" % target)

        for key, value in data.items():
            key = key.replace("-", "_")
            if not hasattr(config, key):
                continue
            current = getattr(config, key)
            if isinstance(current, list):
                setattr(config, key, list(value or []))
            elif isinstance(current, bool):
                setattr(config, key, bool(value))
            elif isinstance(current, int):
                setattr(config, key, int(value))
            elif isinstance(current, float):
                setattr(config, key, float(value))
            else:
                setattr(config, key, str(value))
        return config

    def merge_excludes(self, extra: list[str]) -> None:
        for item in extra:
            if item and item not in self.exclude:
                self.exclude.append(item)


def _discover(root: str) -> str | None:
    current = os.path.abspath(root)
    while True:
        for name in CONFIG_FILENAMES:
            candidate = os.path.join(current, name)
            if os.path.isfile(candidate):
                return candidate
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


def default_config_text() -> str:
    return json.dumps(
        {
            "min_severity": "low",
            "min_confidence": 0.5,
            "exclude": ["vendor/**", "tests/fixtures/**", "*.min.js"],
            "exclude_rules": [],
            "enable_taint": True,
            "enable_sca": True,
            "sca_online": False,
            "jobs": 8,
            "fail_on": "high",
            "baseline": ".auditkit-baseline.json",
        },
        indent=2,
        ensure_ascii=False,
    ) + "\n"
