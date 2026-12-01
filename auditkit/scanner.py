"""扫描编排：文件遍历、并发执行、结果聚合。"""
from __future__ import annotations

import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Iterable

from . import sca
from .analysis.taint import analyze_python
from .baseline import Baseline
from .config import Config
from .models import Finding, ScanResult, Severity
from .rules.builtin import load_builtin_rules
from .rules.engine import RuleSet, ScannerEngine, build_ruleset, load_rule_dirs
from .utils import (
    BINARY_EXT, DEFAULT_EXCLUDE_DIRS, DEFAULT_EXCLUDE_FILES, detect_language,
    load_gitignore, matches_any, read_text,
)

HIDDEN_ALLOWED_DIRS = {".github", ".gitlab", ".gitea", ".circleci"}


@dataclass
class FileTarget:
    abs_path: str
    rel_path: str
    language: str
    size: int
    is_manifest: bool = False


@dataclass
class ScanOptions:
    roots: list[str] = field(default_factory=list)
    config: Config = field(default_factory=Config)
    rule_dirs: list[str] = field(default_factory=list)
    use_builtin: bool = True
    cli_excludes: list[str] = field(default_factory=list)


@dataclass
class ScanOutcome:
    result: ScanResult
    baseline_ignored: int = 0
    suppressed: int = 0
    manifests: list[str] = field(default_factory=list)
    dependencies: int = 0
    sca_online: bool = False
    sca_error: str = ""


class Auditor:
    def __init__(self, options: ScanOptions):
        self.options = options
        self.config = options.config
        self.config.merge_excludes(options.cli_excludes)
        self.ruleset = self._build_ruleset()

    def _build_ruleset(self) -> RuleSet:
        rule_dicts: list[dict] = []
        if self.options.use_builtin:
            rule_dicts.extend(load_builtin_rules())
        external: list[dict] = []
        if self.options.rule_dirs:
            external = load_rule_dirs(self.options.rule_dirs)
        # 外部规则同 id 覆盖内置规则
        overridden = {str(r.get("id", "")).lower() for r in external}
        rule_dicts = [r for r in rule_dicts if str(r.get("id", "")).lower() not in overridden]
        rule_dicts.extend(external)

        ruleset = build_ruleset(
            rule_dicts,
            disable=self.config.exclude_rules,
            enable_only=self.config.include_rules,
        )
        if not self.config.enable_secrets:
            # 凭证类规则由规则自身的 category 标记，这里按 category 二次过滤
            ruleset = RuleSet([r for r in ruleset.rules if r.category != "secret"])
        return ruleset

    # ---------- 文件收集 ----------
    def collect(self) -> tuple[list[FileTarget], int]:
        roots = [os.path.abspath(r) for r in self.options.roots] or [os.getcwd()]
        base = roots[0] if len(roots) == 1 and os.path.isdir(roots[0]) else os.getcwd()
        gitignore: list[str] = []
        if self.config.respect_gitignore:
            gitignore = load_gitignore(base)

        targets: list[FileTarget] = []
        skipped = 0
        seen: set[str] = set()

        for root in roots:
            if os.path.isfile(root):
                target = self._make_target(root, base)
                if target:
                    targets.append(target)
                else:
                    skipped += 1
                continue
            if not os.path.isdir(root):
                raise FileNotFoundError("路径不存在: %s" % root)
            for current, dirnames, filenames in os.walk(root):
                dirnames[:] = [
                    d for d in dirnames
                    if not self._skip_dir(d)
                ]
                for name in filenames:
                    abs_path = os.path.join(current, name)
                    rel = os.path.relpath(abs_path, base).replace(os.sep, "/")
                    if abs_path in seen:
                        continue
                    if self._skip_file(abs_path, name, rel, gitignore):
                        skipped += 1
                        continue
                    target = self._make_target(abs_path, base, rel)
                    if not target:
                        skipped += 1
                        continue
                    seen.add(abs_path)
                    targets.append(target)
        targets.sort(key=lambda t: t.rel_path)
        return targets, skipped

    def _skip_dir(self, name: str) -> bool:
        lowered = name.lower()
        if lowered in DEFAULT_EXCLUDE_DIRS:
            return True
        if lowered == "reports":
            return True
        if lowered.startswith(".") and lowered not in HIDDEN_ALLOWED_DIRS:
            return True
        return False

    def _skip_file(self, abs_path: str, name: str, rel: str, gitignore: list[str]) -> bool:
        lowered = name.lower()
        if lowered in DEFAULT_EXCLUDE_FILES:
            return True
        ext = os.path.splitext(lowered)[1]
        if ext in BINARY_EXT:
            return True
        if matches_any(rel, name, self.config.exclude):
            return True
        if gitignore and matches_any(rel, name, gitignore):
            return True
        try:
            if os.path.getsize(abs_path) > self.config.max_file_size:
                return True
        except OSError:
            return True
        return False

    def _make_target(self, abs_path: str, base: str, rel: str | None = None) -> FileTarget | None:
        name = os.path.basename(abs_path)
        rel = rel or os.path.relpath(abs_path, base).replace(os.sep, "/")
        language = detect_language(abs_path)
        if not language:
            return None
        try:
            size = os.path.getsize(abs_path)
        except OSError:
            return None
        return FileTarget(
            abs_path=abs_path,
            rel_path=rel,
            language=language,
            size=size,
            is_manifest=sca.is_manifest(name),
        )

    # ---------- 执行 ----------
    def run(self, baseline: Baseline | None = None) -> ScanOutcome:
        started = time.perf_counter()
        targets, skipped = self.collect()
        findings: list[Finding] = []
        errors: list[str] = []
        lines_total = 0
        suppressed = 0
        lock = threading.Lock()

        workers = self.config.jobs or min(16, (os.cpu_count() or 4) * 2)
        workers = max(1, min(workers, 32))

        def task(target: FileTarget) -> tuple[list[Finding], int, int, str | None]:
            text = read_text(target.abs_path, limit=self.config.max_file_size)
            if text is None:
                return [], 0, 0, "无法读取（二进制或过大）: %s" % target.rel_path
            engine = ScannerEngine(self.ruleset)
            local: list[Finding] = []
            try:
                local.extend(engine.scan_text(text, target.rel_path, target.language))
                if target.language == "python" and self.config.enable_taint:
                    local.extend(analyze_python(text, target.rel_path))
            except Exception as exc:  # 单文件异常不中断整体扫描
                return local, engine.suppressed, 0, "%s: %s" % (target.rel_path, exc)
            return local, engine.suppressed, text.count("\n") + 1, None

        with ThreadPoolExecutor(max_workers=workers) as pool:
            for found, sup, lines, error in pool.map(task, targets):
                with lock:
                    findings.extend(found)
                    suppressed += sup
                    lines_total += lines
                    if error:
                        errors.append(error)

        # 依赖扫描
        manifest_targets = [(t.abs_path, t.rel_path) for t in targets if t.is_manifest]
        manifest_paths = [t.rel_path for t in targets if t.is_manifest]
        dependency_count = 0
        sca_online = False
        sca_error = ""
        if self.config.enable_sca and manifest_targets:
            try:
                sca_result = sca.scan(
                    manifest_targets,
                    db_path=self.config.vulndb or None,
                    online=self.config.sca_online,
                )
                findings.extend(sca_result.findings)
                dependency_count = len(sca_result.dependencies)
                sca_online = sca_result.online_used
                sca_error = sca_result.online_failed
            except RuntimeError as exc:
                errors.append(str(exc))

        findings = self._dedupe(findings)
        findings = self._filter(findings)
        findings.sort(key=lambda f: f.sort_key())

        baseline_ignored = 0
        if baseline is not None and len(baseline) > 0:
            findings, baseline_ignored = baseline.diff(findings)

        result = ScanResult(
            root=os.path.abspath(self.options.roots[0]) if self.options.roots else os.getcwd(),
            findings=findings,
            files_scanned=len(targets),
            files_skipped=skipped,
            lines_scanned=lines_total,
            duration=time.perf_counter() - started,
            errors=errors,
            suppressed=suppressed,
            baseline_filtered=baseline_ignored,
            rules_loaded=len(self.ruleset),
        )
        return ScanOutcome(
            result=result,
            baseline_ignored=baseline_ignored,
            suppressed=suppressed,
            manifests=manifest_paths,
            dependencies=dependency_count,
            sca_online=sca_online,
            sca_error=sca_error,
        )

    def _dedupe(self, findings: Iterable[Finding]) -> list[Finding]:
        """同一位置同一类问题只保留最精确的一条（污点分析优先于正则）。

        去重键用 CWE：不同规则指向同一处同类缺陷时合并；
        没有 CWE 的自定义规则按 rule_id 独立计算，避免被内置规则挤掉。
        """
        ordered = sorted(
            findings,
            key=lambda f: (
                0 if f.category == "taint" else 1,
                -f.confidence,
                -f.severity.rank,
            ),
        )
        kept: list[Finding] = []
        seen: set[tuple] = set()
        for finding in ordered:
            if finding.cwe and finding.category != "sca":
                key = (finding.path, finding.line, finding.cwe)
            else:
                key = (finding.path, finding.line, finding.rule_id)
            if key in seen:
                continue
            seen.add(key)
            kept.append(finding)
        return kept

    def _filter(self, findings: Iterable[Finding]) -> list[Finding]:
        try:
            min_sev = Severity.parse(self.config.min_severity)
        except ValueError:
            min_sev = Severity.INFO
        threshold = float(self.config.min_confidence or 0.0)
        # 禁用规则要覆盖所有检测来源（含污点分析与依赖扫描），不能只过滤 RuleSet
        disabled = {r.strip().lower() for r in self.config.exclude_rules if r.strip()}
        kept = []
        for finding in findings:
            if finding.rule_id.lower() in disabled:
                continue
            if finding.severity.rank < min_sev.rank:
                continue
            if finding.confidence < threshold:
                continue
            kept.append(finding)
        return kept
