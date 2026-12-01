"""命令行入口。"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from . import __version__
from .baseline import Baseline
from .config import Config, default_config_text
from .models import SEVERITY_LABELS, SEVERITY_ORDER, ScanResult, Severity
from .reporters import render_markdown, write_reports
from .rules.builtin import load_builtin_rules
from .rules.engine import Rule, RuleError, validate_rule_file
from .scanner import Auditor, ScanOptions

ANSI = {
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[90m",
    "bold": "\033[1m",
    "dim": "\033[90m",
    "green": "\033[32m",
    "reset": "\033[0m",
}

CI_TEMPLATE = """name: code-audit

on:
  push:
    branches: [main, master]
  pull_request:

jobs:
  auditkit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Run auditkit
        run: python auditkit.py scan . --format sarif --out reports --fail-on high
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: reports/audit-report.sarif
      - name: Upload report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: audit-report
          path: reports/
"""


class Console:
    def __init__(self, color: bool = True):
        self.color = color

    def paint(self, text: str, key: str) -> str:
        if not self.color or key not in ANSI:
            return text
        return "%s%s%s" % (ANSI[key], text, ANSI["reset"])

    def line(self, text: str = "") -> None:
        print(text)

    def rule_line(self, width: int = 62) -> None:
        print(self.paint("-" * width, "dim"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auditkit",
        description="auditkit · 多语言静态代码审计工具（规则匹配 + 污点分析 + 依赖漏洞）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""示例:
  auditkit scan .                          扫描当前目录，输出 html + md 报告
  auditkit scan src/ --fail-on high        只扫 src，高危即返回非零退出码（CI）
  auditkit scan . --format sarif --out out 生成 SARIF 供 GitHub Code Scanning
  auditkit scan . --update-baseline        把当前问题写入基线，后续只报新增
  auditkit rules list --severity high      查看高危规则清单
""",
    )
    parser.add_argument("-V", "--version", action="version", version="auditkit %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="扫描代码")
    scan.add_argument("paths", nargs="*", default=["."], help="扫描路径，默认当前目录")
    scan.add_argument("-f", "--format", default="html,md",
                      help="报告格式，逗号分隔：html,md,json,sarif,csv（默认 html,md）")
    scan.add_argument("-o", "--out", default="reports", help="报告输出目录，默认 reports/")
    scan.add_argument("-c", "--config", default="", help="配置文件路径，默认自动查找 .auditkit.json")
    scan.add_argument("--rules-dir", action="append", default=[],
                      help="外部规则目录（可多次指定），同 id 覆盖内置规则")
    scan.add_argument("--no-builtin", action="store_true", help="不加载内置规则，只用外部规则")
    scan.add_argument("--exclude", action="append", default=[], help="额外排除的 glob，可多次指定")
    scan.add_argument("--exclude-rule", action="append", default=[], help="禁用指定规则 id")
    scan.add_argument("--only-rule", action="append", default=[], help="只启用指定规则 id")
    scan.add_argument("-s", "--severity", default="info",
                      help="最低报告级别：critical/high/medium/low/info，默认 info")
    scan.add_argument("--min-confidence", type=float, default=0.0, help="最低置信度 0-1")
    scan.add_argument("--no-taint", action="store_true", help="关闭 Python 污点分析")
    scan.add_argument("--no-sca", action="store_true", help="关闭依赖漏洞扫描")
    scan.add_argument("--no-secrets", action="store_true", help="关闭凭证泄露检测")
    scan.add_argument("--online", action="store_true", help="依赖漏洞额外查询 OSV 在线库")
    scan.add_argument("--vulndb", default="", help="自定义漏洞库 JSON 路径")
    scan.add_argument("-j", "--jobs", type=int, default=0, help="并发线程数，默认按 CPU 自动")
    scan.add_argument("--baseline", default="", help="基线文件路径")
    scan.add_argument("--no-baseline", action="store_true", help="忽略基线，报告全部问题")
    scan.add_argument("--update-baseline", action="store_true", help="把当前结果写入基线")
    scan.add_argument("--fail-on", default="", help="达到该级别即返回退出码 1：critical/high/medium/low")
    scan.add_argument("-q", "--quiet", action="store_true", help="只输出最终摘要")
    scan.add_argument("--json-stdout", action="store_true", help="把 JSON 结果打印到标准输出")
    scan.add_argument("--no-color", action="store_true", help="禁用彩色输出")

    rules = sub.add_parser("rules", help="规则管理")
    rules_sub = rules.add_subparsers(dest="rules_command")
    rules_list = rules_sub.add_parser("list", help="列出规则")
    rules_list.add_argument("-s", "--severity", default="info", help="最低级别")
    rules_list.add_argument("--json", action="store_true", help="JSON 输出")
    rules_list.add_argument("--category", default="", help="按类别过滤")
    rules_validate = rules_sub.add_parser("validate", help="校验外部规则文件")
    rules_validate.add_argument("file", help="规则文件路径（.json/.yaml）")
    rules_export = rules_sub.add_parser("export", help="导出内置规则为 JSON，便于二次修改")
    rules_export.add_argument("output", nargs="?", default="rules.json")

    init = sub.add_parser("init", help="生成配置文件与 CI 模板")
    init.add_argument("-d", "--dir", default=".", help="目标目录")
    init.add_argument("--ci", action="store_true", help="同时生成 GitHub Actions 工作流")

    # 非 tty 环境下 main() 会自动追加 --no-color，因此每个子命令都要能接收它
    for sub_parser in (rules_list, rules_validate, rules_export, init):
        sub_parser.add_argument("--no-color", action="store_true", help="禁用彩色输出")

    return parser


# ==================== scan ====================

def cmd_scan(args: argparse.Namespace) -> int:
    console = Console(color=not args.no_color)
    try:
        config = Config.load(args.config or None, root=args.paths[0] if args.paths else ".")
    except ValueError as exc:
        print("配置错误：%s" % exc, file=sys.stderr)
        return 2

    if args.exclude:
        config.merge_excludes(args.exclude)
    if args.exclude_rule:
        config.exclude_rules.extend(args.exclude_rule)
    if args.only_rule:
        config.include_rules.extend(args.only_rule)
    if args.severity:
        config.min_severity = args.severity
    if args.min_confidence:
        config.min_confidence = args.min_confidence
    if args.no_taint:
        config.enable_taint = False
    if args.no_sca:
        config.enable_sca = False
    if args.no_secrets:
        config.enable_secrets = False
    if args.online:
        config.sca_online = True
    if args.vulndb:
        config.vulndb = args.vulndb
    if args.jobs:
        config.jobs = args.jobs
    if args.fail_on:
        config.fail_on = args.fail_on

    try:
        Severity.parse(config.min_severity)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    baseline: Baseline | None = None
    baseline_path = args.baseline or config.baseline
    if args.no_baseline:
        baseline_path = ""
    if baseline_path and os.path.isfile(baseline_path):
        baseline = Baseline.load(baseline_path)

    options = ScanOptions(
        roots=args.paths,
        config=config,
        rule_dirs=args.rules_dir,
        use_builtin=not args.no_builtin,
    )

    try:
        auditor = Auditor(options)
        outcome = auditor.run(baseline=baseline)
    except FileNotFoundError as exc:
        print("错误：%s" % exc, file=sys.stderr)
        return 2
    except RuleError as exc:
        print("规则错误：%s" % exc, file=sys.stderr)
        return 2

    result = outcome.result
    meta = {
        "manifests": outcome.manifests,
        "dependencies": outcome.dependencies,
        "sca_online": outcome.sca_online,
        "sca_error": outcome.sca_error,
    }

    # 基线更新
    if args.update_baseline and baseline_path:
        target_baseline = Baseline.load(baseline_path)
        added = target_baseline.update(result.findings)
        saved = target_baseline.save(baseline_path)
        if not args.quiet:
            console.line(console.paint(
                "基线已更新：%s（新增 %d 条，共 %d 条）" % (saved, added, len(target_baseline)),
                "dim"))

    formats = [f.strip() for f in args.format.split(",") if f.strip()]
    written: dict[str, str] = {}
    if formats:
        written = write_reports(result, formats, args.out, meta)

    if args.json_stdout:
        from .reporters import render_json
        print(render_json(result, meta))
        return _exit_code(result, config.fail_on)

    if not args.quiet:
        _print_console(result, outcome, written, console)
    else:
        _print_brief(result, written, console)

    return _exit_code(result, config.fail_on)


def _print_brief(result: ScanResult, written: dict[str, str], console: Console) -> None:
    counts = result.counts()
    parts = ["%s %d" % (SEVERITY_LABELS[name], counts[name]) for name in SEVERITY_ORDER if counts[name]]
    console.line("发现 %d 项（%s），风险评分 %d/100" % (
        len(result.findings), "，".join(parts) or "无", result.risk_score()))
    for fmt, path in written.items():
        console.line("  %s: %s" % (fmt, path))


def _print_console(result: ScanResult, outcome: Any, written: dict[str, str], console: Console) -> None:
    counts = result.counts()
    console.line()
    console.line(console.paint("auditkit %s" % result.tool_version, "bold") + "  " +
                 console.paint("多语言静态代码审计", "dim"))
    console.line("%s %s" % (console.paint("目标", "dim"), result.root))
    console.rule_line()
    console.line("%s %d    %s %s    %s %d    %s %.2fs" % (
        console.paint("文件", "dim"), result.files_scanned,
        console.paint("行数", "dim"), format(result.lines_scanned, ","),
        console.paint("规则", "dim"), result.rules_loaded,
        console.paint("耗时", "dim"), result.duration,
    ))
    if outcome.manifests:
        console.line("%s %d 个清单，解析组件 %d 个%s" % (
            console.paint("依赖", "dim"), len(outcome.manifests), outcome.dependencies,
            "（已查询 OSV）" if outcome.sca_online else ""))
    console.line()

    chips = []
    for name in SEVERITY_ORDER:
        if counts[name] == 0 and name != "info":
            continue
        chips.append(console.paint("%s %d" % (SEVERITY_LABELS[name], counts[name]), name))
    console.line("  ".join(chips) if chips else console.paint("未发现问题", "green"))

    level = result.risk_level()
    console.line("风险评分 %s" % console.paint(
        "%d/100（%s）" % (result.risk_score(), SEVERITY_LABELS[level]), level))
    console.line()

    if result.findings:
        console.line(console.paint("重点问题", "bold"))
        for finding in result.findings[:10]:
            badge = console.paint("[%s]" % finding.severity.label, finding.severity.value)
            console.line("  %s %s" % (badge, finding.title))
            console.line("        %s  %s" % (
                console.paint("%s:%d" % (finding.path, finding.line), "dim"), finding.rule_id))
        if len(result.findings) > 10:
            console.line(console.paint("  ... 其余 %d 条见报告" % (len(result.findings) - 10), "dim"))
        console.line()

    if result.baseline_filtered:
        console.line(console.paint("基线忽略 %d 条（非新增问题）" % result.baseline_filtered, "dim"))
    if result.suppressed:
        console.line(console.paint("代码内标记忽略 %d 条" % result.suppressed, "dim"))
    if outcome.sca_error:
        console.line(console.paint(outcome.sca_error, "dim"))
    if result.errors:
        console.line(console.paint("读取失败 %d 个文件（详见 JSON 报告 errors 字段）" % len(result.errors), "dim"))

    for fmt, path in written.items():
        console.line("%s %s" % (console.paint("%-5s" % fmt, "dim"), path))
    console.line()


def _exit_code(result: ScanResult, fail_on: str) -> int:
    if not fail_on or fail_on.lower() in ("none", "off", "0"):
        return 0
    try:
        threshold = Severity.parse(fail_on)
    except ValueError:
        return 0
    worst = result.worst_severity()
    if worst and worst.rank >= threshold.rank:
        return 1
    return 0


# ==================== rules ====================

def cmd_rules(args: argparse.Namespace) -> int:
    if args.rules_command == "validate":
        passed, errors = validate_rule_file(args.file)
        if errors:
            print("校验未通过：%d 条规则有效，%d 个错误" % (passed, len(errors)))
            for error in errors:
                print("  - %s" % error)
            return 1
        print("校验通过：%d 条规则" % passed)
        return 0

    if args.rules_command == "export":
        rules = load_builtin_rules()
        payload = {"version": 1, "rules": rules}
        with open(args.output, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
        print("已导出 %d 条规则到 %s" % (len(rules), args.output))
        return 0

    # 默认 list
    severity = getattr(args, "severity", "info")
    try:
        threshold = Severity.parse(severity)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    category = getattr(args, "category", "")
    rules: list[Rule] = []
    for data in load_builtin_rules():
        rule = Rule(data)
        if rule.severity.rank < threshold.rank:
            continue
        if category and rule.category != category:
            continue
        rules.append(rule)
    rules.sort(key=lambda r: (-r.severity.rank, r.id))

    if getattr(args, "json", False):
        print(json.dumps([r.to_dict() for r in rules], indent=2, ensure_ascii=False))
        return 0

    console = Console(color=not getattr(args, "no_color", False))
    console.line("共 %d 条规则" % len(rules))
    console.rule_line(78)
    for rule in rules:
        langs = ",".join(rule.languages) or "all"
        print("%s  %-22s %s" % (
            console.paint("%-8s" % rule.severity.label, rule.severity.value),
            rule.id, rule.title))
        print("          %s" % console.paint("%s | %s | %s" % (langs, rule.category, rule.cwe or "-"), "dim"))
    return 0


# ==================== init ====================

def cmd_init(args: argparse.Namespace) -> int:
    target = os.path.abspath(args.dir)
    os.makedirs(target, exist_ok=True)
    config_path = os.path.join(target, ".auditkit.json")
    if os.path.exists(config_path):
        print("配置已存在，跳过：%s" % config_path)
    else:
        with open(config_path, "w", encoding="utf-8") as handle:
            handle.write(default_config_text())
        print("已生成配置：%s" % config_path)

    baseline_path = os.path.join(target, ".auditkit-baseline.json")
    if not os.path.exists(baseline_path):
        Baseline(path=baseline_path).save(baseline_path)
        print("已生成空基线：%s" % baseline_path)

    if args.ci:
        workflow_dir = os.path.join(target, ".github", "workflows")
        os.makedirs(workflow_dir, exist_ok=True)
        workflow_path = os.path.join(workflow_dir, "code-audit.yml")
        with open(workflow_path, "w", encoding="utf-8") as handle:
            handle.write(CI_TEMPLATE)
        print("已生成 CI 模板：%s" % workflow_path)
    return 0


# ==================== main ====================

def _auto_disable_color(argv: list[str]) -> list[str]:
    """NO_COLOR 环境变量或输出被重定向时自动关色，避免 ANSI 码污染日志。"""
    if "--no-color" in argv:
        return argv
    forced = bool(os.environ.get("NO_COLOR"))
    if not forced:
        try:
            forced = not sys.stdout.isatty()
        except (AttributeError, ValueError):
            forced = True
    return argv + ["--no-color"] if forced else argv


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass
    argv = _auto_disable_color(list(sys.argv[1:] if argv is None else argv))

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "rules":
        return cmd_rules(args)
    if args.command == "init":
        return cmd_init(args)

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
