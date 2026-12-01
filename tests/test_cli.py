"""端到端测试：CLI、基线、配置。"""
from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout

from auditkit.baseline import Baseline
from auditkit.cli import main
from auditkit.config import Config
from auditkit.scanner import Auditor, ScanOptions


VULNERABLE = '''\
import os
import pickle

DB_PASSWORD = "EXAMPLE_DB_PASSWORD_a8fK2mQ9"


def handler(request):
    uid = request.args.get("id")
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE id = %s" % uid)
    os.system("ping " + request.args.get("host"))
    return pickle.loads(request.get_data())
'''


class CliTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp()
        self.target = os.path.join(self.root, "src")
        os.makedirs(self.target)
        with open(os.path.join(self.target, "app.py"), "w", encoding="utf-8") as handle:
            handle.write(VULNERABLE)
        with open(os.path.join(self.target, "requirements.txt"), "w", encoding="utf-8") as handle:
            handle.write("PyYAML==5.3\n")

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def run_cli(self, *args: str) -> tuple[int, str]:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(list(args))
        return code, buffer.getvalue()


class TestScanCommand(CliTestCase):
    def test_scan_produces_reports(self) -> None:
        out = os.path.join(self.root, "out")
        code, text = self.run_cli(
            "scan", self.target, "--no-color", "-f", "json,md", "-o", out, "-q")
        self.assertEqual(code, 0)
        self.assertTrue(os.path.isfile(os.path.join(out, "audit-report.json")))
        self.assertTrue(os.path.isfile(os.path.join(out, "audit-report.md")))
        self.assertIn("风险评分", text)

    def test_fail_on_threshold(self) -> None:
        out = os.path.join(self.root, "out")
        code, _ = self.run_cli("scan", self.target, "--no-color", "-f", "json",
                               "-o", out, "--fail-on", "high", "-q")
        self.assertEqual(code, 1)

    def test_fail_on_not_reached(self) -> None:
        clean = os.path.join(self.root, "clean")
        os.makedirs(clean)
        with open(os.path.join(clean, "ok.py"), "w", encoding="utf-8") as handle:
            handle.write("print('hello')\n")
        code, _ = self.run_cli("scan", clean, "--no-color", "-f", "json",
                               "-o", os.path.join(self.root, "o2"), "--fail-on", "high", "-q")
        self.assertEqual(code, 0)

    def test_exclude_rule(self) -> None:
        out = os.path.join(self.root, "out")
        self.run_cli("scan", self.target, "--no-color", "-f", "json", "-o", out,
                     "--exclude-rule", "PY-OSCMD-001", "--exclude-rule", "TAINT-CMD-001",
                     "--exclude-rule", "PY-PICKLE-001", "--exclude-rule", "TAINT-DESER-001",
                     "-q")
        with open(os.path.join(out, "audit-report.json"), encoding="utf-8") as handle:
            data = json.load(handle)
        ids = {f["rule_id"] for f in data["findings"]}
        self.assertNotIn("PY-OSCMD-001", ids)
        self.assertNotIn("TAINT-CMD-001", ids)

    def test_severity_filter(self) -> None:
        out = os.path.join(self.root, "out")
        self.run_cli("scan", self.target, "--no-color", "-f", "json", "-o", out,
                     "-s", "critical", "-q")
        with open(os.path.join(out, "audit-report.json"), encoding="utf-8") as handle:
            data = json.load(handle)
        self.assertTrue(all(f["severity"] == "critical" for f in data["findings"]))

    def test_sarif_output(self) -> None:
        out = os.path.join(self.root, "out")
        self.run_cli("scan", self.target, "--no-color", "-f", "sarif", "-o", out, "-q")
        with open(os.path.join(out, "audit-report.sarif"), encoding="utf-8") as handle:
            data = json.load(handle)
        self.assertEqual(data["version"], "2.1.0")

    def test_missing_path(self) -> None:
        code, _ = self.run_cli("scan", os.path.join(self.root, "nope"), "--no-color")
        self.assertEqual(code, 2)

    def test_invalid_severity(self) -> None:
        code, _ = self.run_cli("scan", self.target, "-s", "urgent", "--no-color")
        self.assertEqual(code, 2)


class TestBaseline(CliTestCase):
    def test_baseline_suppresses_known_issues(self) -> None:
        baseline_path = os.path.join(self.root, "baseline.json")
        out = os.path.join(self.root, "out")
        self.run_cli("scan", self.target, "--no-color", "-f", "json", "-o", out,
                     "--baseline", baseline_path, "--update-baseline",
                     "--fail-on", "high", "-q")
        self.assertTrue(os.path.isfile(baseline_path))

        with open(baseline_path, encoding="utf-8") as handle:
            stored = json.load(handle)
        self.assertGreater(stored["count"], 0)

        out2 = os.path.join(self.root, "out2")
        code, _ = self.run_cli("scan", self.target, "--no-color", "-f", "json", "-o", out2,
                               "--baseline", baseline_path, "--fail-on", "high", "-q")
        self.assertEqual(code, 0, "基线生效后不应因存量问题失败")
        with open(os.path.join(out2, "audit-report.json"), encoding="utf-8") as handle:
            data = json.load(handle)
        self.assertEqual(data["findings"], [])
        self.assertGreater(data["summary"]["baseline_filtered"], 0)

    def test_new_issue_still_reported(self) -> None:
        baseline_path = os.path.join(self.root, "b.json")
        out = os.path.join(self.root, "o")
        self.run_cli("scan", self.target, "--no-color", "-f", "json", "-o", out,
                     "--baseline", baseline_path, "--update-baseline", "-q")
        with open(os.path.join(self.target, "extra.py"), "w", encoding="utf-8") as handle:
            handle.write("import os\ndef f(u):\n    os.system('ls ' + u)\n")
        out2 = os.path.join(self.root, "o2")
        self.run_cli("scan", self.target, "--no-color", "-f", "json", "-o", out2,
                     "--baseline", baseline_path, "-q")
        with open(os.path.join(out2, "audit-report.json"), encoding="utf-8") as handle:
            data = json.load(handle)
        paths = {f["path"] for f in data["findings"]}
        self.assertIn("extra.py", paths)

    def test_baseline_object(self) -> None:
        auditor = Auditor(ScanOptions(roots=[self.target], config=Config()))
        result = auditor.run().result
        baseline = Baseline(path=os.path.join(self.root, "b.json"))
        added = baseline.update(result.findings)
        self.assertEqual(added, len(result.findings))
        # 再更新一次不应重复计数
        self.assertEqual(baseline.update(result.findings), 0)


class TestRulesCommand(CliTestCase):
    def test_rules_list(self) -> None:
        code, text = self.run_cli("rules", "list", "--severity", "critical")
        self.assertEqual(code, 0)
        self.assertIn("条规则", text)

    def test_rules_list_json(self) -> None:
        code, text = self.run_cli("rules", "list", "--json")
        self.assertEqual(code, 0)
        data = json.loads(text)
        self.assertGreater(len(data), 50)

    def test_rules_export(self) -> None:
        out = os.path.join(self.root, "rules.json")
        code, _ = self.run_cli("rules", "export", out)
        self.assertEqual(code, 0)
        with open(out, encoding="utf-8") as handle:
            data = json.load(handle)
        self.assertIn("rules", data)

    def test_rules_validate_ok(self) -> None:
        rule_file = os.path.join(self.root, "custom.json")
        with open(rule_file, "w", encoding="utf-8") as handle:
            json.dump({"rules": [{
                "id": "CUSTOM-001", "title": "自定义规则", "severity": "high",
                "pattern": "dangerous_call\\(", "languages": ["python"],
            }]}, handle, ensure_ascii=False)
        code, text = self.run_cli("rules", "validate", rule_file)
        self.assertEqual(code, 0)
        self.assertIn("校验通过", text)

    def test_rules_validate_bad(self) -> None:
        rule_file = os.path.join(self.root, "bad.json")
        with open(rule_file, "w", encoding="utf-8") as handle:
            json.dump({"rules": [{"id": "BAD-1", "title": "x", "pattern": "([oops"}]}, handle)
        code, text = self.run_cli("rules", "validate", rule_file)
        self.assertEqual(code, 1)
        self.assertIn("错误", text)


class TestCustomRules(CliTestCase):
    def test_external_rule_dir(self) -> None:
        rules_dir = os.path.join(self.root, "myrules")
        os.makedirs(rules_dir)
        with open(os.path.join(rules_dir, "team.json"), "w", encoding="utf-8") as handle:
            json.dump({"rules": [{
                "id": "TEAM-001", "title": "禁止直接反序列化", "severity": "low",
                "pattern": r"pickle\.loads\(", "languages": ["python"],
                "message": "生产代码请用 JSON", "remediation": "替换为 json.loads",
            }]}, handle, ensure_ascii=False)

        out = os.path.join(self.root, "out")
        self.run_cli("scan", self.target, "--no-color", "-f", "json", "-o", out,
                     "--rules-dir", rules_dir, "-q")
        with open(os.path.join(out, "audit-report.json"), encoding="utf-8") as handle:
            data = json.load(handle)
        ids = {f["rule_id"] for f in data["findings"]}
        self.assertIn("TEAM-001", ids)


class TestInitCommand(CliTestCase):
    def test_init_creates_config(self) -> None:
        target = os.path.join(self.root, "new")
        os.makedirs(target)
        code, _ = self.run_cli("init", "-d", target, "--ci")
        self.assertEqual(code, 0)
        self.assertTrue(os.path.isfile(os.path.join(target, ".auditkit.json")))
        self.assertTrue(os.path.isfile(os.path.join(target, ".auditkit-baseline.json")))
        self.assertTrue(os.path.isfile(
            os.path.join(target, ".github", "workflows", "code-audit.yml")))

        config = Config.load(os.path.join(target, ".auditkit.json"))
        self.assertEqual(config.fail_on, "high")


class TestConfig(CliTestCase):
    def test_config_applied(self) -> None:
        config_path = os.path.join(self.root, "cfg.json")
        with open(config_path, "w", encoding="utf-8") as handle:
            json.dump({"min_severity": "critical", "exclude_rules": ["TAINT-SQL-001"]}, handle)
        config = Config.load(config_path)
        self.assertEqual(config.min_severity, "critical")
        self.assertIn("TAINT-SQL-001", config.exclude_rules)

    def test_invalid_config(self) -> None:
        config_path = os.path.join(self.root, "bad.json")
        with open(config_path, "w", encoding="utf-8") as handle:
            handle.write("{not json}")
        with self.assertRaises(ValueError):
            Config.load(config_path)


if __name__ == "__main__":
    unittest.main()
