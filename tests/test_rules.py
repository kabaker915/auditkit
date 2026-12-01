"""规则引擎测试。"""
from __future__ import annotations

import unittest

from auditkit.models import Severity
from auditkit.rules.builtin import load_builtin_rules
from auditkit.rules.engine import Rule, RuleError, RuleSet, ScannerEngine, build_ruleset


class TestBuiltinRules(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = load_builtin_rules()
        self.ruleset = build_ruleset(self.rules)

    def test_rule_count(self) -> None:
        self.assertGreaterEqual(len(self.rules), 80, "内置规则数量应不少于 80 条")

    def test_all_rules_compile(self) -> None:
        for data in self.rules:
            with self.subTest(rule=data["id"]):
                rule = Rule(data)
                self.assertTrue(rule.pattern_src)

    def test_rule_ids_unique(self) -> None:
        ids = [data["id"] for data in self.rules]
        self.assertEqual(len(ids), len(set(ids)), "规则 id 必须唯一")

    def test_every_rule_has_cwe_or_owasp(self) -> None:
        missing = [r["id"] for r in self.rules if not r.get("cwe") and not r.get("owasp")]
        self.assertEqual(missing, [], "规则应尽量标注 CWE/OWASP：%s" % missing)

    def test_severity_coverage(self) -> None:
        levels = {Severity.parse(r["severity"]) for r in self.rules}
        self.assertIn(Severity.CRITICAL, levels)
        self.assertIn(Severity.HIGH, levels)
        self.assertIn(Severity.MEDIUM, levels)


class TestMatching(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = ScannerEngine(build_ruleset(load_builtin_rules()))

    def scan(self, text: str, language: str = "python", name: str = "sample.py"):
        return self.engine.scan_text(text, name, language, name)

    def test_python_sql_injection(self) -> None:
        code = 'cursor.execute("SELECT * FROM t WHERE id = %s" % uid)\n'
        found = self.scan(code)
        self.assertIn("PY-SQL-001", [f.rule_id for f in found])

    def test_parameterized_query_not_reported(self) -> None:
        code = 'cursor.execute("SELECT * FROM t WHERE id = %s", (uid,))\n'
        found = self.scan(code)
        self.assertNotIn("PY-SQL-001", [f.rule_id for f in found])

    def test_comment_ignored(self) -> None:
        code = "# 千万不要用 eval(x)\n"
        found = self.scan(code)
        self.assertNotIn("PY-EVAL-001", [f.rule_id for f in found])

    def test_inline_ignore_marker(self) -> None:
        code = "value = eval(payload)  # auditkit:ignore 已确认输入可信\n"
        found = self.scan(code)
        self.assertNotIn("PY-EVAL-001", [f.rule_id for f in found])
        self.assertGreaterEqual(self.engine.suppressed, 1)

    def test_language_filter(self) -> None:
        java_only = build_ruleset(load_builtin_rules())
        engine = ScannerEngine(java_only)
        found = engine.scan_text("eval(x)", "a.py", "python", "a.py")
        self.assertNotIn("JS-EVAL-001", [f.rule_id for f in found])

    def test_requires_gate(self) -> None:
        # 没有 shell=True 时不应命中 PY-SUBPROC-001
        code = "subprocess.run(['ls', '-l'])\n"
        found = self.scan(code)
        self.assertNotIn("PY-SUBPROC-001", [f.rule_id for f in found])

        code2 = "subprocess.run(cmd, shell=True)\n"
        found2 = self.scan(code2)
        self.assertIn("PY-SUBPROC-001", [f.rule_id for f in found2])

    def test_absent_gate(self) -> None:
        # 已声明禁用外部实体时，XXE 规则应跳过
        safe = (
            "from defusedxml import ElementTree\n"
            "ElementTree.parse(stream)\n"
        )
        found = self.scan(safe)
        self.assertNotIn("PY-XML-001", [f.rule_id for f in found])

    def test_line_numbers_are_exact(self) -> None:
        code = "import os\n\n\nos.system(cmd)\n"
        found = [f for f in self.scan(code) if f.rule_id == "PY-OSCMD-001"]
        self.assertEqual(found[0].line, 4)

    def test_multiline_anchor_does_not_drift(self) -> None:
        code = '"""模块说明：包含 SECRET 字样。"""\n\nSECRET_KEY = "abcdefgh12345678"\n'
        found = [f for f in self.scan(code) if f.rule_id == "PY-DJANGO-001"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 3)

    def test_snippet_marks_hit_line(self) -> None:
        code = "a = 1\nb = eval(x)\nc = 3\n"
        found = [f for f in self.scan(code) if f.rule_id == "PY-EVAL-001"][0]
        self.assertIn(">>    2 |", found.snippet)

    def test_secret_detection(self) -> None:
        code = 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
        found = self.scan(code)
        self.assertIn("SEC-AWS-KEY", [f.rule_id for f in found])

    def test_secret_placeholder_not_reported(self) -> None:
        code = 'api_key = "your_api_key_here"\n'
        found = [f for f in self.scan(code) if f.category == "secret" and f.rule_id == "SEC-GENERIC-KEY"]
        self.assertEqual(found, [])

    def test_low_entropy_not_reported(self) -> None:
        code = 'api_key = "aaaaaaaaaaaaaaaaaaaa"\n'
        found = [f for f in self.scan(code) if f.rule_id == "SEC-GENERIC-KEY"]
        self.assertEqual(found, [])

    def test_php_rules(self) -> None:
        code = "<?php\nsystem($_GET['cmd']);\n"
        found = self.scan(code, "php", "a.php")
        self.assertIn("PHP-EXEC-001", [f.rule_id for f in found])

    def test_java_rules(self) -> None:
        code = 'st.executeQuery("SELECT * FROM u WHERE n = \'" + name + "\'");\n'
        found = self.scan(code, "java", "A.java")
        self.assertIn("JAVA-SQL-001", [f.rule_id for f in found])

    def test_javascript_rules(self) -> None:
        code = "document.getElementById('x').innerHTML = data;\n"
        found = self.scan(code, "javascript", "a.js")
        self.assertIn("JS-INNERHTML-001", [f.rule_id for f in found])

    def test_dockerfile_rules(self) -> None:
        code = "FROM python:3.11\nENV DB_PASSWORD=abc12345\nUSER root\n"
        found = self.scan(code, "docker", "Dockerfile")
        ids = [f.rule_id for f in found]
        self.assertIn("INFRA-DOCKER-SECRET", ids)
        self.assertIn("INFRA-DOCKER-USER", ids)


class TestRuleValidation(unittest.TestCase):
    def test_invalid_regex_raises(self) -> None:
        with self.assertRaises(RuleError):
            Rule({"id": "X-001", "title": "bad", "pattern": "([unclosed"})

    def test_missing_field_raises(self) -> None:
        with self.assertRaises(RuleError):
            Rule({"id": "X-002"})

    def test_invalid_severity_raises(self) -> None:
        with self.assertRaises(RuleError):
            Rule({"id": "X-003", "title": "t", "pattern": "x", "severity": "urgent"})

    def test_disabled_rules(self) -> None:
        ruleset = build_ruleset(load_builtin_rules(), disable=["PY-EVAL-001", "PY-OSCMD-001"])
        ids = {r.id for r in ruleset.rules}
        self.assertNotIn("PY-EVAL-001", ids)
        self.assertNotIn("PY-OSCMD-001", ids)

    def test_enable_only(self) -> None:
        ruleset = build_ruleset(load_builtin_rules(), enable_only=["PY-EVAL-001"])
        self.assertEqual([r.id for r in ruleset.rules], ["PY-EVAL-001"])


if __name__ == "__main__":
    unittest.main()
