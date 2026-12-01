"""报告输出测试。"""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from auditkit.models import Finding, ScanResult, Severity
from auditkit.reporters import (
    render_csv, render_html, render_json, render_markdown, render_sarif, write_reports,
)


def make_result() -> ScanResult:
    findings = [
        Finding(
            rule_id="PY-SQL-001", title="SQL 注入", severity=Severity.CRITICAL,
            path="app/views.py", line=42, cwe="CWE-89", owasp="A03:2021 注入",
            category="pattern", confidence=0.9,
            message="拼接 SQL 导致注入", snippet=">>   42 | cursor.execute(sql + uid)",
            remediation="使用参数化查询", language="python",
        ),
        Finding(
            rule_id="TAINT-CMD-001", title="命令注入", severity=Severity.HIGH,
            path="app/jobs.py", line=7, cwe="CWE-78", category="taint",
            confidence=0.9, message="外部输入进入 os.system",
            snippet=">>    7 | os.system(cmd)", remediation="去掉 shell",
            language="python",
        ),
        Finding(
            rule_id="SCA-CVE-2021-44228", title="依赖漏洞", severity=Severity.CRITICAL,
            path="pom.xml", line=16, cwe="CWE-502", category="sca",
            confidence=0.95, message="log4j-core 2.14.1 存在 Log4Shell",
            remediation="升级到 2.17.1", language="Maven",
        ),
    ]
    result = ScanResult(root="/tmp/demo", findings=findings, files_scanned=12,
                        lines_scanned=3400, duration=1.234, rules_loaded=88)
    result.sort()
    return result


class TestFormats(unittest.TestCase):
    def setUp(self) -> None:
        self.result = make_result()

    def test_markdown(self) -> None:
        text = render_markdown(self.result)
        self.assertIn("# 代码安全审计报告", text)
        self.assertIn("风险评分", text)
        self.assertIn("app/views.py:42", text)
        self.assertIn("使用参数化查询", text)
        self.assertIn("CWE-89", text)

    def test_markdown_empty(self) -> None:
        text = render_markdown(ScanResult(root="/tmp/x"))
        self.assertIn("未发现匹配的问题", text)

    def test_html(self) -> None:
        page = render_html(self.result)
        self.assertIn("<!DOCTYPE html>", page)
        self.assertEqual(page.count('<details class="finding"'), 3)
        self.assertIn("SQL 注入", page)
        self.assertNotIn("{{", page)
        self.assertIn("auditkit", page)

    def test_html_escapes_code(self) -> None:
        """代码片段里的 HTML 必须被转义，否则报告本身会成为 XSS 载体。"""
        result = ScanResult(root="/tmp/x", findings=[Finding(
            rule_id="X-1", title="<script>alert(1)</script>", severity=Severity.HIGH,
            path="a.py", line=1, snippet='>>    1 | x = "<img src=x onerror=alert(1)>"',
        )])
        page = render_html(result)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("&lt;img", page)

    def test_json(self) -> None:
        data = json.loads(render_json(self.result))
        self.assertEqual(data["tool"]["name"], "auditkit")
        self.assertEqual(data["summary"]["total"], 3)
        self.assertEqual(len(data["findings"]), 3)
        self.assertIn("fingerprint", data["findings"][0])
        self.assertEqual(data["summary"]["counts"]["critical"], 2)

    def test_sarif(self) -> None:
        data = json.loads(render_sarif(self.result))
        self.assertEqual(data["version"], "2.1.0")
        run = data["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "auditkit")
        self.assertEqual(len(run["results"]), 3)
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 3)
        first = run["results"][0]
        self.assertEqual(first["level"], "error")
        region = first["locations"][0]["physicalLocation"]["region"]
        self.assertGreaterEqual(region["startLine"], 1)
        self.assertIn("security-severity", first["properties"])

    def test_csv(self) -> None:
        text = render_csv(self.result)
        lines = text.strip().splitlines()
        self.assertEqual(len(lines), 4)
        self.assertTrue(lines[0].startswith("rule_id,severity"))
        self.assertIn("PY-SQL-001", lines[1])

    def test_write_reports(self) -> None:
        tmp = tempfile.mkdtemp()
        written = write_reports(self.result, ["html", "json", "sarif"], tmp)
        self.assertEqual(set(written), {"html", "json", "sarif"})
        for path in written.values():
            self.assertTrue(os.path.isfile(path))
            self.assertGreater(os.path.getsize(path), 100)

    def test_unknown_format_ignored(self) -> None:
        tmp = tempfile.mkdtemp()
        written = write_reports(self.result, ["pdf"], tmp)
        self.assertEqual(written, {})


class TestRiskScore(unittest.TestCase):
    def test_no_findings(self) -> None:
        self.assertEqual(ScanResult().risk_score(), 0)

    def test_monotonic(self) -> None:
        low = ScanResult(findings=[Finding("a", "t", Severity.LOW, "f", 1)])
        high = ScanResult(findings=[Finding("b", "t", Severity.CRITICAL, "f", 1)])
        self.assertGreater(high.risk_score(), low.risk_score())

    def test_capped(self) -> None:
        many = [Finding("r%d" % i, "t", Severity.CRITICAL, "f", i) for i in range(200)]
        score = ScanResult(findings=many).risk_score()
        self.assertLessEqual(score, 99)
        self.assertGreaterEqual(score, 90)

    def test_worst_severity(self) -> None:
        result = make_result()
        self.assertEqual(result.worst_severity(), Severity.CRITICAL)


if __name__ == "__main__":
    unittest.main()
