"""污点分析测试。"""
from __future__ import annotations

import unittest

from auditkit.analysis.taint import analyze_python


def ids(findings):
    return [f.rule_id for f in findings]


class TestDirectFlow(unittest.TestCase):
    def test_sql_injection_from_request_args(self) -> None:
        code = (
            "def view(request):\n"
            "    uid = request.args.get('id')\n"
            "    cur = db.cursor()\n"
            "    cur.execute('SELECT * FROM t WHERE id = %s' % uid)\n"
        )
        found = analyze_python(code, "a.py")
        self.assertIn("TAINT-SQL-001", ids(found))

    def test_command_injection(self) -> None:
        code = (
            "import os\n"
            "def run(request):\n"
            "    host = request.form.get('host')\n"
            "    os.system('ping ' + host)\n"
        )
        found = analyze_python(code, "a.py")
        self.assertIn("TAINT-CMD-001", ids(found))

    def test_fstring_propagation(self) -> None:
        code = (
            "def run(request):\n"
            "    name = request.args.get('n')\n"
            "    eval(f'{name}')\n"
        )
        found = analyze_python(code, "a.py")
        self.assertIn("TAINT-CODE-001", ids(found))

    def test_input_builtin(self) -> None:
        code = (
            "def main():\n"
            "    cmd = input('cmd: ')\n"
            "    __import__(cmd)\n"
        )
        found = analyze_python(code, "a.py")
        self.assertIn("TAINT-CODE-001", ids(found))

    def test_subscript_source(self) -> None:
        code = (
            "import sys, os\n"
            "def main():\n"
            "    target = sys.argv[1]\n"
            "    os.popen('cat ' + target)\n"
        )
        found = analyze_python(code, "a.py")
        self.assertIn("TAINT-CMD-001", ids(found))


class TestNoFalsePositive(unittest.TestCase):
    def test_sanitized_by_int(self) -> None:
        code = (
            "def view(request):\n"
            "    uid = int(request.args.get('id'))\n"
            "    cur.execute('SELECT * FROM t WHERE id = %s' % uid)\n"
        )
        found = analyze_python(code, "a.py")
        self.assertNotIn("TAINT-SQL-001", ids(found))

    def test_sanitized_by_escape(self) -> None:
        code = (
            "import shlex\n"
            "def run(request):\n"
            "    arg = shlex.quote(request.args.get('a'))\n"
            "    os.system('ls ' + arg)\n"
        )
        found = analyze_python(code, "a.py")
        self.assertNotIn("TAINT-CMD-001", ids(found))

    def test_constant_is_clean(self) -> None:
        code = "def f():\n    os.system('ls -l')\n"
        found = analyze_python(code, "a.py")
        self.assertEqual([f for f in found if f.category == "taint"], [])

    def test_parameter_not_assumed_tainted(self) -> None:
        # 无外部来源时，函数参数不应被当作污点
        code = (
            "def build(table):\n"
            "    return db.execute('SELECT * FROM ' + table)\n"
        )
        found = analyze_python(code, "a.py")
        self.assertEqual([f for f in found if f.category == "taint"], [])


class TestCrossFunction(unittest.TestCase):
    def test_two_hop_propagation(self) -> None:
        code = (
            "def run_query(conn, sql):\n"
            "    return conn.execute(sql)\n"
            "\n"
            "def build(conn, name):\n"
            "    sql = 'SELECT * FROM u WHERE n = ' + name\n"
            "    return run_query(conn, sql)\n"
            "\n"
            "def route(request):\n"
            "    name = request.args.get('name')\n"
            "    return build(request.db, name)\n"
        )
        found = analyze_python(code, "a.py")
        sql_hits = [f for f in found if f.rule_id == "TAINT-SQL-001"]
        self.assertTrue(sql_hits, "应报告跨函数 SQL 注入")
        self.assertTrue(any("跨函数" in f.message for f in sql_hits))

    def test_three_hop_propagation(self) -> None:
        code = (
            "import os\n"
            "def sink(cmd):\n"
            "    os.system(cmd)\n"
            "\n"
            "def middle(cmd):\n"
            "    sink(cmd)\n"
            "\n"
            "def outer(cmd):\n"
            "    middle(cmd)\n"
            "\n"
            "def route(request):\n"
            "    outer(request.args.get('c'))\n"
        )
        found = analyze_python(code, "a.py")
        self.assertIn("TAINT-CMD-001", ids(found))


class TestRobustness(unittest.TestCase):
    def test_syntax_error_returns_empty(self) -> None:
        self.assertEqual(analyze_python("def broken(:\n", "a.py"), [])

    def test_empty_file(self) -> None:
        self.assertEqual(analyze_python("", "a.py"), [])

    def test_class_methods(self) -> None:
        code = (
            "class View:\n"
            "    def get(self, request):\n"
            "        return eval(request.GET.get('x'))\n"
        )
        found = analyze_python(code, "a.py")
        self.assertIn("TAINT-CODE-001", ids(found))

    def test_async_function(self) -> None:
        code = (
            "async def handler(request):\n"
            "    data = request.json.get('d')\n"
            "    eval(data)\n"
        )
        found = analyze_python(code, "a.py")
        self.assertIn("TAINT-CODE-001", ids(found))

    def test_finding_has_snippet_and_remediation(self) -> None:
        code = (
            "def f(request):\n"
            "    eval(request.args.get('x'))\n"
        )
        found = analyze_python(code, "a.py")[0]
        self.assertIn("eval", found.snippet)
        self.assertTrue(found.remediation)
        self.assertEqual(found.line, 2)
        self.assertEqual(found.category, "taint")


if __name__ == "__main__":
    unittest.main()
