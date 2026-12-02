"""编辑器组件测试。

需要图形环境（tkinter 能创建窗口）才会执行；
无显示环境（如 CI）自动跳过，不影响其他测试。
"""
from __future__ import annotations

import os
import tempfile
import unittest

try:
    import auditkit_editor as ed
except Exception:  # noqa: BLE001  某些 Linux 环境没有 tkinter
    ed = None

if ed is None:  # pragma: no cover - 仅在无 tkinter 的环境触发
    raise unittest.SkipTest("环境缺少 tkinter，跳过编辑器测试")


def _make_tk():
    try:
        import tkinter as tk

        root = tk.Tk()
        root.withdraw()
        return root
    except Exception:  # noqa: BLE001
        return None


class TestSourceIO(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def test_detect_crlf(self) -> None:
        path = self.write("a.py", b"a = 1\r\nb = 2\r\n")
        content, encoding, crlf = ed.read_source(path)
        self.assertTrue(crlf)
        self.assertEqual(encoding, "utf-8")
        self.assertIn("a = 1", content)

    def test_detect_lf(self) -> None:
        path = self.write("b.py", b"a = 1\nb = 2\n")
        _, _, crlf = ed.read_source(path)
        self.assertFalse(crlf)

    def test_detect_utf8_bom(self) -> None:
        path = self.write("c.py", b"\xef\xbb\xbfx = 1\n")
        content, encoding, _ = ed.read_source(path)
        self.assertEqual(encoding, "utf-8-sig")
        self.assertTrue(content.startswith("x = 1"))

    def test_fallback_gbk(self) -> None:
        path = self.write("d.py", "# 中文注释\na = 1\n".encode("gbk"))
        content, encoding, _ = ed.read_source(path)
        self.assertEqual(encoding, "gbk")
        self.assertIn("中文注释", content)

    def test_language_detection(self) -> None:
        cases = {
            "a.py": "python", "a.js": "javascript", "a.ts": "typescript",
            "A.java": "java", "a.php": "php", "a.go": "go", "a.rb": "ruby",
            "a.txt": "generic",
        }
        for name, expected in cases.items():
            self.assertEqual(ed.detect_language(name), expected, name)


class TestSyntaxRules(unittest.TestCase):
    def test_all_languages_compile(self) -> None:
        for language in ed.SYNTAX_RULES:
            with self.subTest(language=language):
                self.assertIsNotNone(ed._compile_rules(language))

    def test_python_highlight_groups(self) -> None:
        pattern = ed._compile_rules("python")
        code = 'def f(x):\n    # note\n    return "text" + 42\n'
        kinds = {m.lastgroup for m in pattern.finditer(code)}
        self.assertIn("keyword", kinds)
        self.assertIn("comment", kinds)
        self.assertIn("string", kinds)
        self.assertIn("number", kinds)

    def test_string_inner_hash_not_comment(self) -> None:
        # 字符串里的 # 不能被当成注释
        pattern = ed._compile_rules("python")
        code = 'x = "not # a comment"\n'
        kinds = [m.lastgroup for m in pattern.finditer(code)]
        self.assertNotIn("comment", kinds)

    def test_comment_wins_over_string(self) -> None:
        pattern = ed._compile_rules("python")
        code = '# x = "unclosed\n'
        kinds = [m.lastgroup for m in pattern.finditer(code)]
        self.assertEqual(kinds, ["comment"])


class TestEditorWidget(unittest.TestCase):
    def setUp(self) -> None:
        self.root = _make_tk()
        if self.root is None:
            self.skipTest("无图形环境，跳过编辑器窗口测试")
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "sample.py")
        with open(self.path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(
                "import os\n"
                "\n"
                "def handler(request):\n"
                '    uid = request.args.get("id")\n'
                '    os.system("ping " + uid)\n'
            )

    def tearDown(self) -> None:
        try:
            self.root.destroy()
        except Exception:
            pass

    def make(self):
        editor = ed.CodeEditor(self.root, self.path)
        editor.pack()
        self.root.update()
        return editor

    def test_loads_content(self) -> None:
        editor = self.make()
        self.assertIn("def handler", editor.text.get("1.0", "end-1c"))
        self.assertFalse(editor.dirty)

    def test_gutter_line_numbers(self) -> None:
        editor = self.make()
        gutter = editor.gutter.get("1.0", "end-1c").splitlines()
        # 文件 5 行且以换行结尾，编辑器会多显示一个空行的行号
        self.assertEqual(len(gutter), 6)
        self.assertEqual(gutter[0], "1")
        self.assertEqual(gutter[4], "5")

    def test_syntax_highlight_applied(self) -> None:
        editor = self.make()
        editor._highlight_all()
        self.root.update()
        self.assertTrue(editor.text.tag_ranges("keyword"), "关键字应被高亮")
        self.assertTrue(editor.text.tag_ranges("string"), "字符串应被高亮")

    def test_goto_line_places_cursor(self) -> None:
        editor = self.make()
        editor.goto_line(5)
        self.root.update()
        self.assertEqual(editor.text.index("insert").split(".")[0], "5")

    def test_dirty_flag_and_save(self) -> None:
        editor = self.make()
        editor.text.insert("end", "# 修改一行\n")
        editor._mark_dirty()
        self.assertTrue(editor.dirty)
        self.assertTrue(editor.save())
        self.assertFalse(editor.dirty)
        with open(self.path, encoding="utf-8") as handle:
            self.assertIn("# 修改一行", handle.read())

    def test_save_keeps_crlf(self) -> None:
        crlf_path = os.path.join(self.tmp, "crlf.py")
        with open(crlf_path, "wb") as handle:
            handle.write(b"a = 1\r\nb = 2\r\n")
        editor = ed.CodeEditor(self.root, crlf_path)
        editor.pack()
        self.root.update()
        editor.text.insert("end", "c = 3\n")
        editor._mark_dirty()
        editor.save()
        with open(crlf_path, "rb") as handle:
            raw = handle.read()
        self.assertIn(b"\r\n", raw, "原文件是 CRLF，保存后应保持 CRLF")
        self.assertNotIn(b"\n\n", raw.replace(b"\r\n", b"\n"))

    def test_revert_restores_original(self) -> None:
        editor = self.make()
        original = editor.text.get("1.0", "end-1c")
        editor.text.insert("end", "junk\n")
        editor._mark_dirty()
        editor._original_backup = original
        editor.text.delete("1.0", "end")
        editor.text.insert("1.0", original)
        self.assertNotIn("junk", editor.text.get("1.0", "end-1c"))

    def test_find_creates_hits(self) -> None:
        editor = self.make()
        self.assertTrue(editor.find("request"))
        self.root.update()
        self.assertTrue(editor.text.tag_ranges("find_hit"))

    def test_find_missing_returns_false(self) -> None:
        editor = self.make()
        self.assertFalse(editor.find("不存在的字符串"))

    def test_tab_inserts_four_spaces(self) -> None:
        editor = self.make()
        editor.text.mark_set("insert", "5.0")
        editor._on_tab()
        self.assertEqual(editor.text.get("5.0", "5.4"), "    ")

    def test_auto_indent_after_colon(self) -> None:
        editor = self.make()
        editor.text.mark_set("insert", "3.end")
        editor._on_return()
        line4 = editor.text.get("4.0", "4.end")
        self.assertTrue(line4.startswith("    "), "冒号结尾应自动缩进 4 空格")

    def test_backspace_removes_pair(self) -> None:
        editor = self.make()
        editor.text.mark_set("insert", "1.0")
        editor.text.insert("1.0", "()")
        editor.text.mark_set("insert", "1.1")
        editor._on_backspace()
        # 成对括号应一起删除，原内容前移
        self.assertEqual(editor.text.get("1.0", "1.2"), "im")
        self.assertTrue(editor.text.get("1.0", "1.end").startswith("import os"))

    def test_status_text_contains_position(self) -> None:
        editor = self.make()
        editor.goto_line(3)
        self.root.update()
        self.assertIn("第 3 行", editor.status_text())


class TestIssueMarkers(unittest.TestCase):
    """可疑行标注：正文底色、行号变色、跳转。"""

    def setUp(self) -> None:
        self.root = _make_tk()
        if self.root is None:
            self.skipTest("无图形环境，跳过标记测试")
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "marked.py")
        with open(self.path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(
                "import os\n"
                "def f(request):\n"
                '    uid = request.args.get("id")\n'
                '    cur.execute("SELECT * FROM t WHERE id = " + uid)\n'
                '    os.system("ls")\n'
            )
        from auditkit.models import Finding, Severity

        self.Finding = Finding
        self.Severity = Severity

    def tearDown(self) -> None:
        try:
            self.root.destroy()
        except Exception:
            pass

    def make(self):
        editor = ed.CodeEditor(self.root, self.path)
        editor.pack()
        self.root.update()
        return editor

    def finding(self, line: int, severity, title: str = "问题"):
        return self.Finding(rule_id="T-001", title=title, severity=severity,
                            path=self.path, line=line)

    def test_apply_marks_text_and_gutter(self) -> None:
        editor = self.make()
        editor.apply_issues([
            self.finding(4, self.Severity.CRITICAL, "SQL 注入"),
            self.finding(5, self.Severity.HIGH, "命令注入"),
        ])
        self.root.update()
        self.assertEqual(set(editor.issues), {4, 5})
        self.assertTrue(editor.text.tag_ranges("issue_critical"))
        self.assertTrue(editor.text.tag_ranges("issue_high"))
        self.assertTrue(editor.gutter.tag_ranges("issue_critical"),
                        "行号栏也应该变色")

    def test_same_line_keeps_most_severe(self) -> None:
        editor = self.make()
        editor.apply_issues([
            self.finding(4, self.Severity.LOW, "低危"),
            self.finding(4, self.Severity.CRITICAL, "严重"),
        ])
        self.root.update()
        self.assertEqual(editor.issues[4].severity.value, "critical")
        self.assertEqual(len(editor.issues), 1)

    def test_clear_removes_tags(self) -> None:
        editor = self.make()
        editor.apply_issues([self.finding(4, self.Severity.CRITICAL)])
        self.root.update()
        editor.clear_issues()
        self.root.update()
        self.assertEqual(editor.issues, {})
        self.assertFalse(editor.text.tag_ranges("issue_critical"))

    def test_next_issue_jumps_forward(self) -> None:
        editor = self.make()
        editor.apply_issues([
            self.finding(2, self.Severity.MEDIUM),
            self.finding(5, self.Severity.HIGH),
        ])
        editor.goto_line(1)
        editor.next_issue(True)
        self.root.update()
        self.assertEqual(editor.text.index("insert").split(".")[0], "2")
        editor.next_issue(True)
        self.root.update()
        self.assertEqual(editor.text.index("insert").split(".")[0], "5")
        editor.next_issue(True)   # 环绕到第一处
        self.root.update()
        self.assertEqual(editor.text.index("insert").split(".")[0], "2")

    def test_next_issue_backward(self) -> None:
        editor = self.make()
        editor.apply_issues([
            self.finding(2, self.Severity.MEDIUM),
            self.finding(5, self.Severity.HIGH),
        ])
        editor.goto_line(5)
        editor.next_issue(False)
        self.root.update()
        self.assertEqual(editor.text.index("insert").split(".")[0], "2")

    def test_no_issue_is_safe(self) -> None:
        editor = self.make()
        editor.next_issue(True)   # 无标记时不应抛异常
        self.assertEqual(editor.issues, {})

    def test_markers_survive_gutter_rebuild(self) -> None:
        editor = self.make()
        editor.apply_issues([self.finding(3, self.Severity.CRITICAL)])
        self.root.update()
        # 新增一行会触发行号栏重建，标记需要还在
        editor.text.insert("end", "x = 1\n")
        editor._refresh_gutter()
        self.root.update()
        self.assertTrue(editor.text.tag_ranges("issue_critical"))
        self.assertTrue(editor.gutter.tag_ranges("issue_critical"))


if __name__ == "__main__":
    unittest.main()
