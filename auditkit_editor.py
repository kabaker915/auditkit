"""代码编辑器组件与独立编辑窗口。

纯 tkinter 实现，无第三方依赖，提供：
  · 行号栏、语法高亮、当前行高亮
  · 自动缩进、Tab/Shift-Tab 缩进、括号与引号补全
  · Ctrl+S 保存、Ctrl+Z 撤销、Ctrl+F 查找、Ctrl+G 跳行
  · 保存后重新扫描本文件，验证修复是否生效
  · 保留原文件的编码与换行符（CRLF/LF），避免整文件 diff
"""
from __future__ import annotations

import os
import queue
import re
import sys
import threading
import tkinter as tk
import tkinter.font as tkfont
from collections import defaultdict
from tkinter import filedialog, messagebox, ttk  # noqa: F401

# ==================== 配色（浅色，GitHub 风格） ====================

THEME = {
    "bg": "#ffffff",
    "fg": "#1f2328",
    "gutter_bg": "#f6f8fa",
    "gutter_fg": "#8c959f",
    "current_line": "#f0f4f9",
    "selection": "#dbeafe",
    "keyword": "#cf222e",
    "string": "#0a3069",
    "comment": "#6e7781",
    "number": "#0550ae",
    "function": "#8250df",
    "decorator": "#953800",
    "builtin": "#0550ae",
    "operator": "#0550ae",
    "find_hit": "#fff8c5",
    "find_current": "#ffd33d",
    "locate": "#ffe9a8",
    # 可疑行底色，按严重级别递浅
    "issue_critical": "#fee4e2",
    "issue_high": "#ffead5",
    "issue_medium": "#fff7cc",
    "issue_low": "#e0edff",
    "issue_info": "#f1f5f9",
    "tip_bg": "#1f2328",
    "tip_fg": "#ffffff",
    "bar_bg": "#f6f8fa",
    "bar_fg": "#424a53",
    "line": "#e4e7ec",
    "brand": "#1d4ed8",
    "muted": "#667085",
}

# 行号栏里可疑行数字的颜色
SEVERITY_TEXT = {
    "critical": "#b42318",
    "high": "#d92d20",
    "medium": "#dc6803",
    "low": "#175cd3",
    "info": "#475467",
}

# ==================== 语法规则（按语言） ====================
# 组合成一条正则一次扫描，靠交替顺序决定优先级：
# 注释与字符串放在最前，避免字符串内部的 # 或 def 被误判。

_COMMENT_C = r"//[^\n]*|/\*[\s\S]*?\*/"

SYNTAX_RULES: dict[str, list[tuple[str, str]]] = {
    "python": [
        ("comment", r"#[^\n]*"),
        ("string", r"(?:[rbufRBUF]{0,2})(?:\"\"\"[\s\S]*?\"\"\"|'''[\s\S]*?'''|"
                   r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*')"),
        ("decorator", r"^[ \t]*@[\w.]+"),
        ("keyword", r"\b(?:and|as|assert|async|await|break|class|continue|def|del|elif|else|"
                    r"except|finally|for|from|global|if|import|in|is|lambda|nonlocal|not|or|"
                    r"pass|raise|return|try|while|with|yield|None|True|False)\b"),
        ("builtin", r"\b(?:print|len|range|str|bytes|int|float|bool|dict|list|set|tuple|open|"
                    r"super|self|cls|isinstance|getattr|setattr|hasattr|enumerate|zip|sorted|"
                    r"Exception|ValueError|TypeError|KeyError|RuntimeError|OSError)\b"),
        ("function", r"(?<=\bdef\s)\w+|(?<=\bclass\s)\w+"),
        ("number", r"\b\d+(?:\.\d+)?\b"),
    ],
    "javascript": [
        ("comment", _COMMENT_C),
        ("string", r"`(?:[^`\\]|\\.)*`|\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'"),
        ("keyword", r"\b(?:async|await|break|case|catch|class|const|continue|default|delete|do|"
                    r"else|export|extends|finally|for|from|function|if|import|in|instanceof|let|"
                    r"new|of|return|static|super|switch|this|throw|try|typeof|var|void|while|"
                    r"with|yield|null|true|false|undefined)\b"),
        ("builtin", r"\b(?:console|JSON|Object|Array|String|Number|Boolean|Promise|Math|Date|"
                    r"require|module|exports|process|window|document)\b"),
        ("function", r"(?<=\bfunction\s)\w+"),
        ("number", r"\b\d+(?:\.\d+)?\b"),
    ],
    "typescript": None,   # 复用 javascript
    "java": [
        ("comment", _COMMENT_C),
        ("string", r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'"),
        ("annotation", r"^[ \t]*@\w+"),
        ("keyword", r"\b(?:abstract|assert|boolean|break|byte|case|catch|char|class|const|"
                    r"continue|default|do|double|else|enum|extends|final|finally|float|for|if|"
                    r"implements|import|instanceof|int|interface|long|native|new|package|private|"
                    r"protected|public|return|short|static|strictfp|super|switch|synchronized|"
                    r"this|throw|throws|transient|try|void|volatile|while|null|true|false|var)\b"),
        ("builtin", r"\b(?:String|Integer|Long|Boolean|Object|List|Map|Set|Exception|"
                    r"RuntimeException|IllegalArgumentException|System|Thread|Optional)\b"),
        ("number", r"\b\d+(?:\.\d+)?[fFdDlL]?\b"),
    ],
    "php": [
        ("comment", r"//[^\n]*|#[^\n]*|/\*[\s\S]*?\*/"),
        ("string", r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'"),
        ("keyword", r"\b(?:abstract|and|array|as|break|callable|case|catch|class|clone|const|"
                    r"continue|declare|default|do|echo|else|elseif|empty|enddeclare|endfor|"
                    r"endforeach|endif|endswitch|endwhile|extends|final|finally|fn|for|foreach|"
                    r"function|global|goto|if|implements|include|include_once|instanceof|insteadof|"
                    r"interface|isset|list|namespace|new|or|print|private|protected|public|require|"
                    r"require_once|return|static|switch|throw|trait|try|unset|use|var|while|xor|"
                    r"yield|true|false|null)\b"),
        ("builtin", r"\$\w+"),
        ("number", r"\b\d+(?:\.\d+)?\b"),
    ],
    "go": [
        ("comment", _COMMENT_C),
        ("string", r"`[^`]*`|\"(?:[^\"\\\n]|\\.)*\""),
        ("keyword", r"\b(?:break|case|chan|const|continue|default|defer|else|fallthrough|for|"
                    r"func|go|goto|if|import|interface|map|package|range|return|select|struct|"
                    r"switch|type|var|nil|true|false|iota)\b"),
        ("builtin", r"\b(?:string|int|int64|int32|uint|byte|rune|bool|float64|float32|error|"
                    r"make|new|len|cap|append|copy|delete|panic|recover|fmt)\b"),
        ("function", r"(?<=\bfunc\s)\w+"),
        ("number", r"\b\d+(?:\.\d+)?\b"),
    ],
    "ruby": [
        ("comment", r"#[^\n]*"),
        ("string", r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'"),
        ("keyword", r"\b(?:begin|break|case|class|def|defined|do|else|elsif|end|ensure|for|if|"
                    r"in|module|next|nil|not|or|and|redo|rescue|retry|return|self|super|then|"
                    r"undef|unless|until|when|while|yield|true|false)\b"),
        ("number", r"\b\d+(?:\.\d+)?\b"),
    ],
    "generic": [
        ("comment", r"#[^\n]*|" + _COMMENT_C),
        ("string", r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'"),
        ("number", r"\b\d+(?:\.\d+)?\b"),
    ],
}

SYNTAX_RULES["typescript"] = SYNTAX_RULES["javascript"]

TAG_STYLE = {
    "keyword": "keyword",
    "string": "string",
    "comment": "comment",
    "number": "number",
    "function": "function",
    "decorator": "decorator",
    "annotation": "decorator",
    "builtin": "builtin",
}

MAX_HIGHLIGHT_BYTES = 600 * 1024


def detect_language(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    return {
        ".py": "python", ".pyw": "python",
        ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
        ".ts": "typescript", ".tsx": "typescript", ".vue": "javascript",
        ".java": "java", ".kt": "java",
        ".php": "php", ".phtml": "php",
        ".go": "go",
        ".rb": "ruby",
    }.get(ext, "generic")


def _compile_rules(language: str) -> re.Pattern | None:
    rules = SYNTAX_RULES.get(language) or SYNTAX_RULES["generic"]
    parts = []
    for name, pattern in rules:
        parts.append("(?P<%s>%s)" % (name, pattern))
    try:
        return re.compile("|".join(parts), re.MULTILINE)
    except re.error:
        return None


def read_source(path: str) -> tuple[str, str, bool]:
    """返回 (内容, 编码, 是否为 CRLF 换行)。"""
    with open(path, "rb") as handle:
        raw = handle.read()
    crlf = b"\r\n" in raw
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace"), "utf-8-sig", crlf
    for encoding in ("utf-8", "gbk", "latin-1"):
        try:
            return raw.decode(encoding), encoding, crlf
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8", crlf


# ==================== 编辑器组件 ====================

class CodeEditor(tk.Frame):
    """带行号与语法高亮的文本编辑器。"""

    def __init__(self, master, path: str, language: str = "", on_status=None):
        super().__init__(master, bg=THEME["bg"])
        self.path = path
        self.language = language or detect_language(path)
        self.on_status = on_status or (lambda *_args: None)
        self._dirty = False
        self._highlight_job = None
        self._locate_job = None
        self._pattern = _compile_rules(self.language)
        self._highlight_off = False
        self._find_hits: list[str] = []
        self._find_index = -1
        # 行号 -> Finding，用于在行上标出可疑位置
        self.issues: dict[int, object] = {}
        self._tooltip = None
        self._tooltip_line = -1

        self.content, self.encoding, self._crlf = read_source(path)
        self._original = self.content

        self._build()
        self._load()
        self._bind_keys()

    # ---------- 构建 ----------
    def _build(self) -> None:
        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)

        self._font = tkfont.Font(family=self._pitch_family(), size=11)
        self._gutter_font = tkfont.Font(family=self._pitch_family(), size=11)

        self.gutter = tk.Text(
            self, width=4, padx=8, pady=8, takefocus=0, border=0,
            background=THEME["gutter_bg"], foreground=THEME["gutter_fg"],
            font=self._gutter_font, state="disabled", wrap="none",
            cursor="arrow", highlightthickness=0,
        )
        self.gutter.grid(row=0, column=0, sticky="ns")

        self.text = tk.Text(
            self, wrap="none", undo=True, maxundo=-1, autoseparators=True,
            padx=10, pady=8, border=0, background=THEME["bg"], foreground=THEME["fg"],
            insertbackground=THEME["fg"], insertwidth=2, font=self._font,
            selectbackground=THEME["selection"], selectforeground=THEME["fg"],
            highlightthickness=0, tabs="4c",
        )
        self.text.grid(row=0, column=1, sticky="nsew")

        self.vbar = ttk.Scrollbar(self, orient="vertical", command=self._yview)
        self.vbar.grid(row=0, column=2, sticky="ns")
        self.hbar = ttk.Scrollbar(self, orient="horizontal", command=self.text.xview)
        self.hbar.grid(row=1, column=1, sticky="ew")

        self.text.configure(yscrollcommand=self._on_scroll, xscrollcommand=self.hbar.set)

        self._configure_tags()

    def _pitch_family(self) -> str:
        return "Consolas" if sys.platform == "win32" else "Menlo"

    def _configure_tags(self) -> None:
        text = self.text
        for tag, color in TAG_STYLE.items():
            text.tag_configure(tag, foreground=THEME[color])
        text.tag_configure("current_line", background=THEME["current_line"])
        text.tag_configure("find_hit", background=THEME["find_hit"])
        text.tag_configure("find_current", background=THEME["find_current"])
        text.tag_configure("locate", background=THEME["locate"])

        # 可疑行：正文加淡色底，行号栏对应数字变色
        for name, color in SEVERITY_TEXT.items():
            text.tag_configure("issue_" + name, background=THEME["issue_" + name])
            self.gutter.tag_configure("issue_" + name, foreground=color)
        text.tag_lower("current_line")
        # 让底色位于语法高亮之下、当前行之上的中间层
        for name in SEVERITY_TEXT:
            text.tag_raise("issue_" + name)
        text.tag_raise("find_hit")
        text.tag_raise("find_current")
        text.tag_raise("locate")

    def _load(self) -> None:
        self.text.insert("1.0", self.content)
        self.text.edit_reset()
        self.text.edit_modified(False)
        self._refresh_gutter()
        self._schedule_highlight()
        self._mark_clean()

    # ---------- 滚动与行号 ----------
    def _yview(self, *args):
        self.text.yview(*args)
        self.gutter.yview_moveto(self.text.yview()[0])

    def _on_scroll(self, first, last):
        self.vbar.set(first, last)
        self.gutter.yview_moveto(first)

    def _refresh_gutter(self) -> None:
        total = int(self.text.index("end-1c").split(".")[0])
        current = self.gutter.get("1.0", "end-1c")
        expected = "\n".join(str(i) for i in range(1, total + 1))
        if current != expected:
            self.gutter.configure(state="normal")
            self.gutter.delete("1.0", "end")
            self.gutter.insert("1.0", expected)
            self.gutter.configure(state="disabled")
        self.gutter.yview_moveto(self.text.yview()[0])
        self._sync_current_line()
        # 行号栏内容重建会清掉 tag，需要重新上色
        if self.issues:
            self._paint_issue_tags()

    def _sync_current_line(self) -> None:
        self.text.tag_remove("current_line", "1.0", "end")
        try:
            line = self.text.index("insert").split(".")[0]
            self.text.tag_add("current_line", "%s.0" % line, "%s.0 lineend+1c" % line)
        except tk.TclError:
            pass

    # ---------- 语法高亮 ----------
    def _schedule_highlight(self) -> None:
        if self._highlight_job:
            self.after_cancel(self._highlight_job)
        self._highlight_job = self.after(160, self._highlight_all)

    def _highlight_all(self) -> None:
        self._highlight_job = None
        try:
            self._do_highlight()
        except tk.TclError:
            # 窗口已销毁，忽略残留的定时回调
            pass

    def _do_highlight(self) -> None:
        text = self.text
        for tag in TAG_STYLE:
            text.tag_remove(tag, "1.0", "end")

        if self._pattern is None:
            return
        content = text.get("1.0", "end-1c")
        if len(content) > MAX_HIGHLIGHT_BYTES:
            if not self._highlight_off:
                self._highlight_off = True
                self.on_status("文件较大，已关闭语法高亮")
            return

        buckets: dict[str, list[str]] = defaultdict(list)
        for match in self._pattern.finditer(content):
            kind = match.lastgroup
            if not kind:
                continue
            buckets[kind].append("1.0+%dc" % match.start())
            buckets[kind].append("1.0+%dc" % match.end())

        for kind, indices in buckets.items():
            tag = TAG_STYLE.get(kind)
            if tag:
                text.tag_add(tag, *indices)

    # ---------- 键盘 ----------
    def _bind_keys(self) -> None:
        t = self.text
        t.bind("<KeyRelease>", self._on_key_release, add="+")
        t.bind("<ButtonRelease-1>", lambda _e: self._sync_current_line(), add="+")
        t.bind("<Motion>", self._on_motion, add="+")
        t.bind("<Leave>", lambda _e: self._hide_tooltip(), add="+")
        t.bind("<Return>", self._on_return, add="+")
        t.bind("<Tab>", self._on_tab, add="+")
        t.bind("<Shift-Tab>", self._on_untab, add="+")
        t.bind("<BackSpace>", self._on_backspace, add="+")
        self.bind("<Destroy>", self._on_destroy, add="+")

    def _on_key_release(self, event) -> None:
        # 忽略纯修饰键与方向键，避免无谓重排
        if event.keysym in ("Shift_L", "Shift_R", "Control_L", "Control_R",
                            "Alt_L", "Alt_R", "Up", "Down", "Left", "Right",
                            "Home", "End", "Prior", "Next"):
            return
        self._refresh_gutter()
        self._schedule_highlight()
        if not self._dirty:
            self._mark_dirty()

    def _on_return(self, _event=None):
        line_start = self.text.index("insert linestart")
        line = self.text.get(line_start, "insert")
        indent = re.match(r"[ \t]*", line).group(0)
        extra = "    " if line.rstrip().endswith(":") and self.language == "python" else ""
        self.text.insert("insert", "\n" + indent + extra)
        self._refresh_gutter()
        self._schedule_highlight()
        return "break"

    def _on_tab(self, _event=None):
        if self.text.tag_ranges("sel"):
            return self._indent_selection(4)
        self.text.insert("insert", "    ")
        return "break"

    def _on_untab(self, _event=None):
        return self._indent_selection(-4)

    def _indent_selection(self, delta: int):
        ranges = self.text.tag_ranges("sel")
        if not ranges:
            return "break"
        first = int(str(ranges[0]).split(".")[0])
        last = int(str(ranges[1]).split(".")[0])
        if last > first and str(ranges[1]).split(".")[1] == "0":
            last -= 1
        for line in range(first, last + 1):
            start = "%d.0" % line
            current = self.text.get(start, "%d.4" % line)
            if delta > 0:
                self.text.insert(start, " " * delta)
            else:
                strip = len(current) - len(current.lstrip(" "))
                remove = min(-delta, strip)
                if remove:
                    self.text.delete(start, "%d.%d" % (line, remove))
        self._refresh_gutter()
        self._schedule_highlight()
        return "break"

    def _on_backspace(self, _event=None):
        # 删除成对括号时连同另一半一起删，避免留下孤立右括号
        before = self.text.get("insert-1c", "insert")
        after = self.text.get("insert", "insert+1c")
        pairs = {"(": ")", "[": "]", "{": "}", '"': '"', "'": "'"}
        if pairs.get(before) == after:
            self.text.delete("insert-1c", "insert+1c")
            return "break"
        return None

    # ---------- 可疑标记 ----------
    def apply_issues(self, findings) -> None:
        """按行号把问题标注到代码上：正文淡色底 + 行号变色 + 悬停提示。"""
        self.issues = {}
        for finding in findings:
            try:
                line = int(getattr(finding, "line", 0) or 0)
            except (TypeError, ValueError):
                continue
            if line <= 0:
                continue
            # 同一行多个问题时保留最严重的那条用于提示
            current = self.issues.get(line)
            if current is None or finding.severity.rank > current.severity.rank:
                self.issues[line] = finding
        self._paint_issue_tags()
        if self.issues:
            self.on_status("已标出 %d 处可疑" % len(self.issues))

    def clear_issues(self) -> None:
        self.issues = {}
        self._paint_issue_tags()

    def _paint_issue_tags(self) -> None:
        for name in SEVERITY_TEXT:
            self.text.tag_remove("issue_" + name, "1.0", "end")
            self.gutter.tag_remove("issue_" + name, "1.0", "end")
        for line, finding in self.issues.items():
            tag = "issue_" + finding.severity.value
            try:
                self.text.tag_add(tag, "%d.0" % line, "%d.0 lineend+1c" % line)
                self.gutter.tag_add(tag, "%d.0" % line, "%d.end" % line)
            except tk.TclError:
                continue

    def _line_at(self, event) -> int:
        try:
            return int(self.text.index("@%d,%d" % (event.x, event.y)).split(".")[0])
        except (tk.TclError, ValueError):
            return -1

    def _on_motion(self, event) -> None:
        line = self._line_at(event)
        finding = self.issues.get(line)
        if finding is None:
            self._hide_tooltip()
            return
        if self._tooltip_line == line:
            return
        self._hide_tooltip()
        self._tooltip_line = line
        tip = tk.Toplevel(self)
        tip.wm_overrideredirect(True)
        tip.configure(bg=THEME["tip_bg"])
        text = "[%s] %s\n%s" % (finding.severity.label, finding.title, finding.rule_id)
        if finding.remediation:
            text += "\n修复：%s" % finding.remediation[:60]
        tk.Label(tip, text=text, bg=THEME["tip_bg"], fg=THEME["tip_fg"],
                 justify="left", padx=10, pady=6, wraplength=460,
                 font=("Microsoft YaHei UI", 9)).pack()
        tip.wm_geometry("+%d+%d" % (event.x_root + 16, event.y_root + 18))
        self._tooltip = tip

    def _hide_tooltip(self) -> None:
        if self._tooltip is not None:
            try:
                self._tooltip.destroy()
            except tk.TclError:
                pass
            self._tooltip = None
        self._tooltip_line = -1

    def next_issue(self, forward: bool = True) -> None:
        if not self.issues:
            self.on_status("本文件未标记可疑位置")
            return
        lines = sorted(self.issues)
        current = int(self.text.index("insert").split(".")[0])
        if forward:
            target = next((l for l in lines if l > current), lines[0])
        else:
            target = next((l for l in reversed(lines) if l < current), lines[-1])
        self.goto_line(target)

    # ---------- 状态 ----------
    def _mark_dirty(self) -> None:
        self._dirty = True
        self.on_status("已修改")

    def _mark_clean(self) -> None:
        self._dirty = False

    @property
    def dirty(self) -> bool:
        return self._dirty

    def status_text(self) -> str:
        row, col = self.text.index("insert").split(".")
        total = int(self.text.index("end-1c").split(".")[0])
        state = "已修改" if self._dirty else "已保存"
        return "%s · 第 %s 行 第 %s 列 · 共 %d 行 · %s · %s" % (
            os.path.basename(self.path), row, int(col) + 1, total, state, self.encoding.upper())

    # ---------- 保存 / 还原 ----------
    def save(self) -> bool:
        content = self.text.get("1.0", "end-1c")
        if self._crlf:
            content = content.replace("\r\n", "\n").replace("\n", "\r\n")
        try:
            with open(self.path, "w", encoding=self.encoding, newline="") as handle:
                handle.write(content)
        except OSError as exc:
            messagebox.showerror("保存失败", "写文件出错：\n%s" % exc, parent=self)
            return False
        self._mark_clean()
        self.on_status("已保存")
        return True

    def revert(self) -> None:
        if not messagebox.askyesno("还原", "放弃当前修改，恢复到打开时的内容？", parent=self):
            return
        self.text.delete("1.0", "end")
        self.text.insert("1.0", self._original)
        self.text.edit_reset()
        self._refresh_gutter()
        self._schedule_highlight()
        self._mark_clean()
        self.on_status("已还原")

    # ---------- 定位 / 查找 ----------
    def goto_line(self, line: int) -> None:
        line = max(1, int(line or 1))
        index = "%d.0" % line
        self.text.mark_set("insert", index)
        self.text.see(index)
        self.text.tag_remove("locate", "1.0", "end")
        self.text.tag_add("locate", index, "%s lineend+1c" % index)
        self._sync_current_line()
        if self._locate_job:
            try:
                self.after_cancel(self._locate_job)
            except Exception:
                pass
        self._locate_job = self.after(1600, self._clear_locate)

    def _clear_locate(self) -> None:
        self._locate_job = None
        try:
            self.text.tag_remove("locate", "1.0", "end")
        except Exception:
            pass

    def find(self, needle: str, forward: bool = True) -> bool:
        self.clear_find()
        if not needle:
            return False
        content = self.text.get("1.0", "end-1c")
        indices: list[str] = []
        start = 0
        lowered = content.lower()
        target = needle.lower()
        while True:
            pos = lowered.find(target, start)
            if pos < 0:
                break
            indices.extend(["1.0+%dc" % pos, "1.0+%dc" % (pos + len(needle))])
            start = pos + len(target)
        if not indices:
            return False
        self._find_hits = indices
        self.text.tag_add("find_hit", *indices)

        cursor = self.text.index("insert")
        cursor_pos = int(self.text.count("1.0", cursor, "chars")[0])
        candidates = [int(indices[i][5:-1]) for i in range(0, len(indices), 2)]
        chosen = next((p for p in candidates if p > cursor_pos), candidates[0])
        self._find_index = chosen
        self._focus_find(chosen, len(needle))
        return True

    def find_next(self, forward: bool = True) -> None:
        if not self._find_hits:
            return
        starts = [int(self._find_hits[i][5:-1]) for i in range(0, len(self._find_hits), 2)]
        if self._find_index in starts:
            idx = starts.index(self._find_index)
            idx = (idx + 1) % len(starts) if forward else (idx - 1) % len(starts)
        else:
            idx = 0
        self._find_index = starts[idx]
        width = int(self._find_hits[idx * 2 + 1][5:-1]) - starts[idx]
        self._focus_find(self._find_index, width)

    def _focus_find(self, pos: int, width: int) -> None:
        self.text.tag_remove("find_current", "1.0", "end")
        start = "1.0+%dc" % pos
        end = "1.0+%dc" % (pos + width)
        self.text.tag_add("find_current", start, end)
        self.text.mark_set("insert", end)
        self.text.see(start)

    def clear_find(self) -> None:
        self.text.tag_remove("find_hit", "1.0", "end")
        self.text.tag_remove("find_current", "1.0", "end")
        self._find_hits = []
        self._find_index = -1

    # ---------- 生命周期 ----------
    def _cancel_jobs(self) -> None:
        for attr in ("_highlight_job", "_locate_job"):
            job = getattr(self, attr, None)
            if job:
                try:
                    self.after_cancel(job)
                except Exception:  # noqa: BLE001
                    pass
                setattr(self, attr, None)
        try:
            self._hide_tooltip()
        except Exception:  # noqa: BLE001
            pass

    def _on_destroy(self, event=None) -> None:
        # 父容器销毁时 tkinter 不会调用 Python 的 destroy()，只能靠事件
        if event is not None and str(event.widget) != str(self):
            return
        self._cancel_jobs()

    def destroy(self) -> None:
        """取消挂起的定时任务，避免窗口销毁后 Tcl 报 invalid command name。"""
        self._cancel_jobs()
        super().destroy()


# ==================== 编辑窗口 ====================

class EditorWindow(tk.Toplevel):
    """独立编辑窗口：工具栏 + 编辑器 + 状态栏。"""

    def __init__(self, master, path: str, line: int = 0, on_rescanned=None):
        super().__init__(master)
        self.path = os.path.abspath(path)
        self.on_rescanned = on_rescanned
        self._find_visible = False
        self._scanning = False
        self._marker_queue: queue.Queue = queue.Queue()

        self.title("编辑 · %s" % os.path.basename(self.path))
        self.geometry("1180x780")
        self.minsize(760, 480)
        self.configure(bg=THEME["bg"])

        try:
            self.editor = CodeEditor(self, self.path, on_status=self._on_editor_status)
        except OSError as exc:
            messagebox.showerror("打开失败", "无法读取文件：\n%s" % exc, parent=self)
            self.destroy()
            return

        self._build()
        self._bind_shortcuts()

        if line:
            self.after(120, lambda: self.editor.goto_line(line))
        self.after(200, lambda: self.editor.text.focus_set())
        # 打开即扫描本文件，把可疑行标在代码上
        self.after(260, self.refresh_markers)
        self.after(200, self._poll_markers)

    # ---------- 布局 ----------
    def _build(self) -> None:
        bar = tk.Frame(self, bg=THEME["bar_bg"], height=42)
        bar.pack(fill="x", side="top")
        bar.pack_propagate(False)

        def button(parent, text, command, primary=False):
            return tk.Button(
                parent, text=text, command=command, relief="flat", bd=0, cursor="hand2",
                bg=THEME["brand"] if primary else "#ffffff",
                fg="#ffffff" if primary else THEME["bar_fg"],
                activebackground="#1e40af" if primary else "#eef2ff",
                activeforeground="#ffffff" if primary else THEME["brand"],
                padx=14, pady=4, font=("Microsoft YaHei UI", 9),
                highlightthickness=0 if primary else 1,
                highlightbackground=THEME["line"],
            )

        button(bar, "保存", self._save, primary=True).pack(side="left", padx=(10, 6), pady=7)
        button(bar, "还原", self._revert).pack(side="left", padx=(0, 6), pady=7)
        button(bar, "重新扫描", self._rescan).pack(side="left", padx=(0, 16), pady=7)
        button(bar, "上一处", lambda: self._jump_issue(False)).pack(side="left", padx=(0, 6), pady=7)
        button(bar, "下一处", lambda: self._jump_issue(True)).pack(side="left", padx=(0, 16), pady=7)
        button(bar, "查找", self._toggle_find).pack(side="left", padx=(0, 6), pady=7)
        button(bar, "跳行", self._ask_goto).pack(side="left", pady=7)

        self.hint = tk.Label(bar, text="Ctrl+S 保存 · Ctrl+F 查找 · F8 下一处可疑",
                             bg=THEME["bar_bg"], fg=THEME["muted"],
                             font=("Microsoft YaHei UI", 9))
        self.hint.pack(side="right", padx=14)

        self.find_bar = tk.Frame(self, bg="#eef2ff", height=36)
        self.find_entry = tk.Entry(self.find_bar, relief="flat", bd=0,
                                   bg="#ffffff", fg=THEME["fg"], insertbackground=THEME["fg"],
                                   highlightthickness=1, highlightbackground="#c7d2fe")
        self.find_entry.pack(side="left", fill="x", expand=True, padx=(10, 6), pady=7, ipady=3)
        self.find_entry.bind("<Return>", lambda _e: self.editor.find_next(True))
        self.find_entry.bind("<Shift-Return>", lambda _e: self.editor.find_next(False))
        self.find_entry.bind("<KeyRelease>", self._on_find_typed)
        tk.Button(self.find_bar, text="下一个", command=lambda: self.editor.find_next(True),
                  relief="flat", bd=0, bg="#ffffff", fg=THEME["bar_fg"],
                  highlightthickness=1, highlightbackground=THEME["line"],
                  padx=10, cursor="hand2").pack(side="left", pady=7)
        tk.Button(self.find_bar, text="×", command=self._toggle_find,
                  relief="flat", bd=0, bg="#eef2ff", fg=THEME["muted"],
                  padx=10, cursor="hand2").pack(side="left", padx=(6, 10), pady=7)

        self.editor.pack(fill="both", expand=True)

        self.status = tk.Label(self, text=self.editor.status_text(), anchor="w",
                               bg=THEME["bar_bg"], fg=THEME["muted"],
                               font=("Microsoft YaHei UI", 9), padx=12, pady=5)
        self.status.pack(fill="x", side="bottom")

        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _bind_shortcuts(self) -> None:
        self.bind("<Control-s>", lambda _e: self._save())
        self.bind("<Control-S>", lambda _e: self._save())
        self.bind("<Control-f>", lambda _e: self._toggle_find())
        self.bind("<Control-F>", lambda _e: self._toggle_find())
        self.bind("<Control-g>", lambda _e: self._ask_goto())
        self.bind("<Control-G>", lambda _e: self._ask_goto())
        self.bind("<Escape>", lambda _e: self._hide_find())
        self.bind("<F8>", lambda _e: self._jump_issue(True))
        self.bind("<Shift-F8>", lambda _e: self._jump_issue(False))
        self.editor.text.bind("<KeyRelease>", self._update_status, add="+")
        self.editor.text.bind("<ButtonRelease-1>", self._update_status, add="+")

    # ---------- 行为 ----------
    def _on_editor_status(self, message: str) -> None:
        self._update_status()

    def _update_status(self, _event=None) -> None:
        text = self.editor.status_text()
        if self.editor.issues:
            text += " · 可疑 %d 处" % len(self.editor.issues)
        self.status.configure(text=text)
        base = os.path.basename(self.path)
        self.title("%s%s · 编辑" % ("● " if self.editor.dirty else "", base))

    def _save(self) -> None:
        if self.editor.save():
            self._update_status()
            self.hint.configure(text="已保存到磁盘，正在重新分析…")
            self.after(400, self.refresh_markers)

    def _revert(self) -> None:
        self.editor.revert()
        self._update_status()

    def _jump_issue(self, forward: bool) -> None:
        self.editor.next_issue(forward)

    # ---------- 可疑标记 ----------
    def refresh_markers(self) -> None:
        """后台扫描当前文件，把结果标到行上；不阻塞编辑。"""
        try:
            if not self.winfo_exists():
                return
        except tk.TclError:
            return
        if self._scanning:
            return
        self._scanning = True
        if not self.editor.issues:
            self.hint.configure(text="正在分析可疑位置…")
        threading.Thread(target=self._scan_worker, daemon=True).start()

    def _scan_worker(self) -> None:
        findings = []
        try:
            from auditkit.config import Config
            from auditkit.scanner import Auditor, ScanOptions

            outcome = Auditor(ScanOptions(roots=[self.path], config=Config())).run()
            findings = list(outcome.result.findings)
        except Exception:  # noqa: BLE001
            findings = []
        self._scanning = False
        # 交给主线程处理：跨线程直接调 after 不可靠
        self._marker_queue.put(findings)

    def _poll_markers(self) -> None:
        try:
            while True:
                findings = self._marker_queue.get_nowait()
                self._apply_markers(findings)
        except queue.Empty:
            pass
        try:
            self.after(150, self._poll_markers)
        except Exception:  # noqa: BLE001
            pass

    def _apply_markers(self, findings) -> None:
        if not self.winfo_exists():
            return
        self.editor.apply_issues(findings)
        count = len(self.editor.issues)
        if count:
            self.hint.configure(text="已标出 %d 处可疑 · F8 跳到下一处" % count)
        else:
            self.hint.configure(text="本文件未发现可疑位置")
        self._update_status()

    def _rescan(self) -> None:
        if self.editor.dirty:
            if not messagebox.askyesno("尚未保存", "文件有未保存的修改，先保存再扫描？", parent=self):
                return
            if not self.editor.save():
                return
        try:
            from auditkit.config import Config
            from auditkit.scanner import Auditor, ScanOptions

            outcome = Auditor(ScanOptions(roots=[self.path], config=Config())).run()
            result = outcome.result
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("扫描失败", str(exc), parent=self)
            return

        lines = ["重新扫描 %s" % os.path.basename(self.path), ""]
        if not result.findings:
            lines.append("没有再发现问题 —— 这一条应该修好了。")
        else:
            counts = result.counts()
            summary = "，".join("%s %d" % (k, v) for k, v in
                               (("严重", counts["critical"]), ("高危", counts["high"]),
                                ("中危", counts["medium"]), ("低危", counts["low"])) if v)
            lines.append("仍有 %d 项：%s" % (len(result.findings), summary))
            lines.append("")
            for finding in result.findings[:10]:
                lines.append("  第 %d 行  [%s] %s" % (
                    finding.line, finding.severity.label, finding.title))
        text = "\n".join(lines)
        if self.on_rescanned:
            self.on_rescanned(text, result)
        # 重新标注行上的可疑位置
        self.editor.apply_issues(list(result.findings))
        self._update_status()
        messagebox.showinfo("重新扫描完成", text, parent=self)

    # ---------- 查找 ----------
    def _toggle_find(self) -> None:
        if self._find_visible:
            self._hide_find()
            return
        self._find_visible = True
        self.find_bar.pack(fill="x", before=self.editor)
        selection = self.editor.text.get("sel.first", "sel.last").strip()
        if selection and "\n" not in selection:
            self.find_entry.delete(0, "end")
            self.find_entry.insert(0, selection)
            self.editor.find(selection)
        self.find_entry.focus_set()

    def _hide_find(self) -> None:
        if not self._find_visible:
            return
        self._find_visible = False
        self.find_bar.pack_forget()
        self.editor.clear_find()
        self.editor.text.focus_set()

    def _on_find_typed(self, _event=None) -> None:
        needle = self.find_entry.get()
        if needle:
            self.editor.find(needle)

    def _ask_goto(self) -> None:
        from tkinter import simpledialog

        target = simpledialog.askinteger("跳转到行", "行号：", parent=self, minvalue=1)
        if target:
            self.editor.goto_line(target)

    # ---------- 关闭 ----------
    def _on_close(self) -> None:
        if self.editor.dirty:
            answer = messagebox.askyesnocancel(
                "还有未保存的修改", "关闭前保存修改吗？\n\n是 = 保存并关闭，否 = 丢弃修改",
                parent=self)
            if answer is None:
                return
            if answer:
                if not self.editor.save():
                    return
        self.destroy()
