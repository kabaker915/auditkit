"""Python 语义分析：AST 解析 + 函数级污点传播。

相比正则，AST 能回答两个关键问题：
  1) 这个参数是不是来自外部输入？（request.args / input() / sys.argv ...）
  2) SQL 到底是"拼接"还是"参数化"？（execute(f"...{x}") vs execute("...%s", (x,))）

只有第 1 问为真且进入危险 sink 时才报，因此误报率远低于纯正则。
"""
from __future__ import annotations

import ast
from typing import Iterable, List, Optional, Set

from .model import SEVERITY_RANK, Finding

# 外部输入源（前缀匹配）
SOURCE_PREFIXES = (
    "request.args", "request.form", "request.values", "request.json", "request.data",
    "request.GET", "request.POST", "request.COOKIES", "request.headers", "request.files",
    "request.query_params", "request.body", "request.params", "request.cookies",
    "flask.request", "sys.argv", "os.environ", "os.getenv", "environ.get",
)
SOURCE_EXACT = {
    "input", "raw_input", "request.get_json", "request.get_data", "getpass.getpass",
    "sys.stdin.read", "sys.stdin.readline",
}

SQL_METHODS = {"execute", "executemany", "executescript"}
SUBPROCESS_PREFIXES = ("subprocess.", "asyncio.create_subprocess")
CODE_EXEC = {"eval", "exec", "builtins.eval", "builtins.exec"}
DESERIALIZE = {
    "pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads",
    "marshal.loads", "dill.loads", "jsonpickle.decode", "shelve.open",
}
FILE_SINKS = {
    "open", "io.open", "codecs.open", "os.remove", "os.unlink", "os.rmdir",
    "shutil.rmtree", "shutil.copy", "shutil.copyfile", "shutil.move",
    "pathlib.Path", "send_file", "send_from_directory", "flask.send_file",
    "os.makedirs", "os.rename",
}
SSRF_PREFIXES = ("requests.", "httpx.", "aiohttp.", "urllib.request.", "urllib3.")
SSRF_EXACT = {"urlopen", "urllib.urlopen"}

SECRET_WORDS = (
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
    "access_key", "private_key", "secret_key", "db_pass", "auth_key",
)
PLACEHOLDER_HINT = (
    "xxx", "your_", "changeme", "placeholder", "example", "dummy", "test",
    "****", "redacted", "todo", "<", "${", "{{", "none", "null", "sample",
)

ROUTE_DECORATORS = ("route", "get", "post", "put", "delete", "patch", "api_route")


def dotted(node: ast.AST | None) -> str:
    """把 Name/Attribute/Call/Subscript 还原成 a.b.c 形式的字符串。"""
    if node is None:
        return ""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func)
    if isinstance(node, ast.Subscript):
        return dotted(node.value)
    return ""


def _is_source(name: str) -> bool:
    if not name:
        return False
    if name in SOURCE_EXACT:
        return True
    return any(name == p or name.startswith(p + ".") or name.startswith(p + "[")
               for p in SOURCE_PREFIXES)


def _walk_block(stmts: Iterable[ast.stmt]) -> Iterable[ast.stmt]:
    """按书写顺序遍历语句，但不进入嵌套函数/类（它们单独分析）。"""
    for s in stmts:
        yield s
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for field in ("body", "orelse", "finalbody"):
            child = getattr(s, field, None)
            if isinstance(child, list):
                yield from _walk_block(child)
        for h in getattr(s, "handlers", []) or []:
            yield from _walk_block(h.body)


def _target_names(node: ast.AST) -> Set[str]:
    names: Set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            names.add(n.id)
    return names


class PyAnalyzer:
    def __init__(self, text: str, relpath: str) -> None:
        self.text = text
        self.lines = text.splitlines()
        self.relpath = relpath
        self.tainted: Set[str] = set()
        self.findings: List[Finding] = []
        self._index: dict[tuple, int] = {}

    # ---------------- 污点判定 ----------------
    def is_tainted(self, node: ast.AST | None, depth: int = 0) -> bool:
        if node is None or depth > 12:
            return False
        if isinstance(node, ast.Name):
            return node.id in self.tainted
        if isinstance(node, ast.Attribute):
            return self.is_tainted(node.value, depth + 1) or _is_source(dotted(node))
        if isinstance(node, ast.Subscript):
            return self.is_tainted(node.value, depth + 1) or _is_source(dotted(node))
        if isinstance(node, ast.Call):
            if _is_source(dotted(node.func)):
                return True
            return any(self.is_tainted(a, depth + 1) for a in node.args) or any(
                self.is_tainted(k.value, depth + 1) for k in node.keywords if k.arg
            )
        if isinstance(node, ast.JoinedStr):
            return any(
                self.is_tainted(v.value, depth + 1)
                for v in node.values if isinstance(v, ast.FormattedValue)
            )
        if isinstance(node, ast.FormattedValue):
            return self.is_tainted(node.value, depth + 1)
        if isinstance(node, ast.BinOp):
            return self.is_tainted(node.left, depth + 1) or self.is_tainted(node.right, depth + 1)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self.is_tainted(e, depth + 1) for e in node.elts)
        if isinstance(node, ast.Dict):
            return any(self.is_tainted(v, depth + 1) for v in node.values if v is not None)
        if isinstance(node, ast.IfExp):
            return self.is_tainted(node.body, depth + 1) or self.is_tainted(node.orelse, depth + 1)
        if isinstance(node, ast.Starred):
            return self.is_tainted(node.value, depth + 1)
        if isinstance(node, ast.NamedExpr):
            return self.is_tainted(node.value, depth + 1)
        return False

    # ---------------- 结果记录 ----------------
    def add(self, rule_id: str, title: str, severity: str, node: ast.AST,
            message: str, fix: str = "", cwe: str = "", category: str = "",
            confidence: str = "high") -> None:
        line = getattr(node, "lineno", 0) or 0
        if not line:
            return
        snippet = self.lines[line - 1].strip()[:240] if 0 < line <= len(self.lines) else ""
        finding = Finding(
            rule_id=rule_id, title=title, severity=severity, file=self.relpath,
            line=line, column=getattr(node, "col_offset", 0) + 1,
            message=message, fix=fix, cwe=cwe, category=category,
            confidence=confidence, engine="ast", snippet=snippet,
        )
        key = (rule_id, line)
        if key in self._index:
            # 同位置重复命中时保留更严重的结论
            idx = self._index[key]
            if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(self.findings[idx].severity, 0):
                self.findings[idx] = finding
            return
        self._index[key] = len(self.findings)
        self.findings.append(finding)

    # ---------------- sink 检查 ----------------
    def check_call(self, call: ast.Call) -> None:
        d = dotted(call.func)
        args = call.args
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        arg0 = args[0] if args else None
        tainted_arg0 = self.is_tainted(arg0)
        any_tainted = any(self.is_tainted(a) for a in args)

        # --- SQL 注入 ---
        if isinstance(call.func, ast.Attribute) and call.func.attr in SQL_METHODS:
            if tainted_arg0:
                self.add("py.sqli", "SQL 语句拼接外部输入", "critical", call,
                         "SQL 由 f-string / % / + 拼接得到，外部输入可改变查询语义。",
                         "改用参数化查询：cur.execute('... WHERE id = %s', (user_id,))。",
                         "CWE-89", "SQL 注入")
            return

        # --- 命令注入 ---
        if d in {"os.system", "os.popen", "commands.getoutput", "subprocess.getoutput"}:
            if any_tainted:
                self.add("py.rce", "系统命令拼接外部输入", "critical", call,
                         "外部输入直接进入 shell 命令，可用 ; | && 执行任意命令。",
                         "改用 subprocess.run([...], shell=False)，并对参数做白名单校验。",
                         "CWE-78", "命令注入")
            return
        if d.startswith(SUBPROCESS_PREFIXES):
            shell = isinstance(kw.get("shell"), ast.Constant) and kw["shell"].value is True
            if shell and any_tainted:
                # 与正则规则共用 py.subprocess_shell，便于同位置去重
                self.add("py.subprocess_shell", "shell=True 且参数可控", "critical", call,
                         "命令以字符串形式交给 shell 解析，拼接处可注入任意命令。",
                         "去掉 shell=True，改为参数列表 form。",
                         "CWE-78", "命令注入")
            elif shell:
                self.add("py.subprocess_shell", "subprocess 启用 shell", "high", call,
                         "shell=True 会经系统 shell 解析命令串，只要有一处参数可控即被利用。",
                         "改为参数列表并移除 shell=True。",
                         "CWE-78", "命令注入", "high")
            elif args and tainted_arg0 and isinstance(arg0, ast.Constant):
                self.add("py.rce", "命令参数来自外部输入", "high", call,
                         "命令名/路径来自外部输入，可能执行任意程序。",
                         "使用固定可执行文件路径，参数走列表传递。",
                         "CWE-78", "命令注入", "medium")
            return

        # --- 代码执行 ---
        if d in CODE_EXEC:
            sev = "critical" if tainted_arg0 else "high"
            self.add("py.eval_exec", "动态代码执行", sev, call,
                     "eval/exec 会执行任意字符串代码，是 RCE 的直接入口。",
                     "移除 eval/exec，用字典映射或显式分支替代。",
                     "CWE-95", "代码注入")
            return

        # --- 反序列化 ---
        if d in DESERIALIZE:
            sev = "critical" if tainted_arg0 else "high"
            # 与正则规则共用 py.pickle，便于同位置去重
            rid = "py.pickle" if d.startswith(("pickle.", "_pickle.")) else "py.deserialize"
            self.add(rid, "不安全反序列化", sev, call,
                     "反序列化不可信数据可触发任意代码执行。",
                     "改用 JSON；确需 pickle 时先做 HMAC 签名校验。",
                     "CWE-502", "反序列化")
            return
        if d in {"yaml.load", "yaml.full_load", "yaml.unsafe_load"}:
            loader = kw.get("Loader")
            safe = loader is not None and dotted(loader) in {"yaml.SafeLoader", "SafeLoader"}
            if not safe:
                sev = "critical" if tainted_arg0 else "high"
                self.add("py.yaml_load", "yaml.load 未使用 SafeLoader", sev, call,
                         "PyYAML 的默认 Loader 能构造 Python 对象，可导致 RCE。",
                         "改用 yaml.safe_load() 或 Loader=yaml.SafeLoader。",
                         "CWE-502", "反序列化")
            return

        # --- 文件操作 / 路径穿越 ---
        if d in FILE_SINKS:
            if tainted_arg0:
                self.add("py.path_traversal", "文件路径来自外部输入", "high", call,
                         "路径由外部输入拼接，可用 ../ 读取或写入任意文件。",
                         "先用 os.path.basename() 取文件名，再与固定根目录拼合并校验前缀。",
                         "CWE-22", "路径穿越", "medium")
            return

        # --- SSRF / TLS ---
        if d.startswith(SSRF_PREFIXES) or d in SSRF_EXACT:
            if tainted_arg0:
                self.add("py.ssrf", "请求地址来自外部输入", "high", call,
                         "URL 可控会导致服务端请求伪造，可探测内网或云元数据接口。",
                         "对目标域名做白名单校验，禁止访问内网网段与 169.254.169.254。",
                         "CWE-918", "SSRF", "medium")
            if isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False:
                self.add("py.verify_false", "关闭 HTTPS 证书校验", "medium", call,
                         "关闭校验后通信可被中间人解密。",
                         "移除 verify=False，或配置 ca_bundle。",
                         "CWE-295", "传输安全", "high")
            return

        # --- 模板注入 ---
        if d in {"render_template_string", "flask.render_template_string"}:
            if tainted_arg0:
                self.add("py.render_template_string", "模板字符串拼接外部输入（SSTI）",
                         "critical", call,
                         "外部输入进入模板源码，可通过 {{ config }} 等语法读取配置甚至 RCE。",
                         "使用固定模板文件，变量以关键字参数传入。",
                         "CWE-1336", "模板注入")
            return
        if d in {"Markup", "markupsafe.Markup", "flask.Markup"}:
            if tainted_arg0:
                self.add("py.xss_markup", "Markup 标记外部输入为安全", "high", call,
                         "Markup 会跳过 Jinja 自动转义，外部输入可直接注入脚本。",
                         "改用 markupsafe.escape() 或移除 Markup 包装。",
                         "CWE-79", "跨站脚本")
            return

        # --- 弱哈希 ---
        if d in {"hashlib.md5", "hashlib.sha1"}:
            self.add("py.weak_hash", "使用弱哈希算法", "medium", call,
                     "MD5/SHA1 已可构造碰撞，不适用于口令与签名。",
                     "口令使用 bcrypt / argon2-cffi，摘要使用 sha256。",
                     "CWE-328", "加密缺陷", "high")
            return
        if d == "hashlib.new" and args and isinstance(args[0], ast.Constant):
            if str(args[0].value).lower() in {"md5", "sha1"}:
                self.add("py.weak_hash", "使用弱哈希算法", "medium", call,
                         "MD5/SHA1 已可构造碰撞。",
                         "改用 sha256 及以上。", "CWE-328", "加密缺陷", "high")
            return

        # --- 调试开关 ---
        if isinstance(call.func, ast.Attribute) and call.func.attr == "run":
            dbg = kw.get("debug")
            if isinstance(dbg, ast.Constant) and dbg.value is True:
                self.add("py.debug_true", "启动参数 debug=True", "medium", call,
                         "调试模式会暴露交互式调试器（Werkzeug 控制台），可被直接利用执行命令。",
                         "生产环境 debug=False，用环境变量控制。",
                         "CWE-489", "配置缺陷", "high")

    # ---------------- 语句级处理 ----------------
    def visit_stmt(self, s: ast.stmt) -> None:
        # 变量赋值 -> 传播污点
        if isinstance(s, ast.Assign):
            t = self.is_tainted(s.value)
            for tgt in s.targets:
                if t:
                    self.tainted |= _target_names(tgt)
                else:
                    # 重新赋值为安全值，清除污点
                    self.tainted -= _target_names(tgt)
        elif isinstance(s, (ast.AnnAssign, ast.AugAssign)):
            target, value = s.target, s.value
            if value is not None and self.is_tainted(value):
                self.tainted |= _target_names(target)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            if self.is_tainted(s.iter):
                self.tainted |= _target_names(s.target)
        elif isinstance(s, ast.With):
            for item in s.items:
                if item.optional_vars is not None and self.is_tainted(item.context_expr):
                    self.tainted |= _target_names(item.optional_vars)

        # 硬编码凭据
        if isinstance(s, (ast.Assign, ast.AnnAssign)):
            self._check_hardcoded_secret(s)

        # 权限断言
        if isinstance(s, ast.Assert):
            try:
                src = ast.unparse(s.test).lower()
            except Exception:
                src = ""
            if any(k in src for k in ("is_admin", "is_authenticated", "permission",
                                      "authorized", "role", "is_staff")):
                self.add("py.assert_auth", "使用 assert 做权限校验", "medium", s,
                         "assert 在 python -O 启动时会被整体剔除，等于权限校验失效。",
                         "改为 if not user.is_admin: abort(403)。",
                         "CWE-617", "认证缺陷", "medium")

        # 调用检查（嵌套函数/类单独分析，避免用空污点集提前扫描函数体）
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in getattr(s, "decorator_list", []) or []:
                for node in ast.walk(dec):
                    if isinstance(node, ast.Call):
                        self.check_call(node)
        else:
            for node in ast.walk(s):
                if isinstance(node, ast.Call):
                    self.check_call(node)

    def _check_hardcoded_secret(self, s: ast.AST) -> None:
        value = getattr(s, "value", None)
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            return
        raw = value.value.strip()
        if len(raw) < 6 or any(p in raw.lower() for p in PLACEHOLDER_HINT):
            return
        targets = s.targets if isinstance(s, ast.Assign) else [s.target]
        for tgt in targets:
            name = ""
            if isinstance(tgt, ast.Name):
                name = tgt.id
            elif isinstance(tgt, ast.Attribute):
                name = tgt.attr
            elif isinstance(tgt, ast.Subscript) and isinstance(tgt.slice, ast.Constant):
                # 形如 app.config["SECRET_KEY"] = "..."
                name = str(tgt.slice.value)
            low = name.lower()
            if any(w in low for w in SECRET_WORDS):
                self.add("secret.assign", "敏感字段硬编码", "high", s,
                         f"变量 {name} 被直接赋值为字符串常量，凭据随代码一起进入仓库。",
                         "改为从环境变量读取：os.environ.get('...')，并加入 .gitignore。",
                         "CWE-798", "凭据泄露", "high")
                return

    # ---------------- 作用域 ----------------
    def analyze_scope(self, stmts: List[ast.stmt], params: Optional[List[str]] = None) -> None:
        saved = self.tainted
        self.tainted = set(params or [])
        for s in _walk_block(stmts):
            self.visit_stmt(s)
        self.tainted = saved

    def run(self) -> List[Finding]:
        try:
            tree = ast.parse(self.text)
        except (SyntaxError, ValueError):
            return []

        self.analyze_scope(tree.body)

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                params: List[str] = []
                if self._has_route_decorator(node):
                    params = [a.arg for a in node.args.args
                              if a.arg not in ("self", "cls") and a.arg not in self._defaults(node)]
                self.analyze_scope(node.body, params)
        return self.findings

    @staticmethod
    def _defaults(node: ast.AST) -> Set[str]:
        args = getattr(node, "args", None)
        names: Set[str] = set()
        if args is None:
            return names
        positional = list(args.args or [])
        for arg, _ in zip(positional[len(positional) - len(args.defaults or []):], args.defaults or []):
            names.add(arg.arg)
        for arg in (args.kwonlyargs or []):
            names.add(arg.arg)
        return names

    @staticmethod
    def _has_route_decorator(node: ast.AST) -> bool:
        for dec in getattr(node, "decorator_list", []) or []:
            name = dotted(dec)
            if name.rsplit(".", 1)[-1] in ROUTE_DECORATORS:
                return True
        return False


def analyze_python(text: str, relpath: str) -> List[Finding]:
    return PyAnalyzer(text, relpath).run()
