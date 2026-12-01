"""Python 污点分析：从外部输入(source)追踪到危险汇聚点(sink)。

与正则规则的区别：正则只能看到"这里有个 os.system"，
污点分析能回答"这个 os.system 的参数是不是真的来自 request.args"。

实现范围：
  1. 函数内传播：赋值、f-string、拼接、format、join、容器、下标
  2. 净化识别：int()/escape()/shlex.quote() 之后不再判定为污点
  3. 跨函数单层：被调函数的参数是否流向 sink（函数摘要）
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field

from ..models import Finding, Severity

# ==================== 污染源 ====================
SOURCE_NAMES = {
    # Flask
    "request.args", "request.args.get", "request.args.getlist",
    "request.form", "request.form.get", "request.form.getlist",
    "request.values", "request.values.get",
    "request.json", "request.json.get", "request.get_json",
    "request.data", "request.get_data", "request.stream",
    "request.files", "request.files.get",
    "request.headers", "request.headers.get",
    "request.cookies", "request.cookies.get",
    "request.full_path", "request.query_string", "request.url",
    # Django / DRF
    "request.GET", "request.GET.get", "request.POST", "request.POST.get",
    "request.body", "request.query_params", "request.query_params.get",
    "request.data", "request.data.get", "request.META", "request.META.get",
    # 内置与网络
    "input", "raw_input", "sys.argv", "os.environ.get", "os.getenv",
    "socket.recv", "flask.request",
}

# 净化函数：返回安全值，切断污点链
SANITIZERS = {
    "int", "float", "bool", "len", "complex",
    "html.escape", "markupsafe.escape", "escape", "bleach.clean",
    "shlex.quote", "pipes.quote", "re.escape",
    "werkzeug.utils.secure_filename", "secure_filename",
    "urllib.parse.quote", "urllib.parse.quote_plus", "quote",
    "os.path.basename", "basename",
    "hashlib.md5", "hashlib.sha256", "uuid.uuid4",
}

# 不传播污点的内置函数（返回值与输入内容无关）
NON_PROPAGATING = {
    "len", "type", "isinstance", "issubclass", "id", "hash", "bool",
    "print", "logging.info", "logging.debug", "logging.warning",
    "open", "range", "enumerate", "zip", "sorted", "list", "dict", "set",
}


@dataclass(frozen=True)
class Sink:
    index: int | None      # 危险参数位置，None 表示任意位置
    code: str              # 规则编号后缀
    severity: str
    cwe: str
    label: str             # 中文漏洞类型
    remediation: str


SINKS: dict[str, Sink] = {
    # 代码执行
    "eval": Sink(0, "CODE", "critical", "CWE-95", "代码执行",
                 "改用 ast.literal_eval 或字典分派，禁止把外部输入交给 eval/exec。"),
    "exec": Sink(0, "CODE", "critical", "CWE-95", "代码执行",
                 "改用 ast.literal_eval 或字典分派，禁止把外部输入交给 eval/exec。"),
    "compile": Sink(0, "CODE", "high", "CWE-95", "代码执行",
                    "不要编译外部输入；确需动态逻辑请用受限表达式引擎。"),
    "__import__": Sink(0, "CODE", "high", "CWE-470", "任意模块导入",
                       "模块名必须来自固定白名单，不能由请求参数决定。"),
    # 命令注入
    "os.system": Sink(0, "CMD", "critical", "CWE-78", "命令注入",
                      "改用 subprocess.run([...], shell=False)，参数做白名单校验。"),
    "os.popen": Sink(0, "CMD", "critical", "CWE-78", "命令注入",
                     "改用 subprocess.run 的列表形式，避免 shell 解析。"),
    "os.execv": Sink(1, "CMD", "critical", "CWE-78", "命令注入",
                     "可执行文件与参数都必须来自白名单。"),
    "subprocess.run": Sink(0, "CMD", "critical", "CWE-78", "命令注入",
                           "去掉 shell=True，命令与参数用列表分开传递。"),
    "subprocess.call": Sink(0, "CMD", "critical", "CWE-78", "命令注入",
                            "去掉 shell=True，命令与参数用列表分开传递。"),
    "subprocess.Popen": Sink(0, "CMD", "critical", "CWE-78", "命令注入",
                             "去掉 shell=True，命令与参数用列表分开传递。"),
    "subprocess.check_output": Sink(0, "CMD", "critical", "CWE-78", "命令注入",
                                    "去掉 shell=True，命令与参数用列表分开传递。"),
    "commands.getoutput": Sink(0, "CMD", "critical", "CWE-78", "命令注入",
                               "改用 subprocess 并避免 shell。"),
    # SQL
    "execute": Sink(0, "SQL", "critical", "CWE-89", "SQL 注入",
                    "使用参数化查询，把值作为 params 传入而不是拼进语句。"),
    "executemany": Sink(0, "SQL", "critical", "CWE-89", "SQL 注入",
                        "使用参数化查询，把值作为 params 传入而不是拼进语句。"),
    "executescript": Sink(0, "SQL", "critical", "CWE-89", "SQL 注入",
                          "禁止把外部输入拼进 SQL 脚本。"),
    # 反序列化
    "pickle.loads": Sink(0, "DESER", "critical", "CWE-502", "反序列化",
                         "改用 JSON；必须用 pickle 时校验 HMAC 签名。"),
    "pickle.load": Sink(0, "DESER", "critical", "CWE-502", "反序列化",
                        "改用 JSON；必须用 pickle 时校验 HMAC 签名。"),
    "yaml.load": Sink(0, "DESER", "high", "CWE-502", "反序列化",
                      "改用 yaml.safe_load()。"),
    "marshal.loads": Sink(0, "DESER", "high", "CWE-502", "反序列化",
                          "marshal 不校验数据来源，禁止处理外部输入。"),
    "jsonpickle.decode": Sink(0, "DESER", "high", "CWE-502", "反序列化",
                              "jsonpickle 会还原任意对象，改用标准 json。"),
    # 文件与路径
    "open": Sink(0, "PATH", "high", "CWE-22", "路径穿越",
                 "用 os.path.basename 取文件名，并校验 realpath 在允许目录内。"),
    "os.remove": Sink(0, "PATH", "high", "CWE-22", "任意文件删除",
                      "文件路径不能由请求参数决定，需映射为服务端固定路径。"),
    "os.unlink": Sink(0, "PATH", "high", "CWE-22", "任意文件删除",
                      "文件路径不能由请求参数决定，需映射为服务端固定路径。"),
    "shutil.rmtree": Sink(0, "PATH", "critical", "CWE-22", "任意目录删除",
                          "目录必须来自服务端配置，且校验前缀。"),
    "send_file": Sink(0, "PATH", "high", "CWE-22", "任意文件读取",
                      "使用固定目录 + basename，拒绝含 .. 的路径。"),
    "os.path.join": Sink(1, "PATH", "medium", "CWE-22", "路径穿越",
                         "join 前用 basename 处理用户段，或校验最终路径前缀。"),
    # SSRF
    "requests.get": Sink(0, "SSRF", "high", "CWE-918", "SSRF",
                         "目标域名白名单，拒绝内网与元数据地址。"),
    "requests.post": Sink(0, "SSRF", "high", "CWE-918", "SSRF",
                          "目标域名白名单，拒绝内网与元数据地址。"),
    "requests.put": Sink(0, "SSRF", "high", "CWE-918", "SSRF",
                         "目标域名白名单，拒绝内网与元数据地址。"),
    "requests.request": Sink(1, "SSRF", "high", "CWE-918", "SSRF",
                             "目标域名白名单，拒绝内网与元数据地址。"),
    "urllib.request.urlopen": Sink(0, "SSRF", "high", "CWE-918", "SSRF",
                                   "目标域名白名单，拒绝内网与元数据地址。"),
    "httpx.get": Sink(0, "SSRF", "high", "CWE-918", "SSRF",
                      "目标域名白名单，拒绝内网与元数据地址。"),
    # 模板注入
    "render_template_string": Sink(0, "SSTI", "critical", "CWE-1336", "模板注入",
                                   "模板必须来自固定文件，用户输入只作为变量传入。"),
    "Template": Sink(0, "SSTI", "high", "CWE-1336", "模板注入",
                     "模板必须来自固定文件，用户输入只作为变量传入。"),
    # 跳转
    "redirect": Sink(0, "REDIR", "medium", "CWE-601", "开放重定向",
                     "只允许白名单路径跳转，校验目标以本站开头。"),
    "HttpResponseRedirect": Sink(0, "REDIR", "medium", "CWE-601", "开放重定向",
                                 "只允许白名单路径跳转，校验目标以本站开头。"),
    # 日志注入 / 敏感输出
    "logging.info": Sink(0, "LOG", "low", "CWE-532", "敏感信息落日志",
                         "输出前脱敏，或记录标识而非凭证本身。"),
}

_SINK_SUFFIX = ("execute", "executemany", "executescript")


@dataclass
class TaintHit:
    sink: str
    line: int
    label: str
    origin: str


@dataclass
class FunctionSummary:
    name: str
    params: list[str]
    deps: dict[int, tuple[str, str]] = field(default_factory=dict)  # idx -> (sink, label)


def _dotted(node: ast.AST) -> str:
    """把 request.args.get 这类调用链还原成点号字符串。"""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return "%s.%s" % (base, node.attr) if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    if isinstance(node, ast.Subscript):
        return _dotted(node.value)
    return ""


def _tail_matches(name: str, table: dict) -> str | None:
    if name in table:
        return name
    for key in table:
        if name.endswith("." + key):
            return key
    return None


class _Flow(ast.NodeVisitor):
    """单个函数作用域内的污点传播。"""

    def __init__(self, summaries: dict[str, FunctionSummary], file_label: str = ""):
        self.env: dict[str, str] = {}
        self.hits: list[TaintHit] = []
        self.summaries = summaries
        self.file_label = file_label
        self._seen_lines: set[tuple[str, int]] = set()

    # ---------- 表达式求值 ----------
    def eval_node(self, node: ast.AST | None) -> str | None:
        """返回污点来源描述；None 表示干净。"""
        if node is None:
            return None

        if isinstance(node, ast.Name):
            return self.env.get(node.id)

        if isinstance(node, ast.Constant):
            return None

        if isinstance(node, ast.JoinedStr):
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    origin = self.eval_node(value.value)
                    if origin:
                        return origin
            return None

        if isinstance(node, ast.BinOp):
            return self.eval_node(node.left) or self.eval_node(node.right)

        if isinstance(node, ast.BoolOp):
            for value in node.values:
                origin = self.eval_node(value)
                if origin:
                    return origin
            return None

        if isinstance(node, ast.IfExp):
            return self.eval_node(node.body) or self.eval_node(node.orelse)

        if isinstance(node, ast.Await):
            return self.eval_node(node.value)

        if isinstance(node, ast.Subscript):
            name = _dotted(node.value)
            if name in SOURCE_NAMES:
                return "外部输入(%s)" % name
            return self.eval_node(node.value)

        if isinstance(node, ast.Attribute):
            name = _dotted(node)
            if name in SOURCE_NAMES:
                return "外部输入(%s)" % name
            return None

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for item in node.elts:
                origin = self.eval_node(item)
                if origin:
                    return origin
            return None

        if isinstance(node, ast.Dict):
            for value in node.values:
                origin = self.eval_node(value)
                if origin:
                    return origin
            return None

        if isinstance(node, ast.Call):
            return self.eval_call(node, report=False)

        return None

    def eval_call(self, node: ast.Call, report: bool = True, line: int | None = None) -> str | None:
        name = _dotted(node.func)
        lineno = line or getattr(node, "lineno", 0)

        # 1) 净化函数：直接切断
        if _tail_matches(name, {k: 1 for k in SANITIZERS}):
            return None

        # 2) 污染源
        if name in SOURCE_NAMES:
            return "外部输入(%s)" % name

        # 3) 调用另一个已摘要函数：把实参污点映射到它内部的 sink
        if name in self.summaries and report:
            summary = self.summaries[name]
            for idx, (sink_name, label) in summary.deps.items():
                arg = self._arg_at(node, idx)
                origin = self.eval_node(arg)
                if origin:
                    self._record(sink_name, label, lineno, "%s → %s()" % (origin, name),
                                 extra="跨函数传递")
                    break

        # 4) 危险的格式化调用：str.format / join / % 
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("format", "join", "replace"):
            receiver = self.eval_node(node.func.value)
            args_taint = None
            for arg in node.args:
                args_taint = args_taint or self.eval_node(arg)
            origin = receiver or args_taint
            if origin and report:
                # 这些调用本身不是 sink，但会把污点带给接收者，由上层 sink 判断
                pass
            return origin

        # 5) 普通函数：参数有污点则返回值带污点（保守传播）
        if name in NON_PROPAGATING:
            return None
        for arg in node.args:
            origin = self.eval_node(arg)
            if origin:
                return origin
        for keyword in node.keywords:
            origin = self.eval_node(keyword.value)
            if origin:
                return origin
        return None

    @staticmethod
    def _arg_at(node: ast.Call, index: int) -> ast.AST | None:
        if index < len(node.args):
            return node.args[index]
        return None

    # ---------- 语句处理 ----------
    def bind(self, target: ast.AST, origin: str | None) -> None:
        if isinstance(target, ast.Name):
            if origin:
                self.env[target.id] = origin
            else:
                self.env.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self.bind(element, origin)
        elif isinstance(target, ast.Subscript):
            # d[k] = tainted，容器整体视为被污染
            name = _dotted(target.value)
            if name and origin:
                self.env[name] = origin
        elif isinstance(target, ast.Attribute):
            name = _dotted(target)
            if name and origin:
                self.env[name] = origin

    def visit_Assign(self, node: ast.Assign) -> None:
        self.generic_visit(node)
        origin = self.eval_node(node.value)
        for target in node.targets:
            self.bind(target, origin)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.generic_visit(node)
        if node.value is not None:
            self.bind(node.target, self.eval_node(node.value))

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.generic_visit(node)
        origin = self.eval_node(node.value) or self.eval_node(node.target)
        self.bind(node.target, origin)

    def visit_For(self, node: ast.For) -> None:
        origin = self.eval_node(node.iter)
        self.bind(node.target, origin)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted(node.func)
        key = _tail_matches(name, SINKS)
        if key:
            sink = SINKS[key]
            arguments = node.args
            targets = arguments if sink.index is None else (
                [arguments[sink.index]] if sink.index < len(arguments) else []
            )
            # 关键字参数同样可能承载污点
            for keyword in node.keywords:
                targets = list(targets) + [keyword.value]
            for arg in targets:
                origin = self.eval_node(arg)
                if origin:
                    self._record(key, sink.label, getattr(node, "lineno", 0),
                                 "%s → %s(...)" % (origin, name))
                    break
        elif name in self.summaries:
            # 跨函数：实参污点流入被调函数的危险参数
            summary = self.summaries[name]
            for idx, (sink_name, label) in summary.deps.items():
                arg = self._arg_at(node, idx)
                origin = self.eval_node(arg)
                if origin:
                    self._record(sink_name, label, getattr(node, "lineno", 0),
                                 "%s → %s()" % (origin, name), extra="跨函数传递")
                    break
        self.generic_visit(node)

    def _record(self, sink: str, label: str, line: int, origin: str, extra: str = "") -> None:
        dedupe = (sink, line)
        if dedupe in self._seen_lines:
            return
        self._seen_lines.add(dedupe)
        self.hits.append(TaintHit(sink=sink, line=line, label=label,
                                  origin=origin if not extra else "%s（%s）" % (origin, extra)))


def _iter_function_nodes(tree: ast.AST) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _summarize(
    functions: list[ast.FunctionDef | ast.AsyncFunctionDef],
    rounds: int = 3,
) -> dict[str, FunctionSummary]:
    """为每个函数生成摘要：哪个参数会流向哪个 sink。

    迭代多轮：第一轮只能发现"函数内直接到 sink"，后续轮次借助已有摘要
    继续向上传递，从而覆盖 A -> B -> sink 这类调用链。
    """
    summaries: dict[str, FunctionSummary] = {}
    for _ in range(rounds):
        changed = False
        for func in functions:
            params = [a.arg for a in func.args.args]
            if not params:
                continue
            flow = _Flow(summaries=summaries)
            for idx, name in enumerate(params):
                flow.env[name] = "参数:%d" % idx
            for stmt in func.body:
                flow.visit(stmt)
            if not flow.hits:
                continue
            deps: dict[int, tuple[str, str]] = {}
            for hit in flow.hits:
                for idx, _name in enumerate(params):
                    if "参数:%d" % idx in hit.origin:
                        deps.setdefault(idx, (hit.sink, hit.label))
            if not deps:
                continue
            previous = summaries.get(func.name)
            if previous is None or previous.deps != deps:
                summaries[func.name] = FunctionSummary(func.name, params, deps)
                changed = True
        if not changed:
            break
    return summaries


def analyze_python(
    text: str,
    rel_path: str,
    *,
    max_findings: int = 80,
) -> list[Finding]:
    """分析单个 Python 文件，返回污点类发现。"""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []

    functions = _iter_function_nodes(tree)
    summaries = _summarize(functions)
    lines = text.splitlines()

    hits: list[tuple[TaintHit, ast.FunctionDef | ast.AsyncFunctionDef | None]] = []

    # 模块级代码
    module_flow = _Flow(summaries=summaries)
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        module_flow.visit(stmt)
    for hit in module_flow.hits:
        hits.append((hit, None))

    # 各函数内部
    for func in functions:
        flow = _Flow(summaries=summaries)
        for stmt in func.body:
            flow.visit(stmt)
        for hit in flow.hits:
            hits.append((hit, func))

    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for hit, func in hits:
        sink = SINKS.get(hit.sink)
        if sink is None:
            continue
        rule_id = "TAINT-%s-001" % sink.code
        dedupe = (rule_id, hit.line)
        if dedupe in seen:
            continue
        seen.add(dedupe)
        snippet = _snippet(lines, hit.line)
        scope = ("函数 %s()" % func.name) if func else "模块顶层"
        findings.append(
            Finding(
                rule_id=rule_id,
                title="%s：外部输入直达危险操作" % sink.label,
                severity=Severity.parse(sink.severity),
                path=rel_path,
                line=hit.line,
                message="数据流：%s，在 %s 中未经过滤即进入 %s。" % (hit.origin, scope, hit.sink),
                cwe=sink.cwe,
                owasp="A03:2021 注入",
                category="taint",
                confidence=0.9,
                snippet=snippet,
                remediation=sink.remediation,
                language="python",
                extra={"sink": hit.sink, "origin": hit.origin, "scope": scope},
            )
        )
        if len(findings) >= max_findings:
            break

    findings.sort(key=lambda f: f.line)
    return findings


def _snippet(lines: list[str], line_no: int, radius: int = 2) -> str:
    if not lines or line_no <= 0:
        return ""
    start = max(0, line_no - 1 - radius)
    end = min(len(lines), line_no + radius)
    out = []
    for idx in range(start, end):
        marker = ">>" if idx == line_no - 1 else "  "
        out.append("%s %4d | %s" % (marker, idx + 1, lines[idx].rstrip()))
    return "\n".join(out)
