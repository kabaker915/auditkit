"""基于模式的多语言规则库（Python 走 AST 分析，这里覆盖其余语言与通用配置）。

设计原则：
1) 宁可少报，不可乱报 —— 每条规则都带排除条件，避免演示时被误报打脸；
2) 每条告警都能落到具体行，并给出可执行的修复建议；
3) 支持 `nosec` / `audit:ignore` 行内抑制。
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Sequence

from .model import Finding

CODE_LANGS = ("php", "javascript", "java", "go", "python", "ruby", "shell")
ALL_LANGS = CODE_LANGS + ("conf", "yaml", "json", "sql", "html", "xml", "docker", "key")

COMMENT_PREFIX = {
    "python": ("#",),
    "shell": ("#",),
    "yaml": ("#",),
    "conf": ("#", ";", "//"),
    "ruby": ("#",),
    "php": ("#", "//", "/*", "*"),
    "javascript": ("//", "/*", "*"),
    "java": ("//", "/*", "*"),
    "go": ("//", "/*", "*"),
    "sql": ("--",),
    "docker": ("#",),
    "html": ("<!--",),
}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    cwe: str
    langs: Sequence[str]
    pattern: str
    message: str
    fix: str
    confidence: str = "medium"
    skip_comment: bool = True
    skip_if: str = ""
    # 匹配点落在字符串字面量内部时跳过（避免命中提示文案/文档里的示例代码）
    skip_in_string: bool = True


RULES: List[Rule] = [
    # ---------------- 凭据泄露 ----------------
    Rule(
        "secret.aws_key", "AWS Access Key 泄露", "critical", "凭据泄露", "CWE-798", ALL_LANGS,
        r"\bAKIA[0-9A-Z]{16}\b",
        "代码中出现 AWS Access Key ID，可直接用于访问云资源。",
        "立即在 IAM 控制台吊销该密钥，改用环境变量或密钥管理服务注入。",
        "high", skip_comment=False, skip_in_string=False,
    ),
    Rule(
        "secret.private_key", "私钥文件内容泄露", "critical", "凭据泄露", "CWE-798", ALL_LANGS,
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
        "源码中包含私钥内容，任何拿到代码的人都能冒用该身份。",
        "从仓库历史中彻底移除并轮换密钥，私钥只应存在于服务器密钥库。",
        "high", skip_comment=False, skip_in_string=False,
    ),
    Rule(
        "secret.jwt", "JWT Token 硬编码", "high", "凭据泄露", "CWE-798", ALL_LANGS,
        r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}",
        "代码中硬编码了 JWT，可能被用于越权访问。",
        "移除该 Token，检查是否已泄露到日志/前端，重新签发。",
        "high", skip_comment=False, skip_in_string=False,
    ),
    Rule(
        "secret.assign", "凭据/密钥硬编码", "high", "凭据泄露", "CWE-798", CODE_LANGS + ("conf", "yaml", "json"),
        r"(?i)([A-Za-z0-9_]*(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|"
        r"private[_-]?key|auth[_-]?token|access[_-]?token|secret[_-]?key)[A-Za-z0-9_]*)\s*[:=]\s*"
        r"(['\"])(?P<v>[^'\"\n]{6,})\2",
        "敏感字段被直接赋值为字符串常量，等于把口令写进了代码仓库。",
        "改为从环境变量或配置中心读取，例如 os.environ['DB_PASS'] / process.env.DB_PASS。",
        "medium",
        skip_if=r"(?i)(os\.environ|os\.getenv|process\.env|getenv\(|System\.getenv|\$\{|<[^>]*>|"
                r"x{4,}|\*{4,}|your[_-]|changeme|placeholder|example|dummy|redacted|"
                r"null|none|true|false|input\(|#\{)",
        skip_in_string=False,
    ),
    Rule(
        "secret.url_credentials", "连接串内嵌明文口令", "high", "凭据泄露", "CWE-798", ALL_LANGS,
        r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]{1,32}:[^/\s@]{3,}@",
        "数据库/中间件连接串里直接写了用户名与口令，随代码一起扩散。",
        "连接串改为从环境变量注入，口令交给密钥管理服务托管。",
        "medium",
        skip_if=r"(?i)(example|localhost|127\.0\.0\.1|\$\{|\{\{|<[^>]*>)",
        skip_in_string=False,
    ),
    Rule(
        "conf.env_secret", ".env 中明文保存密钥", "high", "凭据泄露", "CWE-798", ("conf",),
        r"(?i)^[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_KEY)[A-Z0-9_]*\s*=\s*[^\s#]{6,}\s*$",
        "环境变量文件中出现明文密钥，一旦该文件被提交或被读取即造成泄露。",
        "确认 .env 已加入 .gitignore；生产环境改用部署平台的密钥注入。",
        "high",
        skip_if=r"(\$\{|\{\{|<[A-Z_]+>|x{4,}|\*{3,})",
        skip_in_string=False,
    ),


    # ---------------- JavaScript / TypeScript ----------------
    Rule(
        "js.eval", "动态代码执行 eval()", "high", "代码注入", "CWE-95", ("javascript",),
        r"(?<![\w.$])eval\s*\(",
        "eval 会把字符串当代码执行，一旦参数可被外部影响即为远程代码执行。",
        "改用 JSON.parse / 显式分支处理，禁止把外部输入交给 eval。",
        "high",
    ),
    Rule(
        "js.new_function", "动态函数构造 new Function()", "medium", "代码注入", "CWE-95", ("javascript",),
        r"new\s+Function\s*\(",
        "new Function 与 eval 等价，同样可执行任意字符串代码。",
        "改为预定义函数或映射表，不要动态拼接函数体。",
    ),
    Rule(
        "js.innerhtml", "innerHTML 拼接导致 XSS", "high", "跨站脚本", "CWE-79", ("javascript",),
        r"\.innerHTML[ \t]*=[ \t]*[^;\n]*(?:\$\{|\+\s*[A-Za-z_$])",
        "把变量或模板字符串直接写入 innerHTML，浏览器会解析其中的 HTML/脚本。",
        "改用 textContent，或先用 DOMPurify.sanitize() 过滤后再插入。",
        "medium",
        skip_if=r"(?:esc|escapeHtml|escapeHTML|sanitize|DOMPurify|textContent)\s*\(",
    ),
    Rule(
        "js.outerhtml", "outerHTML 拼接导致 XSS", "medium", "跨站脚本", "CWE-79", ("javascript",),
        r"\.outerHTML[ \t]*=[ \t]*[^;\n]*(?:\$\{|\+\s*[A-Za-z_$])",
        "outerHTML 赋值会重新解析 HTML，拼接变量时可注入脚本。",
        "使用 DOM API 构建节点，或对内容做白名单过滤。",
        "medium",
    ),
    Rule(
        "js.document_write", "document.write 输出未净化内容", "medium", "跨站脚本", "CWE-79", ("javascript",),
        r"document\.write(?:ln)?\s*\(",
        "document.write 会解析传入的 HTML，常被用作 XSS 的落地方式。",
        "改用 textContent 或模板渲染，并对外部数据转义。",
    ),
    Rule(
        "js.cmd_exec", "child_process 命令拼接", "critical", "命令注入", "CWE-78", ("javascript",),
        r"(?:exec|execSync|spawnSync)\s*\(\s*(?:`[^`]*\$\{|[^)\n]*\+\s*[A-Za-z_$])",
        "拼接字符串后交给 shell 执行，攻击者可用 ; | && 注入任意命令。",
        "改用 execFile/spawn 并传参数数组，或对参数做严格白名单校验。",
        "medium",
    ),
    Rule(
        "js.sql_concat", "SQL 语句字符串拼接", "high", "SQL 注入", "CWE-89", ("javascript",),
        r"(?:query|execute|raw)\s*\(\s*[`'\"][^`'\"]*[`'\"]\s*\+",
        "SQL 语句通过 + 拼接变量，是典型的注入入口。",
        "改用参数化查询：db.query('... WHERE id = ?', [id])。",
        "high",
    ),
    Rule(
        "js.postmessage_wildcard", "postMessage 使用通配目标源", "medium", "配置缺陷", "CWE-346", ("javascript",),
        r"postMessage\s*\(\s*[^,)]+,\s*['\"]\*['\"]",
        "targetOrigin 为 * 时，任何窗口都能读取消息内容。",
        "把第二个参数改为明确的源，如 'https://your.site'。",
        "high",
    ),
    Rule(
        "js.storage_token", "Token 存入 localStorage", "low", "凭据管理", "CWE-522", ("javascript",),
        r"localStorage\.setItem\s*\(\s*['\"][^'\"]*(?:token|jwt|auth|session)",
        "localStorage 可被任意同源 JS 读取，XSS 一旦成立即可窃取登录态。",
        "优先使用 HttpOnly + Secure + SameSite 的 Cookie 存储会话。",
    ),
    Rule(
        "js.weak_hash", "使用弱哈希算法", "medium", "加密缺陷", "CWE-328", ("javascript",),
        r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]",
        "MD5/SHA1 已可构造碰撞，不适合用于口令或签名。",
        "口令使用 bcrypt/scrypt/argon2，摘要使用 SHA-256 及以上。",
        "high",
    ),
    Rule(
        "js.tls_reject", "关闭 TLS 证书校验", "medium", "传输安全", "CWE-295", ("javascript",),
        r"rejectUnauthorized\s*:\s*false",
        "关闭证书校验后，中间人可解密并篡改通信。",
        "移除该配置，为自签证书配置 ca 字段而不是跳过校验。",
        "high",
    ),
    Rule(
        "js.jwt_none", "JWT 允许 none 算法", "high", "认证缺陷", "CWE-347", ("javascript",),
        r"algorithms?\s*:\s*\[?\s*['\"]none['\"]",
        "允许 none 算法意味着任何人都能伪造无签名 Token。",
        "显式指定 algorithms: ['HS256'] 或 RS256，拒绝 none。",
        "high",
    ),
    Rule(
        "js.nosql_inject", "NoSQL 查询操作符注入", "medium", "注入", "CWE-943", ("javascript",),
        r"\{\s*\$(?:where|ne|regex|gt)\s*:",
        "把请求体直接展开进查询条件，可用 $ne / $where 绕过校验。",
        "对入参做类型校验，或使用 schema 校验库过滤操作符。",
        "low",
    ),

    # ---------------- PHP ----------------
    Rule(
        "php.sqli_superglobal", "超级全局变量直接进入 SQL", "critical", "SQL 注入", "CWE-89", ("php",),
        r"(?:mysqli_query|mysql_query|->query|->prepare|PDO::query)\s*\([^;\n]*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)",
        "$_GET/$_POST 等外部输入未经处理直接拼进 SQL，可被注入。",
        "使用 PDO 预处理：$stmt = $pdo->prepare('... ?'); $stmt->execute([$id]);",
        "high",
    ),
    Rule(
        "php.sqli_concat", "SQL 语句字符串拼接", "high", "SQL 注入", "CWE-89", ("php",),
        r"(?:mysqli_query|mysql_query|->query)\s*\(\s*([\"'])[^\"'\n]*\1\s*\.",
        "SQL 语句通过 . 拼接变量后执行。",
        "改用预处理语句与绑定参数，禁止拼接。",
        "high",
    ),
    Rule(
        "php.rce", "命令执行函数", "high", "命令注入", "CWE-78", ("php",),
        r"(?<![\w>])(?:system|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(",
        "命令执行类函数一旦参数可控，等同于服务器被接管。",
        "改用白名单 + escapeshellarg，或彻底移除该调用。",
        "high",
    ),
    Rule(
        "php.eval", "动态代码执行 eval()", "high", "代码注入", "CWE-95", ("php",),
        r"(?<![\w>$])eval\s*\(",
        "eval 会执行任意 PHP 代码，是最直接的 getshell 手段之一。",
        "移除 eval，改用回调函数或策略映射。",
        "high",
    ),
    Rule(
        "php.include_var", "文件包含变量路径", "high", "文件包含", "CWE-98", ("php",),
        r"\b(?:include|include_once|require|require_once)\s*\(?\s*\$",
        "include/require 使用变量路径，可导致本地或远程文件包含（LFI/RFI）。",
        "使用固定映射表，或对路径做 basename() 与白名单校验。",
        "high",
    ),
    Rule(
        "php.unserialize", "反序列化不可信数据", "high", "反序列化", "CWE-502", ("php",),
        r"(?<![\w>])unserialize\s*\(",
        "unserialize 外部数据可触发魔术方法链，导致 RCE。",
        "改用 json_decode，并在反序列化前做签名与类型校验。",
        "medium",
    ),
    Rule(
        "php.extract", "extract() 覆盖变量", "high", "变量覆盖", "CWE-621", ("php",),
        r"\bextract\s*\(\s*\$_",
        "extract 会把请求参数注册为局部变量，可覆盖关键变量。",
        "移除 extract，显式读取需要的字段。",
        "high",
    ),
    Rule(
        "php.echo_superglobal", "未转义输出请求参数", "high", "跨站脚本", "CWE-79", ("php",),
        r"(?:echo|print|printf)\s*\(?\s*\$_(?:GET|POST|REQUEST)",
        "直接把请求参数输出到页面，可造成反射型 XSS。",
        "输出前使用 htmlspecialchars($v, ENT_QUOTES, 'UTF-8')。",
        "high",
    ),
    Rule(
        "php.preg_e", "preg_replace 使用 /e 修饰符", "high", "代码注入", "CWE-95", ("php",),
        r"preg_replace\s*\(\s*([\"'])[^\"']*/[a-z]*e[a-z]*\1",
        "/e 修饰符会把替换结果当 PHP 代码执行。",
        "改用 preg_replace_callback。",
        "high",
    ),
    Rule(
        "php.sqli_assign", "SQL 语句赋值时拼接变量", "high", "SQL 注入", "CWE-89", ("php",),
        r"\$[A-Za-z_]\w*\s*=\s*([\"'])[^\"'\n]*(?is:select|insert|update|delete)[^\"'\n]*\1\s*\.",
        "SQL 语句在赋值阶段就拼接了变量，后续执行时注入已成立。",
        "构造带 ? 占位符的语句，执行时用 execute([$id]) 绑定参数。",
        "high",
    ),
    Rule(
        "php.md5_password", "口令使用 MD5 存储", "medium", "加密缺陷", "CWE-916", ("php",),
        r"\bmd5\s*\(\s*\$[A-Za-z_]*\w*(?:pass|pwd)",
        "MD5 计算极快，口令哈希可被批量爆破。",
        "使用 password_hash($pwd, PASSWORD_DEFAULT) 与 password_verify。",
        "medium",
    ),
    Rule(
        "php.upload", "文件上传处理", "medium", "文件上传", "CWE-434", ("php",),
        r"\bmove_uploaded_file\s*\(",
        "上传文件的类型、后缀、存储路径都需校验，否则可上传 WebShell。",
        "校验后缀白名单 + MIME + 图片二次渲染，存储目录禁止脚本执行。",
        "low",
    ),
    Rule(
        "php.var_function", "可变函数调用请求参数", "high", "代码注入", "CWE-95", ("php",),
        r"\$_(?:GET|POST|REQUEST)\s*\[[^\]]+\]\s*\(",
        "把请求参数当函数名调用，等价于任意函数执行。",
        "改用白名单映射：$actions = ['a' => 'fnA'];",
        "medium",
    ),

    # ---------------- Java ----------------
    Rule(
        "java.sqli", "Statement 拼接 SQL", "critical", "SQL 注入", "CWE-89", ("java",),
        r"\.(?:executeQuery|executeUpdate|execute)\s*\(\s*\"[^\"]*\"\s*\+",
        "SQL 由字符串拼接得到，参数可注入。",
        "改用 PreparedStatement + setString 绑定参数。",
        "high",
    ),
    Rule(
        "java.rce", "Runtime.exec 命令执行", "high", "命令注入", "CWE-78", ("java",),
        r"Runtime\.getRuntime\(\)\.exec\s*\(",
        "外部输入进入 exec 即可执行系统命令。",
        "改用 ProcessBuilder 参数数组，并对参数做白名单校验。",
        "high",
    ),
    Rule(
        "java.deserial", "ObjectInputStream 反序列化", "high", "反序列化", "CWE-502", ("java",),
        r"new\s+ObjectInputStream\s*\(",
        "反序列化不可信数据可触发 gadget 链，导致 RCE。",
        "改用 JSON 序列化，或启用 ObjectInputFilter 白名单。",
        "medium",
    ),
    Rule(
        "java.md5", "使用 MD5/SHA1 摘要", "medium", "加密缺陷", "CWE-328", ("java",),
        r"MessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-?1)\"",
        "弱摘要算法不适用于口令与签名场景。",
        "口令使用 BCrypt/Argon2，摘要使用 SHA-256。",
        "high",
    ),
    Rule(
        "java.xxe", "XML 解析未禁用外部实体", "high", "XXE", "CWE-611", ("java",),
        r"DocumentBuilderFactory\.newInstance\s*\(",
        "默认配置下解析器会加载外部实体，可读取本地文件或 SSRF。",
        "设置 factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true)。",
        "low",
    ),
    Rule(
        "java.trustall", "信任所有证书", "medium", "传输安全", "CWE-295", ("java",),
        r"checkServerTrusted\s*\([^)]*\)\s*(?:throws[^{]*)?\{\s*\}",
        "空的 checkServerTrusted 等于接受任意证书，HTTPS 形同虚设。",
        "使用系统默认 TrustManager，或加载受信 CA。",
        "medium",
    ),
    Rule(
        "java.path_concat", "文件路径拼接", "medium", "路径穿越", "CWE-22", ("java",),
        r"new\s+File\s*\(\s*[a-zA-Z_]\w*\s*\+",
        "路径由变量拼接，攻击者可用 ../ 跳出目录。",
        "使用 Paths.get(base).resolve(name).normalize() 并校验 startsWith(base)。",
        "low",
    ),
    Rule(
        "java.upload_suffix_raw", "上传文件名后缀未做白名单", "high", "文件上传", "CWE-434", ("java",),
        r"(?i)(?:String\s+\w+\s*=\s*[\w.]+getOriginalFilename\s*\(|"
        r"String\s+\w+\s*=\s*\w+\s*\.\s*substring\s*\(\s*\w+\s*\.\s*lastIndexOf\s*\(\s*\"\.\"\s*\))",
        "文件后缀取自用户上传的原始文件名，攻击者可构造 .jsp/.php 等可执行后缀绕过类型校验。",
        "只接受白名单后缀（.jpg/.jpeg/.png/.gif），服务端自行拼接固定后缀而非沿用原名。",
        "high",
    ),
    Rule(
        "java.printStackTrace", "异常堆栈直接打印", "low", "信息泄露", "CWE-209", ("java",),
        r"\.printStackTrace\s*\(\s*\)",
        "堆栈只写到控制台，生产环境既拿不到有效日志，又可能把内部路径暴露到输出流。",
        "改用 SLF4J 记录 log.error(\"...\", e)，并向调用方返回统一错误码。",
        "high",
    ),
    Rule(
        "java.weak_token", "用 MD5 生成会话 token", "medium", "加密缺陷", "CWE-330", ("java",),
        r"(?i)(?:String|Object)\s+(?:token|captcha|nonce|verifyCode)\w*\s*=.*(?:\+\s*\w*random|\+.*md5)",
        "用时间戳 + random 经 MD5 生成 token，随机源强度不足且可预测。",
        "改用 SecureRandom/Faker 生成 128 位以上随机串，或签发 JWT + 服务端校验。",
        "low",
    ),
    Rule(
        "spring.login_session_only", "拦截器仅判断 session 存在", "medium", "访问控制", "CWE-285", ("java",),
        r"getAttribute\s*\(\s*\"(?:loginUser|adminUser|user)\"\s*\)\s*==\s*null",
        "仅以 session 中某属性是否存在作为鉴权依据，没有角色校验，一旦该属性可被其他入口写入即横向越权。",
        "在拦截器里校验角色/权限，并把可访问路径改为白名单（白名单优于黑名单）。",
        "medium",
    ),

    # ---------------- Go ----------------
    Rule(
        "go.sqli", "SQL 语句格式化拼接", "high", "SQL 注入", "CWE-89", ("go",),
        r"\.(?:Query|QueryRow|Exec)\s*\(\s*(?:fmt\.Sprintf|[`\"][^`\"]*[`\"]\s*\+)",
        "SQL 通过 Sprintf 或 + 拼接，参数可注入。",
        "使用占位符：db.Query(\"SELECT ... WHERE id = ?\", id)。",
        "high",
    ),
    Rule(
        "go.sqli_sprintf", "SQL 由 Sprintf 拼装", "high", "SQL 注入", "CWE-89", ("go",),
        r"fmt\.Sprintf\s*\(\s*[`\"][^`\"]*(?i:select|insert|update|delete)",
        "用 Sprintf 把变量格式化进 SQL 文本，参数即成为注入点。",
        "改为占位符 + 参数传递：db.Query(\"... WHERE id = ?\", id)。",
        "high",
    ),
    Rule(
        "go.rce", "通过 shell 执行命令", "high", "命令注入", "CWE-78", ("go",),
        r"exec\.Command\s*\(\s*[`\"](?:/bin/)?(?:sh|bash|cmd|powershell)",
        "经 shell 执行命令时，参数中的特殊字符会被解释。",
        "直接 exec 目标程序并传参数切片，不要经 shell。",
        "medium",
    ),
    Rule(
        "go.tls_skip", "跳过 TLS 证书校验", "high", "传输安全", "CWE-295", ("go",),
        r"InsecureSkipVerify\s*:\s*true",
        "跳过校验后无法发现中间人攻击。",
        "配置 RootCAs 或 ServerName 完成正常校验。",
        "high",
    ),
    Rule(
        "go.weak_rand", "使用 math/rand 生成安全随机数", "low", "加密缺陷", "CWE-338", ("go",),
        r"\"math/rand\"",
        "math/rand 可预测，不能用于 Token、验证码等安全场景。",
        "安全场景改用 crypto/rand。",
        "medium",
    ),

    # ---------------- Python（正则补充，AST 负责语义部分） ----------------
    Rule(
        "py.debug_true", "生产配置开启 debug", "medium", "配置缺陷", "CWE-489", ("python",),
        r"(?i)\bdebug\s*=\s*True",
        "debug=True 会暴露交互式调试器与堆栈信息，可能导致代码执行。",
        "生产环境改为 debug=False，用环境变量控制。",
        "high",
    ),
    Rule(
        "py.verify_false", "关闭 HTTPS 证书校验", "medium", "传输安全", "CWE-295", ("python",),
        r"verify\s*=\s*False",
        "requests 关闭证书校验后，通信可被中间人解密。",
        "删除 verify=False，或指定 ca_bundle 路径。",
        "high",
    ),
    Rule(
        "py.subprocess_shell", "subprocess 启用 shell", "high", "命令注入", "CWE-78", ("python",),
        r"subprocess\.\w+\s*\([^)]*shell\s*=\s*True",
        "shell=True 会经 /bin/sh 解析命令串，拼接的参数可注入。",
        "改为参数列表并去掉 shell=True。",
        "high",
    ),
    Rule(
        "py.yaml_load", "yaml.load 未指定 SafeLoader", "high", "反序列化", "CWE-502", ("python",),
        r"yaml\.load\s*\((?![^)\n]*Loader)",
        "yaml.load 可构造 Python 对象，历史上有大量 RCE 案例。",
        "改用 yaml.safe_load()。",
        "high",
    ),
    Rule(
        "py.pickle", "pickle 反序列化", "high", "反序列化", "CWE-502", ("python",),
        r"\bpickle\.loads?\s*\(",
        "pickle 反序列化可执行任意代码，绝不能处理外部数据。",
        "改用 json；必须用 pickle 时加签名校验。",
        "high",
    ),
    Rule(
        "py.weak_hash", "使用 MD5/SHA1 摘要", "medium", "加密缺陷", "CWE-328", ("python",),
        r"hashlib\.(?:md5|sha1)\s*\(",
        "弱摘要算法不适用于口令与签名。",
        "口令使用 bcrypt/argon2，摘要使用 sha256。",
        "high",
    ),
    Rule(
        "py.render_template_string", "模板字符串动态渲染", "medium", "模板注入", "CWE-1336", ("python",),
        r"render_template_string\s*\(",
        "把外部输入拼进模板会触发 SSTI，Flask/Jinja2 下可直接 RCE。",
        "改用固定模板文件，变量通过 render_template 参数传入。",
        "medium",
    ),
    Rule(
        "jinja.safe_filter", "Jinja 模板标记 safe", "medium", "跨站脚本", "CWE-79", ("html", "python"),
        r"\|\s*safe\b",
        "|safe 会关闭自动转义，若内容来自用户则造成 XSS。",
        "移除 |safe，或在渲染前用 bleach 过滤。",
        "low",
    ),

    # ---------------- 通用配置 ----------------
    Rule(
        "net.plain_http", "明文 HTTP 地址", "low", "传输安全", "CWE-319", CODE_LANGS,
        r"[\"']http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|schemas\.|www\.w3\.org|xmlns|"
        r"example\.|test\.)",
        "使用明文 HTTP 传输，数据可被窃听或篡改。",
        "改为 HTTPS，并为域名配置有效证书。",
        "low",
    ),
    Rule(
        "conf.debug_on", "配置文件中开启调试", "medium", "配置缺陷", "CWE-489", ("conf",),
        r"(?i)^\s*(?:DEBUG|APP_DEBUG)\s*[:=]\s*(?:true|1|yes|on)\s*$",
        "调试模式会输出堆栈与内部变量，泄露敏感信息。",
        "生产配置改为 false，并通过环境区分。",
        "high",
    ),
    Rule(
        "docker.latest", "基础镜像使用 latest 标签", "low", "配置缺陷", "CWE-1104", ("docker",),
        r"(?i)^FROM\s+(?:[^\s:]+)(?::latest)?\s*$",
        "未固定版本会导致构建结果不可复现，且可能引入带漏洞的新版本。",
        "固定到具体版本或 digest，例如 FROM python:3.12.4-slim。",
        "medium",
    ),
    Rule(
        "docker.root", "容器以 root 运行", "low", "配置缺陷", "CWE-250", ("docker",),
        r"(?i)^USER\s+root\s*$",
        "容器内 root 逃逸后对宿主机威胁更大。",
        "创建普通用户并 USER appuser。",
        "medium",
    ),
]

_COMPILED = [
    (r, re.compile(r.pattern, re.MULTILINE),
     re.compile(r.skip_if, re.MULTILINE) if r.skip_if else None)
    for r in RULES
]


def _is_comment_line(line: str, lang: str) -> bool:
    s = line.lstrip()
    for p in COMMENT_PREFIX.get(lang, ("//", "#")):
        if s.startswith(p):
            return True
    return False


def _in_string(line: str, idx: int) -> bool:
    """判断行内下标 idx 是否处于字符串字面量内部（单行近似判断）。"""
    quote = ""
    i = 0
    n = len(line)
    while i < idx and i < n:
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if line.startswith(quote, i):
                i += len(quote)
                quote = ""
                continue
            i += 1
        else:
            if ch in "\"'`":
                triple = ch * 3
                if line.startswith(triple, i):
                    quote = triple
                    i += 3
                else:
                    quote = ch
                    i += 1
            else:
                i += 1
    return bool(quote)


def _suppressed(line: str) -> bool:
    low = line.lower()
    return "nosec" in low or "audit:ignore" in low or "codeproof:ignore" in low


def scan_text(text: str, lang: str, relpath: str) -> List[Finding]:
    """对单个文件文本执行规则匹配。"""
    if lang not in ALL_LANGS and lang != "key":
        return []
    lines = text.splitlines()
    findings: List[Finding] = []
    seen = set()

    for rule, pat, skip_pat in _COMPILED:
        if lang not in rule.langs:
            continue
        for m in pat.finditer(text):
            # 计算行号
            start = m.start()
            line_no = text.count("\n", 0, start) + 1
            if line_no > len(lines):
                continue
            line = lines[line_no - 1]
            if _suppressed(line):
                continue
            if rule.skip_comment and _is_comment_line(line, lang):
                continue
            if skip_pat and skip_pat.search(line):
                continue
            col0 = start - (text.rfind("\n", 0, start) + 1)
            if rule.skip_in_string and lang in CODE_LANGS and _in_string(line, col0):
                continue
            key = (rule.id, line_no)
            if key in seen:
                continue
            seen.add(key)
            col = start - (text.rfind("\n", 0, start) + 1) + 1
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    severity=rule.severity,
                    file=relpath,
                    line=line_no,
                    column=col,
                    message=rule.message,
                    fix=rule.fix,
                    cwe=rule.cwe,
                    category=rule.category,
                    confidence=rule.confidence,
                    engine="regex",
                    snippet=line.strip()[:240],
                )
            )
    return findings
