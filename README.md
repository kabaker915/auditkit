# auditkit

[![CI](https://github.com/kabaker915/auditkit/actions/workflows/ci.yml/badge.svg)](https://github.com/kabaker915/auditkit/actions/workflows/ci.yml)

多语言静态代码审计工具。零第三方依赖，一条命令完成「规则匹配 → 数据流追踪 → 依赖漏洞比对 → 报告输出」。

```
python auditkit.py scan .
```

## 能力矩阵

| 能力 | 说明 | 实现位置 |
| --- | --- | --- |
| 静态规则匹配 | 83 条内置规则，覆盖 OWASP Top 10 与常见 CWE，按语言精确分发 | `auditkit/rules/builtin.py` |
| 污点分析 | Python 请求参数 → 危险函数的数据流追踪，支持净化识别与跨函数多层传递 | `auditkit/analysis/taint.py` |
| 凭证检测 | 云厂商密钥、私钥、JWT、连接串、高熵字符串，带占位符与哈希降噪 | 规则库 `category=secret` |
| 依赖漏洞（SCA） | 解析 6 类清单，内置语料覆盖 5 个生态 / 48 个包 / 68 条 CVE，可切换 OSV 在线查询 | `auditkit/sca.py` |
| 报告输出 | Markdown / HTML / JSON / SARIF 2.1.0 / CSV | `auditkit/reporters.py` |
| 代码编辑 | 双击问题直接定位源码并修改，保存后可重扫验证修复 | `auditkit_editor.py` |
| 工程集成 | 基线、行内忽略、退出码、并发扫描、配置文件、忽略规则 | `auditkit/scanner.py`、`baseline.py` |

支持语言：Python、Java、PHP、JavaScript/TypeScript、Go、Ruby、C#，以及 Dockerfile、Kubernetes YAML、Terraform、Nginx 等配置。

## 快速开始

要求 Python 3.10+，无需安装依赖。

```bash
# 扫描当前目录，生成 reports/audit-report.{html,md}
python auditkit.py scan .

# 只看高危及以上，用于 CI 卡点（有问题返回退出码 1）
python auditkit.py scan src/ --severity high --fail-on high

# 生成 SARIF，接入 GitHub Code Scanning / 任何 SARIF 消费端
python auditkit.py scan . --format sarif --out reports

# 生成配置文件、空基线与 CI 模板
python auditkit.py init --ci

# 查看规则清单
python auditkit.py rules list --severity critical
```

作为库调用：

```python
from auditkit import audit

result = audit("src", min_severity="medium")
print(result.risk_score(), len(result.findings))
for f in result.findings:
    print(f.severity.label, f.path, f.line, f.title)
```

## 图形界面（Windows）

不想敲命令行就用打包好的 exe：

```
auditkit-1.0.0-win64\auditkit.exe
```

双击 → 选目录 → 开始扫描 → 自动用浏览器打开报告。不需要装 Python，不联网，单文件 12 MB。

自己重新打包：

```bash
pip install pyinstaller
python build_exe.py
```

产物：`dist/auditkit-1.0.0-win64/`（绿色版目录）与同名 zip。
exe 内置 `--selftest` 参数，可在无界面环境验证打包是否完整：

```bash
auditkit.exe --selftest    # 结果写入同目录 selftest.txt
```

源码方式启动界面：`python auditkit_gui.py`

### 就地改代码

扫描结果是一个可双击的列表，双击任意一行会打开内置编辑器并跳到问题所在行：

```
扫描 → 双击问题 → 定位到那一行 → 改 → Ctrl+S → 重新扫描 → 确认修好
```

编辑器能力（纯 tkinter，无第三方依赖）：

| 功能 | 快捷键 / 说明 |
|---|---|
| 行号栏、当前行高亮 | 自动，跟随滚动 |
| 语法高亮 | Python / JS / TS / Java / PHP / Go / Ruby，按文件扩展名自动选 |
| 自动缩进 | 回车继承缩进；Python 行尾 `:` 再补 4 空格 |
| 缩进 / 反缩进 | `Tab` / `Shift+Tab`，支持多行选区 |
| 括号补全 | 输入 `(` `[` `{` 自动补另一半，退格成对删除 |
| 保存 | `Ctrl+S`，标题栏 `●` 表示有未保存修改 |
| 撤销 | `Ctrl+Z`，关闭窗口时会提示保存 |
| 查找 | `Ctrl+F`，全部命中高亮，回车跳下一个 |
| 跳行 | `Ctrl+G` |
| 还原 | 一键回到打开时的内容 |

保存时会保留文件原有编码（UTF-8 / GBK / BOM）和换行符（CRLF / LF），不会因为改一行就让整个文件变 diff。

改完点编辑器工具栏的「重新扫描」，只扫当前文件：没有发现就提示「这一条应该修好了」，还有问题就列出剩余行号。

### 可疑行直接标在代码上

编辑器一打开就会扫一遍当前文件，把问题标在对应行，不用来回对照报告：

- 行号按严重级别变色（红 / 橙 / 黄 / 蓝）
- 整行加淡色底
- 鼠标停在该行，浮出提示：级别、问题名、规则编号、修复建议
- `F8` / `Shift+F8` 在可疑行之间跳转，工具栏也有「上一处 / 下一处」
- 状态栏显示「可疑 N 处」

保存（`Ctrl+S`）后自动重扫，标记随之更新：修好的行标记消失，没修干净的行还在。
标注复用的是扫描器本身，所以编辑器里的标记和报告里的条目永远一致，不存在两套判断标准。

## CodeProof：浏览器工作台（可选组件）

`codeproof/` 是同一套审计思路的另一种交互形态：本地起一个 Flask 服务，浏览器里三栏工作台（文件树 / 代码编辑器 / 风险清单），**改完代码按 Ctrl+S 立刻复扫当前文件**，不用重跑整个项目。

适合「要边看边改」的场景；批量扫描、CI 卡点仍建议用上面的 `auditkit` CLI。

| 对比项 | auditkit（CLI） | CodeProof（工作台） |
| --- | --- | --- |
| 依赖 | 零第三方依赖 | 需要 `flask` |
| 交互 | 命令行 + 静态报告 | 浏览器三栏，点告警跳代码行 |
| 规则 | 83 条 + SCA + 污点 | 60 条 + Python AST 污点 |
| 报告 | MD / HTML / JSON / SARIF / CSV | HTML / Markdown |
| 打包 | exe（绿色版目录） | 单文件 exe + Tkinter 启动面板 |
| 适用 | 批量、CI、SARIF 接入 | 人工复核、逐条修复 |

启用方式：

```bash
pip install flask
cd codeproof
python app.py          # 浏览器打开 http://127.0.0.1:8420/
```

或双击打包好的 `CodeProof.exe` —— 先弹启动面板列出将要执行的操作（起服务、只听回环地址、是否开浏览器、是否直接扫某目录），确认后才起服务。设置 `CODEPROOF_NO_GUI=1` 可跳过面板直接起服务，便于脚本调用。

安全边界：服务只绑 `127.0.0.1`，不联网、不上传代码；扫描阶段不修改被审计项目（只有在编辑器里主动保存才写盘）。

## 命令说明

```
auditkit scan [路径...] [选项]
  -f, --format        html,md,json,sarif,csv（逗号分隔，默认 html,md）
  -o, --out           报告目录，默认 reports
  -s, --severity      最低报告级别，默认 info
  --min-confidence    最低置信度 0-1
  --exclude           额外排除的 glob，可多次
  --exclude-rule      禁用规则 id（对正则、污点、SCA 同时生效），可多次
  --only-rule         只启用指定规则
  --rules-dir         外部规则目录，同 id 覆盖内置规则
  --no-taint          关闭污点分析
  --no-sca            关闭依赖扫描
  --no-secrets        关闭凭证检测
  --online            SCA 额外查询 OSV 在线库
  --vulndb            自定义漏洞库 JSON
  -j, --jobs          并发线程数
  --baseline          基线文件路径
  --update-baseline   把本次结果写入基线
  --fail-on           达到该级别返回退出码 1（critical/high/medium/low/none）
  --json-stdout       将 JSON 打到标准输出（便于管道处理）
```

退出码：`0` 无超阈值问题，`1` 存在问题，`2` 配置或路径错误。

## 自定义规则

规则文件支持 JSON，或 YAML（需 `pip install pyyaml`）。放在任意目录，用 `--rules-dir` 加载。

```json
{
  "rules": [
    {
      "id": "TEAM-001",
      "title": "禁止直接使用 pickle 反序列化",
      "severity": "high",
      "category": "pattern",
      "cwe": "CWE-502",
      "owasp": "A08:2021 软件和数据完整性失效",
      "languages": ["python"],
      "pattern": "pickle\\.loads?\\(",
      "exclude": ["trusted_cache"],
      "message": "pickle 处理外部数据等同任意代码执行。",
      "remediation": "改用 json.loads；必须用 pickle 时先校验 HMAC。",
      "confidence": 0.9
    }
  ]
}
```

可用字段：

| 字段 | 作用 |
| --- | --- |
| `pattern` | 必填，正则（按 MULTILINE 编译） |
| `languages` | 限定语言，空表示全部 |
| `file_pattern` | 限定文件名 glob，如 `["*.env", "Dockerfile"]` |
| `exclude` | 命中行内出现任一模式则丢弃，用于降误报 |
| `requires` | 文件内必须同时存在这些模式，否则整条跳过 |
| `absent` | 文件内出现任一模式则整条跳过（如已加固的写法） |
| `entropy_min` | 命中片段信息熵下限，用于密钥类规则 |
| `skip_comments` | 是否忽略纯注释行，默认 true |
| `category` | `pattern` / `secret` / `config`，影响报告分组 |

改完用 `auditkit rules validate <file>` 校验：会检查必填字段、正则能否编译、id 是否重复。

## 报告

- **HTML**：单文件自包含，含风险评分、级别分布、来源统计、级别筛选与关键字搜索，代码片段高亮命中行，可直接发邮件或挂内网。
- **Markdown**：适合贴进工单、周报、GitLab MR 描述。
- **JSON**：完整结构化结果，含指纹，便于二次开发。
- **SARIF 2.1.0**：带 `security-severity` 与 `partialFingerprints`，GitHub Code Scanning 可直接去重展示。
- **CSV**：导入表格做统计或分派。

## 减少误报的四个机制

1. **上下文闸门**：`requires` / `absent` 让规则只在特定代码形态下生效，例如 `subprocess` 仅在出现 `shell=True` 时才报。
2. **行内排除**：`exclude` 对命中行再做一次否定匹配，过滤注释、占位符、测试值。
3. **去重优先级**：同一位置同一 CWE 只保留一条，污点分析结果优先于正则命中。
4. **行内忽略**：`# auditkit:ignore 原因` 或 `# nosec` 跳过当行，计入统计但不报告。

## 基线

存量项目接入时，历史问题不应阻塞流水线：

```bash
python auditkit.py scan . --update-baseline     # 首次：把当前问题写入基线
python auditkit.py scan . --fail-on high        # 之后：只对新增问题失败
```

基线以「规则 + 文件 + 标题」的哈希为键，代码行号变化不会导致基线失效。

## 污点分析原理

以 `auditkit/analysis/taint.py` 为例：

1. **收集污染源**：Flask/Django 的 `request.args.get`、`input()`、`sys.argv` 等。
2. **在函数内传播**：赋值、f-string、`+` / `%`、`.format()`、`.join()`、容器与下标。
3. **识别净化**：`int()`、`html.escape()`、`shlex.quote()`、`secure_filename()` 之后切断污点链。
4. **匹配汇聚点**：`eval`、`os.system`、`cursor.execute`、`pickle.loads`、`open`、`requests.get` 等，按参数位置精确判断。
5. **跨函数传递**：先为每个函数生成「第 N 个参数会流向哪个 sink」的摘要，再迭代多轮把摘要沿调用链向上传播，因此 `route → service → dao → execute` 也能报出。

因此它能区分这两段代码：

```python
cur.execute("SELECT * FROM t WHERE id = " + uid)         # 报：外部输入直达 SQL
cur.execute("SELECT * FROM t WHERE id = %s", (int(uid),))  # 不报：已参数化 + 已转整型
```

## 目录结构

```
auditkit/
├── auditkit.py             # CLI 入口
├── auditkit/
│   ├── cli.py              # 参数解析与终端输出
│   ├── scanner.py          # 文件遍历、并发调度、去重与过滤
│   ├── config.py           # 配置加载
│   ├── baseline.py         # 基线比对
│   ├── models.py           # Finding / ScanResult / 风险评分
│   ├── utils.py            # 语言识别、版本比较、gitignore
│   ├── sca.py              # 依赖清单解析与漏洞匹配
│   ├── vulndb.json         # 内置漏洞语料
│   ├── reporters.py        # 五种报告格式
│   ├── rules/
│   │   ├── builtin.py      # 内置规则库
│   │   └── engine.py       # 规则编译、匹配、闸门
│   └── analysis/
│       ├── taint.py        # 污点分析
│       └── entropy.py      # 信息熵
├── examples/vulnerable_demo/  # 多语言漏洞样例
├── codeproof/              # 浏览器工作台（Flask + Tkinter，可选组件）
└── tests/                  # 96 个单元与端到端测试
```

## 测试

```bash
python -m unittest discover -s tests
```

覆盖：规则编译与命中、误报抑制、行号准确性、污点传播与净化、跨函数调用链、版本约束比较、四种清单解析、五种报告格式、SARIF 结构、基线与 CI 退出码。

## 已知边界

- 污点分析仅针对 Python，且是**过程间近似**（不含别名分析与控制流合并），复杂分支下可能漏报。
- 正则规则不理解语义，对动态拼接、反射调用、框架封装存在固有盲区。
- 内置漏洞库是精选样本（含 60+ 条真实 CVE），用于离线演示与基线；生产建议用 `--vulndb` 指向 OSV/NVD 导出数据，或加 `--online`。
- 依赖漏洞按**声明版本**评估，不反映实际安装版本；如需精确结果应结合锁文件与 SBOM。
- 不覆盖业务逻辑缺陷（越权、支付绕过、竞态），这类问题仍需人工审计与动态测试。

## 许可

MIT
