# CodeProof · 源码安全审计工作台

本地运行的代码审计工具：选一个项目目录，扫出源码里可能出问题的地方，把告警标到具体代码行，改完保存立刻复扫。

单文件 exe，不联网、不上传代码、不需要账号。

---

## 快速开始

**方式一：双击 exe（推荐）**

```
dist\CodeProof.exe
```

## 启动面板（先看要做什么，再决定启不启动）

双击 exe **不会**直接铺开整个界面，先弹一个启动面板：

```
┌──────────────────────────────────────────────┐
│ CodeProof                    源码安全审计工作台 │
├──────────────────────────────────────────────┤
│ 启动后将执行以下操作                            │
│  ① 启动本地 Web 服务      仅监听本机回环地址     │
│  ② 监听 127.0.0.1        同网段其他机器无法访问  │
│  ③ 打开浏览器工作台        [✓] 自动打开（可取消） │
│  ④ 定位待审计目录          [ ] 启动后直接扫描    │
│  ⑤ 不修改项目文件         只读，保存才写盘       │
│                          [选目录…] [浏览…]     │
│ 服务端口 [8420]  ✓端口空闲            [检测占用] │
│ [ 启动服务 ] [停止服务] [打开工作台]      仅退出 │
│ ● 待启动                                       │
└──────────────────────────────────────────────┘
```

- 面板上每一项都是启动后真实会做的事，勾选 ③④ 决定要不要顺手开浏览器 / 直接扫某个目录
- 点「启动服务」才真正起服务；起好了按钮变「服务运行中」，状态栏显示 `http://127.0.0.1:8420`
- 服务跑在后台，随时可点「停止服务」或「打开工作台」；关窗口 = 退出
- 端口被占会红灯提示，可手改端口或点「检测占用」

**确认后怎么用：**

1. 浏览器里点「浏览…」选项目目录，或直接把路径粘进输入框
2. 点「开始扫描」
3. 左侧点文件 → 中间看代码 → 右侧看该行的问题和修复建议
4. 改完按 `Ctrl+S` 保存，工具会立刻重扫这个文件并刷新告警

**方式二：源码运行**

```bash
python app.py
```

依赖只有一个：`pip install flask`。

**方式三：跳过面板（自动化 / 无桌面环境）**

```bash
set CODEPROOF_NO_GUI=1
set CODEPROOF_NO_BROWSER=1
dist\CodeProof.exe
```

`CODEPROOF_NO_GUI=1` 直接起服务，不弹面板；`CODEPROOF_NO_BROWSER=1` 不发浏览器。
本机没有 Tk 时程序会自动走这条路径，不会因此起不来。

---

## 界面怎么用

| 区域 | 作用 |
| --- | --- |
| 顶栏 | 项目路径、浏览、跳过第三方库、扫描、导出报告（下载） |
| 左栏 | 文件树，每个文件后面是告警数，颜色代表最高严重级别 |
| 中栏 | 代码编辑器（CodeMirror），行号左侧的圆点是告警，点一下跳到那条 |
| 右栏 | 风险清单，按严重程度排序；点卡片定位到代码行，展开可看风险说明和修复建议 |
| 底部 | 光标位置、语言、扫描耗时 |

几个交互细节：

- **编辑时实时检测**：停止输入 0.9 秒后，未保存的内容也会被分析一遍，行标记会跟着变；状态栏会写「实时检测 · 当前缓冲区 N 个问题（尚未保存）」。
- **保存即复扫**：`Ctrl+S` 落盘，重新分析该文件，刷新统计和目录树。
- **只看当前文件**：右栏顶部按钮，只看正在编辑的文件。
- **按级别筛选**：点严重/高危/中危/低危四个色块，可多选。
- **标记误报**：确认是误报的告警可一键忽略（本次会话内有效）。
- **导出**：HTML（可直接发人）和 Markdown 两种报告。

---

## 能查什么

**语言**：Python、JavaScript/TypeScript、PHP、Java、Go、Ruby、Shell，以及 `.env` / YAML / JSON / Dockerfile / 私钥文件的专项检查。

**60 条模式规则**，覆盖 20 类问题：

| 类别 | 数量 | 典型规则 |
| --- | --- | --- |
| SQL 注入 | 7 | 字符串拼接 SQL、f-string 进 execute、Sprintf 拼 SQL |
| 凭据泄露 | 6 | 硬编码口令、AWS Key、JWT、私钥、连接串内嵌密码 |
| 代码注入 | 5 | eval / exec / new Function / 可变函数 |
| 跨站脚本 | 5 | innerHTML 拼接、echo 请求参数、`\|safe` |
| 命令注入 | 5 | os.system、shell=True、Runtime.exec、child_process.exec |
| 配置缺陷 | 5 | debug=True、latest 镜像、容器 root 运行 |
| 加密缺陷 | 6 | MD5/SHA1 用于口令、math/rand、MD5 拼 token |
| 传输安全 | 5 | verify=False、InsecureSkipVerify、明文 HTTP |
| 反序列化 | 4 | pickle、yaml.load、PHP unserialize、ObjectInputStream |
| 文件上传 / 访问控制 / 信息泄露 | 4 | 上传后缀取原名、拦截器仅判 session、printStackTrace |
| 其他 | 8 | 路径穿越、SSRF、XXE、文件包含、变量覆盖、文件上传 |

### 跳过第三方库（v1.1.0）

顶栏「跳过第三方库」默认勾选。判定规则：目录名是 `plugins` / `vendor` / `libs` / `third_party`，或单文件超过 200 KB。

**为什么需要**：拿一个 11k star 的开源 Java 电商项目实测时，全仓口径 189 文件 / 35 条告警（76 分 B），其中 25 条落在 bootstrap、jQuery、wangeditor 的打包产物里——这些是别人写的库，项目也不会去改，却把分数从 95 拉到 76。业务口径（136 文件 / 10 条 / 95 分 A）才反映项目本身。

接口层对应字段：`POST /api/scan` 的 `skip_vendor`（默认 `true`）。

**Python 额外做了语义分析**（不靠正则），见下节。

---

## 为什么误报比正则工具少

这是这个工具唯一值得讲的技术点：**Python 部分用 AST 做函数级污点传播，不是见关键字就报**。

做法：

1. 定义「污染源」：`request.args/form/json/data`、`input()`、`sys.argv`、`os.environ`、带 `@app.route` 装饰器的视图函数参数。
2. 按书写顺序遍历语句，`x = request.args.get("id")` 把 `x` 标记为污染；`y = "SELECT ..." + x` 继续传播。
3. 只在污染物**流进危险函数**时才报：`execute`、`os.system`、`subprocess(..., shell=True)`、`eval`、`pickle.loads`、`open`、`requests.get`、`render_template_string`。

带来的实际差别：

| 代码 | 普通正则工具 | CodeProof |
| --- | --- | --- |
| `cur.execute("... WHERE id = %s", (uid,))` | 报「SQL 注入」 | 不报（参数化，安全） |
| `cur.execute(f"... WHERE id = {uid}")` | 报 | 报（严重） |
| `subprocess.run(["ping", host])` | 报「命令注入」 | 不报（列表传参，不经 shell） |
| `subprocess.run("ping " + host, shell=True)` | 报 | 报（严重） |
| `token = os.environ.get("TOKEN")` | 常被误报为硬编码 | 不报 |
| 注释里写着 `# password = "xxx"` | 报 | 不报 |

另外：整行以注释符号开头的会被跳过；行内写 `nosec` 或 `codeproof:ignore` 可抑制告警。

**评分**：每个级别有权重（严重 18 / 高危 8 / 中危 3 / 低危 1），扣分后按文件规模归一化，得到 0–100 分和 A–F 等级。大项目不会因为文件多就天然低分。

---

## 目录结构

```
codeproof/
├─ app.py                  Flask 服务 + API（扫描、实时分析、读写文件、导出）
├─ scanner/
│  ├─ model.py             数据模型、严重级别、评分
│  ├─ files.py             文件遍历、语言识别、安全读取
│  ├─ rules.py             56 条模式规则 + 注释/占位符排除
│  ├─ pyast.py             Python AST 分析 + 函数级污点传播
│  └─ engine.py            调度、去重、目录树、报告导出
├─ static/
│  ├─ index.html           单页界面
│  ├─ app.js               前端交互（扫描、标记、编辑、保存、筛选）
│  ├─ style.css            样式
│  └─ vendor/codemirror/   编辑器（本地内置，离线可用）
├─ samples/vuln_demo/      故意含漏洞的示例项目（多语言，用于演示）
└─ build.py                PyInstaller 打包脚本
```

**API 一览**

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/scan` | 启动扫描，返回 task_id |
| GET | `/api/task/<id>` | 轮询进度与结果 |
| POST | `/api/analyze` | 实时分析缓冲区内容（不落盘） |
| GET/POST | `/api/file` | 读文件 / 保存并复扫该文件 |
| POST | `/api/ignore` | 标记误报 |
| POST | `/api/browse` | 服务端目录浏览（供目录选择器） |
| GET | `/api/report` | 导出 md / html / json |

所有文件读写都用 `realpath` 校验必须落在项目根目录内，防止 `../` 越界读取。

---

## 重新打包

```bash
pip install pyinstaller flask
python build.py
```

产物：`dist/CodeProof.exe`，约 20 MB，内置前端资源与示例项目。

想换成无控制台窗口，把 `build.py` 里的 `--console` 换成 `--windowed`（代价是看不到启动日志和端口）。

---

## 已知限制

- 只做**单文件内**的数据流；跨函数、跨文件的传播不追踪，这类问题需要人工确认。
- 非 Python 语言没有类型和调用图，复杂拼接（中间转了几手变量）可能漏报，属于「宁漏不误」的取舍。
- **Java 没有污点分析**：Controller 参数流到 Mapper XML 这类跨文件链路判不了（开源电商项目的 `orderBy`/`keyword` 就属于此类，得人工追到 XML 才能排除）。
- **不懂框架语义**：Spring 拦截器作用路径、MyBatis `<choose>` 白名单、模板引擎自动转义，正则都看不出来，因此必然存在误报。
- 规则库是模式化的，新型框架的写法可能没覆盖。
- 扫描上限默认 4000 个文件、单文件 2 MB，超出部分跳过。
- 不做依赖漏洞（CVE）比对，也不做动态验证。
- 这是**辅助定位**工具，不能替代人工审计和动态测试。
