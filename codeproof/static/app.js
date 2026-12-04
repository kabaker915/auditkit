/* CodeProof 前端交互：扫描 -> 定位 -> 编辑 -> 复扫 */
(() => {
  "use strict";

  const $ = (s) => document.querySelector(s);
  const RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  const SEV_LABEL = { critical: "严重", high: "高危", medium: "中危", low: "低危", info: "提示" };

  const state = {
    root: "",
    tree: null,
    findings: [],
    stats: null,
    score: null,
    currentFile: "",
    currentFileSnapshot: "",
    liveFindings: null,
    analyzeTimer: null,
    dirty: false,
    collapsed: new Set(),
    sevFilter: new Set(),
    onlyFile: false,
    selectedUid: "",
    suppressChange: false,
    scanning: false,
  };

  let cm = null;

  // ------------------------------ 基础设施 ------------------------------
  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  let toastTimer = null;
  function toast(msg, isErr) {
    const el = $("#toast");
    el.textContent = msg;
    el.className = "toast show" + (isErr ? " err" : "");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.className = "toast" + (isErr ? " err" : ""); }, 2600);
  }

  async function getJSON(url) {
    const r = await fetch(url);
    return r.json();
  }

  async function postJSON(url, body) {
    const r = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    return r.json();
  }

  function setStatus(text, ok) {
    const el = $("#statusInfo");
    el.textContent = "";
    const dot = document.createElement("span");
    dot.className = "dot";
    if (ok === false) dot.style.background = "#c22b52";
    el.appendChild(dot);
    el.appendChild(document.createTextNode(text));
  }

  // ------------------------------ 编辑器 ------------------------------
  function initEditor() {
    cm = CodeMirror.fromTextArea($("#code"), {
      lineNumbers: true,
      mode: "python",
      gutters: ["CodeMirror-linenumbers", "cp-gutter"],
      indentUnit: 4,
      tabSize: 4,
      lineWrapping: false,
      styleActiveLine: true,
      extraKeys: {
        "Ctrl-S": () => saveFile(),
        "Cmd-S": () => saveFile(),
      },
    });
    cm.on("change", () => {
      if (state.suppressChange) return;
      if (!state.currentFile) return;
      setDirty(true);
      clearTimeout(state.analyzeTimer);
      state.analyzeTimer = setTimeout(runLiveAnalyze, 900);
    });
    cm.on("cursorActivity", () => {
      const c = cm.getCursor();
      $("#statusPos").textContent = `行 ${c.line + 1}，列 ${c.ch + 1}`;
    });
  }

  /** 编辑时实时检测：不发盘，只把当前缓冲区交给后端分析 */
  async function runLiveAnalyze() {
    if (!state.currentFile || !state.root) return;
    const content = cm.getValue();
    const res = await postJSON("/api/analyze", {
      root: state.root, path: state.currentFile, content,
    });
    if (!res.ok || state.currentFile !== state.currentFileSnapshot) return;
    state.liveFindings = res.findings || [];
    decorate(state.liveFindings);
    const n = state.liveFindings.length;
    setStatus(`实时检测 · 当前缓冲区 ${n} 个问题（尚未保存）`, n === 0);
  }

  function setDirty(v) {
    state.dirty = v;
    $("#dirtyFlag").hidden = !v;
    $("#saveBtn").disabled = !v || !state.currentFile;
  }

  function decorate(findings) {
    if (!cm) return;
    cm.operation(() => {
      cm.clearGutter("cp-gutter");
      const sevClasses = ["critical", "high", "medium", "low", "info"];
      cm.eachLine((lh) => {
        sevClasses.forEach((s) => cm.removeLineClass(lh, "background", "cm-issue-" + s));
      });
      const byLine = {};
      (findings || []).forEach((f) => {
        const cur = byLine[f.line];
        if (!cur || (RANK[f.severity] || 0) > (RANK[cur.severity] || 0)) byLine[f.line] = f;
      });
      Object.keys(byLine).forEach((ln) => {
        const f = byLine[ln];
        const idx = Number(ln) - 1;
        if (idx < 0 || idx >= cm.lineCount()) return;
        cm.addLineClass(idx, "background", "cm-issue-" + f.severity);
        const dot = document.createElement("div");
        dot.className = "gm " + f.severity;
        dot.textContent = "!";
        dot.title = `[${SEV_LABEL[f.severity] || ""}] ${f.title}`;
        dot.onclick = (e) => { e.stopPropagation(); selectIssue(f.uid, true); };
        cm.setGutterMarker(idx, "cp-gutter", dot);
      });
    });
  }

  function gotoLine(ln, flash) {
    if (!cm) return;
    const idx = Math.max(0, Number(ln) - 1);
    cm.setCursor({ line: idx, ch: 0 });
    cm.scrollIntoView({ line: idx, ch: 0 }, 140);
    if (flash) {
      const h = cm.getLineHandle(idx);
      if (h) {
        cm.addLineClass(h, "background", "cm-flash");
        setTimeout(() => cm.removeLineClass(h, "background", "cm-flash"), 1200);
      }
    }
    cm.focus();
  }

  // ------------------------------ 文件树 ------------------------------
  function countFiles(node) {
    if (!node) return 0;
    if (node.type === "file") return 1;
    return (node.children || []).reduce((n, c) => n + countFiles(c), 0);
  }

  function nodeHtml(n) {
    if (n.type === "file") {
      const active = n.path === state.currentFile ? " active" : "";
      return `<div class="node file${active}" data-path="${esc(n.path)}" title="${esc(n.path)}">
        <span class="chev"></span><span class="icon">◦</span>
        <span class="name">${esc(n.name)}</span>
        ${n.total ? `<span class="badge ${n.worst || "low"}">${n.total}</span>` : ""}
      </div>`;
    }
    const col = state.collapsed.has(n.path);
    return `<div class="node dir" data-dir="${esc(n.path)}">
        <span class="chev">${col ? "▸" : "▾"}</span><span class="icon">▤</span>
        <span class="name">${esc(n.name)}</span>
        ${n.total ? `<span class="badge ${n.worst || "low"}">${n.total}</span>` : ""}
      </div>
      <div class="children"${col ? " hidden" : ""}>${(n.children || []).map(nodeHtml).join("")}</div>`;
  }

  function renderTree() {
    const el = $("#tree");
    if (!state.tree || !state.tree.children.length) {
      el.innerHTML = '<div class="list-empty">没有扫到可分析的文件</div>';
      $("#fileCount").textContent = "0";
      return;
    }
    el.innerHTML = state.tree.children.map(nodeHtml).join("");
    $("#fileCount").textContent = String(countFiles(state.tree));
  }

  // ------------------------------ 风险清单 ------------------------------
  function renderStats(stats, score) {
    state.stats = stats;
    state.score = score;
    if (!stats) return;
    $("#scorecard").style.display = "";
    const sc = score || { score: 100, grade: "A" };
    const hue = sc.score >= 90 ? "#12855a" : sc.score >= 75 ? "#2f6feb"
      : sc.score >= 60 ? "#b8860b" : sc.score >= 40 ? "#dd5a11" : "#c22b52";
    $("#gauge").style.background = `conic-gradient(${hue} ${sc.score * 3.6}deg, #eef1f7 0deg)`;
    const num = $("#scoreNum");
    num.textContent = String(sc.score);
    num.style.color = hue;
    $("#gradeText").textContent = sc.grade;
    $("#gradeText").style.color = hue;
    const hint = sc.grade === "A" ? "未发现明显风险"
      : sc.grade === "B" ? "存在少量需要确认的点"
      : sc.grade === "C" ? "存在多个可利用风险"
      : "存在高危/严重问题，建议优先修复";
    $("#scoreHint").textContent = hint;

    const map = { critical: stats.critical || 0, high: stats.high || 0,
      medium: stats.medium || 0, low: stats.low || 0 };
    document.querySelectorAll("#sevStats > div").forEach((d) => {
      const s = d.dataset.sev;
      d.querySelector("b").textContent = String(map[s]);
      d.classList.toggle("off", state.sevFilter.size > 0 && !state.sevFilter.has(s));
    });
    $("#issueCount").textContent = String(stats.total || 0);
  }

  function visibleFindings() {
    let list = state.findings.slice();
    if (state.onlyFile && state.currentFile) list = list.filter((f) => f.file === state.currentFile);
    if (state.sevFilter.size) list = list.filter((f) => state.sevFilter.has(f.severity));
    return list;
  }

  function issueHtml(f) {
    const sel = f.uid === state.selectedUid ? " sel" : "";
    const conf = { high: "高", medium: "中", low: "低" }[f.confidence] || "中";
    return `<div class="issue sev-${f.severity}${sel}" data-uid="${esc(f.uid)}" data-file="${esc(f.file)}" data-line="${f.line}">
      <div class="row1">
        <span class="sevtag ${f.severity}">${SEV_LABEL[f.severity] || f.severity}</span>
        <span class="title" title="${esc(f.title)}">${esc(f.title)}</span>
      </div>
      <div class="loc">${esc(f.file)}:${f.line}</div>
      ${f.snippet ? `<div class="snippet">${esc(f.snippet)}</div>` : ""}
      <div class="detail">
        <span class="k">风险说明</span>${esc(f.message)}
        ${f.fix ? `<span class="k">修复建议</span><div class="fix">${esc(f.fix)}</div>` : ""}
        <div class="meta-tags">
          <span>${esc(f.rule_id)}</span>${f.cwe ? `<span>${esc(f.cwe)}</span>` : ""}
          <span>置信度 ${conf}</span><span>${f.engine === "ast" ? "AST 语义" : f.engine === "file" ? "文件级" : "模式匹配"}</span>
        </div>
        <div class="acts">
          <button data-act="goto">定位到该行</button>
          <button data-act="ignore">标记为误报</button>
        </div>
      </div>
    </div>`;
  }

  function renderIssues() {
    const list = visibleFindings();
    const box = $("#issueList");
    if (!list.length) {
      box.textContent = "";
      const empty = document.createElement("div");
      empty.className = "list-empty";
      empty.textContent = state.findings.length
        ? "当前筛选条件下没有问题" : "没有发现风险，或尚未扫描";
      box.appendChild(empty);
      return;
    }
    box.innerHTML = list.map(issueHtml).join("");
    const sel = box.querySelector(".issue.sel");
    if (sel) sel.scrollIntoView({ block: "nearest" });
  }

  function selectIssue(uid, jump) {
    state.selectedUid = uid;
    const f = state.findings.find((x) => x.uid === uid);
    if (!f) return;
    renderIssues();
    if (jump) openFile(f.file, f.line);
  }

  // ------------------------------ 打开与保存 ------------------------------
  async function openFile(path, line) {
    if (!path || !state.root) return;
    if (state.dirty && path !== state.currentFile) {
      if (!confirm("当前文件有未保存的修改，确定要切换吗？")) return;
    }
    const res = await getJSON(`/api/file?root=${encodeURIComponent(state.root)}&path=${encodeURIComponent(path)}`);
    if (!res.ok) { toast(res.error || "打开失败", true); return; }

    state.currentFile = path;
    state.currentFileSnapshot = path;
    state.liveFindings = null;
    state.suppressChange = true;
    cm.setValue(res.content);
    state.suppressChange = false;
    cm.setOption("mode", res.mode || "null");
    cm.clearHistory();
    setDirty(false);

    const nameEl = $("#currentFile");
    nameEl.textContent = path;
    nameEl.className = "file";
    $("#statusLang").textContent = `${res.language} · ${res.lines} 行 · ${res.mtime}`;

    decorate(res.findings || []);
    renderTree();
    if (line) gotoLine(line, true);
    else { cm.setCursor({ line: 0, ch: 0 }); cm.scrollTo(0, 0); }

    if (state.selectedUid) renderIssues();
  }

  async function saveFile() {
    if (!state.currentFile || !state.root) return;
    const content = cm.getValue();
    $("#saveBtn").disabled = true;
    const res = await postJSON("/api/file", {
      root: state.root, path: state.currentFile, content,
    });
    if (!res.ok) {
      toast(res.error || "保存失败", true);
      $("#saveBtn").disabled = false;
      return;
    }
    setDirty(false);
    state.liveFindings = null;
    const others = state.findings.filter((f) => f.file !== state.currentFile);
    state.findings = others.concat(res.findings || []);
    sortFindings();
    if (res.tree) state.tree = res.tree;
    if (res.stats) { renderStats(res.stats, res.score); }
    decorate(res.findings || []);
    renderTree();
    renderIssues();
    setStatus(`已保存并复扫 ${res.saved_at || ""}`, true);
    const n = (res.findings || []).length;
    toast(n ? `已保存 · 该文件仍有 ${n} 个问题` : "已保存 · 该文件未检出问题");
  }

  function sortFindings() {
    state.findings.sort((a, b) =>
      (RANK[b.severity] - RANK[a.severity]) || a.file.localeCompare(b.file) || a.line - b.line);
  }

  // ------------------------------ 扫描 ------------------------------
  async function startScan(pathOverride) {
    const path = (pathOverride || $("#rootInput").value || "").trim();
    if (!path) { toast("请先填写项目路径", true); return; }
    if (state.scanning) return;

    state.root = path;
    localStorage.setItem("cp.root", path);
    state.scanning = true;
    state.findings = [];
    state.selectedUid = "";
    state.currentFile = "";
    $("#scanBtn").disabled = true;
    $("#scanBtn").textContent = "扫描中…";
    $("#emptyState").style.display = "none";
    $("#progressbar").classList.add("active");
    setHint("正在发现文件…");

    const skipVendor = $("#skipVendor").checked;
    localStorage.setItem("cp.skipVendor", skipVendor ? "1" : "0");
    const res = await postJSON("/api/scan", { path, skip_vendor: skipVendor });
    if (!res.ok) {
      state.scanning = false;
      $("#scanBtn").disabled = false;
      $("#scanBtn").textContent = "开始扫描";
      $("#progressbar").classList.remove("active");
      setHint("");
      toast(res.error || "扫描失败", true);
      return;
    }
    pollTask(res.task_id);
  }

  function setHint(text) {
    const el = $("#scanHint");
    el.textContent = text || "";
    el.classList.toggle("show", !!text);
  }

  async function pollTask(taskId) {
    const timer = setInterval(async () => {
      const t = await getJSON(`/api/task/${taskId}`);
      if (!t.ok) { clearInterval(timer); finishScan(); return; }
      if (t.status === "running") {
        const pct = t.total ? Math.round((t.done / t.total) * 100) : 4;
        $("#bar").style.width = pct + "%";
        setHint(t.stage === "discover" ? "正在发现文件…"
          : `正在分析 ${t.done}/${t.total} · ${t.current || ""}`);
        return;
      }
      clearInterval(timer);
      if (t.status === "error") {
        toast(t.error || "扫描异常", true);
        finishScan();
        return;
      }
      $("#bar").style.width = "100%";
      applyResult(t.result);
      setTimeout(() => { $("#bar").style.width = "0"; $("#progressbar").classList.remove("active"); }, 500);
      finishScan();
    }, 260);
  }

  function finishScan() {
    state.scanning = false;
    $("#scanBtn").disabled = false;
    $("#scanBtn").textContent = "重新扫描";
    setHint("");
  }

  function applyResult(result) {
    state.root = result.root;
    state.tree = result.tree;
    state.findings = result.findings || [];
    sortFindings();
    state.selectedUid = "";
    $("#emptyState").style.display = "none";
    renderTree();
    renderStats(result.stats, result.score);
    renderIssues();
    $("#exportHtml").disabled = false;
    $("#exportMd").disabled = false;

    const s = result.stats || {};
    setStatus(`扫描完成 · ${result.files_total} 个文件 · 耗时 ${result.duration_ms} ms`, true);
    toast(`扫描完成：${s.critical || 0} 严重 / ${s.high || 0} 高危 / ${s.medium || 0} 中危 / ${s.low || 0} 低危`);

    // 自动打开风险最高的问题所在文件（优先源码文件，而不是配置文件）
    if (state.findings.length) {
      const isCode = (p) => /\.(py|pyw|js|mjs|cjs|ts|tsx|jsx|php|java|go|rb|sh)$/i.test(p);
      const pick = state.findings.find((f) => isCode(f.file)) || state.findings[0];
      state.selectedUid = pick.uid;
      openFile(pick.file, pick.line);
      renderIssues();
    }
  }

  // ------------------------------ 目录选择 ------------------------------
  let browsePath = "";

  async function browse(path) {
    const res = await postJSON("/api/browse", { path: path || browsePath || state.root || "" });
    if (!res.ok) { toast(res.error || "无法访问", true); return; }
    browsePath = res.path;
    $("#dirPath").textContent = res.path;
    $("#dirDrives").innerHTML = (res.drives || []).map((d) =>
      `<button data-drive="${esc(d)}">${esc(d)}</button>`).join("")
      + `<button data-drive="${esc(res.home)}">主目录</button>`;
    $("#dirList").innerHTML = (res.dirs || []).map((d) =>
      `<div class="row" data-dir="${esc(d.path)}">
         <span>▤</span><span style="flex:1">${esc(d.name)}</span>
         ${d.project ? '<span class="tag">项目</span>' : ""}
       </div>`).join("") || '<div class="list-empty">没有子目录</div>';
    $("#dirOverlay").classList.add("show");
  }

  // ------------------------------ 事件绑定 ------------------------------
  function bind() {
    $("#scanBtn").addEventListener("click", () => startScan());
    $("#rootInput").addEventListener("keydown", (e) => { if (e.key === "Enter") startScan(); });
    $("#emptyScan").addEventListener("click", () => startScan());

    $("#browseBtn").addEventListener("click", () => browse($("#rootInput").value || state.root));

    $("#dirClose").addEventListener("click", () => $("#dirOverlay").classList.remove("show"));
    $("#dirOverlay").addEventListener("click", (e) => {
      if (e.target === $("#dirOverlay")) $("#dirOverlay").classList.remove("show");
    });
    $("#dirDrives").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-drive]");
      if (b) browse(b.dataset.drive);
    });
    $("#dirList").addEventListener("click", (e) => {
      const row = e.target.closest(".row[data-dir]");
      if (row) browse(row.dataset.dir);
    });
    $("#dirUp").addEventListener("click", () => {
      const p = browsePath.replace(/[\\/][^\\/]*$/, "");
      if (p && p !== browsePath) browse(p);
    });
    $("#dirHome").addEventListener("click", () => browse("~"));
    $("#dirPick").addEventListener("click", () => {
      $("#rootInput").value = browsePath;
      $("#dirOverlay").classList.remove("show");
      startScan(browsePath);
    });

    // 文件树
    $("#tree").addEventListener("click", (e) => {
      const fileNode = e.target.closest(".node.file");
      if (fileNode) { openFile(fileNode.dataset.path); return; }
      const dirNode = e.target.closest(".node.dir");
      if (dirNode) {
        const p = dirNode.dataset.dir;
        if (state.collapsed.has(p)) state.collapsed.delete(p);
        else state.collapsed.add(p);
        renderTree();
      }
    });
    $("#collapseAll").addEventListener("click", () => {
      if (!state.tree) return;
      const all = new Set();
      (function walk(n) { if (n.type === "dir" && n.path) all.add(n.path); (n.children || []).forEach(walk); })(state.tree);
      state.collapsed = all.size === state.collapsed.size ? new Set() : all;
      renderTree();
    });

    // 风险清单
    $("#issueList").addEventListener("click", async (e) => {
      const btn = e.target.closest("button[data-act]");
      const card = e.target.closest(".issue");
      if (!card) return;
      const uid = card.dataset.uid;
      if (btn) {
        if (btn.dataset.act === "goto") {
          selectIssue(uid, true);
        } else if (btn.dataset.act === "ignore") {
          const res = await postJSON("/api/ignore", { root: state.root, uid });
          if (!res.ok) { toast(res.error || "操作失败", true); return; }
          state.findings = state.findings.filter((f) => f.uid !== uid);
          if (res.tree) state.tree = res.tree;
          renderStats(res.stats, res.score);
          renderTree();
          renderIssues();
          toast("已标记为误报");
        }
        return;
      }
      selectIssue(uid, true);
    });

    $("#sevStats").addEventListener("click", (e) => {
      const d = e.target.closest("div[data-sev]");
      if (!d) return;
      const s = d.dataset.sev;
      if (state.sevFilter.has(s)) state.sevFilter.delete(s);
      else state.sevFilter.add(s);
      renderStats(state.stats, state.score);
      renderIssues();
    });

    $("#onlyFile").addEventListener("click", () => {
      state.onlyFile = !state.onlyFile;
      $("#onlyFile").classList.toggle("on", state.onlyFile);
      $("#onlyFile").textContent = state.onlyFile ? "显示全部" : "仅当前文件";
      renderIssues();
    });

    $("#saveBtn").addEventListener("click", saveFile);

    $("#exportHtml").addEventListener("click", () => {
      if (!state.root) return;
      window.open(`/api/report?root=${encodeURIComponent(state.root)}&fmt=html`, "_blank");
    });
    $("#exportMd").addEventListener("click", async () => {
      if (!state.root) return;
      const r = await fetch(`/api/report?root=${encodeURIComponent(state.root)}&fmt=md`);
      const text = await r.text();
      const blob = new Blob([text], { type: "text/markdown;charset=utf-8" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "codeproof-report.md";
      a.click();
      URL.revokeObjectURL(a.href);
    });

    // 示例项目
    const loadSample = async () => {
      const h = await getJSON("/api/health");
      if (!h.ok) return;
      $("#rootInput").value = h.sample;
      startScan(h.sample);
    };
    $("#sampleBtn").addEventListener("click", loadSample);
    $("#emptySample").addEventListener("click", loadSample);

    window.addEventListener("beforeunload", (e) => {
      if (state.dirty) { e.preventDefault(); e.returnValue = ""; }
    });
  }

  // ------------------------------ 启动 ------------------------------
  document.addEventListener("DOMContentLoaded", () => {
    initEditor();
    bind();
    const saved = localStorage.getItem("cp.root");
    if (saved) $("#rootInput").value = saved;
    $("#skipVendor").checked = localStorage.getItem("cp.skipVendor") !== "0";
    setStatus("就绪");

    // 支持通过 URL 直接指定项目：/?path=E:/my-project
    const auto = new URLSearchParams(location.search).get("path");
    if (auto) {
      $("#rootInput").value = auto;
      startScan(auto);
    } else if (localStorage.getItem("cp.autoscan") === "1") {
      // 同一会话内刷新后自动复扫上次项目
      localStorage.removeItem("cp.autoscan");
      if (saved) startScan(saved);
    }
  });
})();
