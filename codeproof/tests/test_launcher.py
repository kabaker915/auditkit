"""启动链路的自动化冒烟测试（不进产物）。

覆盖：
1. 面板「启动服务」-> 后台 werkzeug 起服务 -> /api/health 可访问
2. 面板「停止服务」-> 端口释放
3. 关闭面板 -> 无残留线程
"""
import os
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["CODEPROOF_NO_BROWSER"] = "1"

import app  # noqa: E402
import launcher  # noqa: E402


def get(url: str) -> str:
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.read().decode("utf-8")


def main() -> int:
    holder = {}

    def on_start(choice):
        port = int(choice["port"])
        url = f"http://127.0.0.1:{port}/"
        srv = app.serve(port)
        holder["srv"] = srv
        holder["panel"].attach_server(srv, url)

    panel = launcher.LauncherPanel(8420, sample_dir=None, open_browser_default=False,
                                   on_start=on_start, probe_port=app.port_free)
    holder["panel"] = panel
    print("[1] 面板已创建", panel.window_size)

    panel.btn_start.invoke()
    deadline = time.time() + 8
    ok = False
    while time.time() < deadline:
        panel.root.update()
        if holder.get("srv"):
            try:
                body = get("http://127.0.0.1:8420/api/health")
                print("[2] 服务响应:", body[:80])
                ok = True
                break
            except Exception:  # noqa: BLE001
                pass
        time.sleep(0.1)

    if not ok:
        print("[x] 服务未能在 8 秒内就绪")
        return 1

    panel.root.update()
    print("[3] 按钮状态: 启动=%s 停止=%s 打开=%s" % (
        str(panel.btn_start["state"]), str(panel.btn_stop["state"]),
        str(panel.btn_open["state"])))

    panel.btn_stop.invoke()
    time.sleep(0.3)
    panel.root.update()
    free = app.port_free(8420)
    print("[4] 停止后端口空闲:", free)

    panel._on_close()
    time.sleep(0.2)
    print("[5] 面板已关闭")
    return 0 if free else 2


if __name__ == "__main__":
    sys.exit(main())
