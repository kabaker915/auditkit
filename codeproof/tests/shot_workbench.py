"""浏览器端截图：打开工作台 -> 自动扫描 newbee-mall -> 截全屏。

用法（需先 pip install playwright && playwright install chromium）：
    python tests/shot_workbench.py <扫描目标> <输出png>
"""
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))


def main() -> int:
    target = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.dirname(HERE)), "auditcase", "newbee-mall-master")
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "..", "shots", "workbench.png")

    import app as A

    port = 8555
    srv = A.serve(port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.8)

    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        b = p.chromium.launch(channel="chromium")
        page = b.new_page(viewport={"width": 1600, "height": 1000}, device_scale_factor=1)
        page.goto(f"http://127.0.0.1:{port}/", wait_until="networkidle")
        page.fill("#rootInput", target)
        page.click("#scanBtn")
        # 等风险清单出现条目
        page.wait_for_function(
            "() => document.querySelectorAll('#issueList .issue').length > 0", timeout=90000)
        time.sleep(1.2)
        page.screenshot(path=out, full_page=False)
        print("已截图:", os.path.abspath(out))
        b.close()
    srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
