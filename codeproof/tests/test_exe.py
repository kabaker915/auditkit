"""实机验证 exe：启动 -> 确认弹的是「启动面板」-> 截图 -> 关闭。

用法（Git Bash / PowerShell 均可）：
    <python> tests/test_exe.py
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from ctypes import wintypes

from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXE = os.path.join(ROOT, "dist", "CodeProof.exe")
SHOT = os.path.join(ROOT, "shots", "exe-launcher.png")

user32 = ctypes.windll.user32
gdi32 = ctypes.windll.gdi32
EnumProc = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)


class BIH(ctypes.Structure):
    _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG),
                ("biHeight", wintypes.LONG), ("biPlanes", wintypes.WORD),
                ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
                ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG),
                ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD),
                ("biClrImportant", wintypes.DWORD)]


def find_windows(keyword: str = "CodeProof") -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []

    def cb(hwnd, _):
        n = user32.GetWindowTextLengthW(hwnd)
        if n:
            buf = ctypes.create_unicode_buffer(n + 1)
            user32.GetWindowTextW(hwnd, buf, n + 1)
            if keyword in buf.value:
                hits.append((hwnd, buf.value))
        return True

    user32.EnumWindows(EnumProc(cb), 0)
    return hits


def capture(hwnd: int, path: str) -> bool:
    rect = wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rect))
    w, h = rect.right - rect.left, rect.bottom - rect.top
    if w <= 0 or h <= 0:
        return False
    hdc = user32.GetWindowDC(hwnd)
    mdc = gdi32.CreateCompatibleDC(hdc)
    bmp = gdi32.CreateCompatibleBitmap(hdc, w, h)
    gdi32.SelectObject(mdc, bmp)
    user32.PrintWindow(hwnd, mdc, 2)
    bi = BIH(ctypes.sizeof(BIH), w, -h, 1, 32, 0, 0, 0, 0, 0, 0)
    buf = ctypes.create_string_buffer(w * h * 4)
    gdi32.GetDIBits(mdc, bmp, 0, h, buf, ctypes.byref(bi), 0)
    Image.frombuffer("RGBA", (w, h), buf, "raw", "BGRA", 0, 1).convert("RGB").save(path)
    gdi32.DeleteObject(bmp)
    gdi32.DeleteDC(mdc)
    user32.ReleaseDC(hwnd, hdc)
    return True


def main() -> int:
    if not os.path.exists(EXE):
        print("找不到 exe：", EXE)
        return 1

    proc = subprocess.Popen([EXE], cwd=os.path.dirname(EXE))
    deadline = time.time() + 25
    wins: list[tuple[int, str]] = []
    while time.time() < deadline:
        wins = find_windows()
        if wins:
            break
        time.sleep(0.4)

    if wins:
        print("[1] 发现窗口:", wins)
        hwnd, title = wins[0]
        user32.ShowWindow(hwnd, 5)
        user32.SetForegroundWindow(hwnd)
        time.sleep(1.2)
        print("[2] 截图:", capture(hwnd, SHOT), SHOT)
        print("[3] 窗口标题为「启动」而非工作台:", "启动" in title)
        user32.PostMessageW(hwnd, 0x0010, 0, 0)      # WM_CLOSE
        time.sleep(1.0)
    else:
        print("[x] 25 秒内没有出现启动面板")

    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    print("[4] 进程已退出")
    return 0 if wins else 2


if __name__ == "__main__":
    sys.exit(main())
