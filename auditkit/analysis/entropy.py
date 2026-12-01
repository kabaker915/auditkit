"""信息熵计算：识别"看起来随机"的字符串，用于凭证检测。"""
from __future__ import annotations

import math
import re
from collections import Counter

# 匹配引号内的候选串，长度至少 8，允许 base64/hex/urlsafe 字符集
_QUOTED_RE = re.compile(r"[\"']([A-Za-z0-9+/=_\-\.]{8,})[\"']")

# 熵值达标但明显不是凭证的样本：URL、路径、类名、常见词
_NOISE_PATTERNS = [
    re.compile(r"^[a-z0-9_\-]+\.(?:com|cn|org|net|io|dev|local)$", re.I),
    re.compile(r"^[A-Z][a-z]+(?:[A-Z][a-z]+)+$"),          # CamelCase 标识符
    re.compile(r"^(?:application|text|image|video|multipart)/", re.I),
    re.compile(r"^\d{4}-\d{2}-\d{2}"),
]


def shannon_entropy(value: str) -> float:
    """香农熵（bit/字符）。随机 base64 通常在 4.5 以上，英文单词约 3.0-3.8。"""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def is_noise(value: str) -> bool:
    for pattern in _NOISE_PATTERNS:
        if pattern.search(value):
            return True
    # 单一字符重复（如 aaaaaaaa、00000000）
    if len(set(value)) <= 2:
        return True
    return False


def high_entropy_strings(line: str, threshold: float = 3.5) -> list[tuple[str, int]]:
    """返回行内超过熵阈值的候选串及其列偏移。"""
    results: list[tuple[str, int]] = []
    for match in _QUOTED_RE.finditer(line):
        value = match.group(1)
        if is_noise(value):
            continue
        if shannon_entropy(value) >= threshold:
            results.append((value, match.start(1)))
    return results


def looks_random_secret(value: str, min_entropy: float = 3.3, min_length: int = 16) -> bool:
    """综合长度与熵判断一个串是否像密钥。"""
    if len(value) < min_length:
        return False
    if is_noise(value):
        return False
    # 需要有数字和字母混合，纯字母多半是单词或常量
    has_digit = any(ch.isdigit() for ch in value)
    has_alpha = any(ch.isalpha() for ch in value)
    if not (has_digit and has_alpha):
        return False
    return shannon_entropy(value) >= min_entropy
