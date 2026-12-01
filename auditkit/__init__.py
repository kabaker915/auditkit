"""auditkit · 多语言静态代码审计工具。

能力：
  - 规则匹配：内置 70+ 条 OWASP/CWE 规则，支持外部 JSON/YAML 规则扩展
  - 污点分析：Python 请求参数 → 危险函数的数据流追踪，支持跨函数一层
  - 凭证检测：云厂商密钥、私钥、连接串、高熵字符串
  - 依赖扫描：PyPI/npm/Maven/Go/RubyGems/Packagist 清单比对已知漏洞
  - 报告输出：Markdown / HTML / JSON / SARIF / CSV
  - 工程集成：基线、忽略标记、退出码、并发扫描
"""
from __future__ import annotations

from .models import Finding, ScanResult, Severity, __version__

__all__ = ["Finding", "ScanResult", "Severity", "__version__", "audit"]


def audit(path: str = ".", **options) -> ScanResult:
    """编程接口：audit("src") 返回 ScanResult。

    可传入 Config 支持的同名参数，例如
    audit("src", min_severity="high", enable_sca=False)。
    """
    from .config import Config
    from .scanner import Auditor, ScanOptions

    config = Config()
    for key, value in options.items():
        if hasattr(config, key):
            setattr(config, key, value)
    result = Auditor(ScanOptions(roots=[path], config=config)).run()
    return result.result
