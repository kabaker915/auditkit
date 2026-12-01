#!/usr/bin/env bash
# auditkit 快捷启动
#   bash run.sh                     扫描自带靶场
#   bash run.sh /path/to/project    扫描指定目录
#   bash run.sh . -s high           额外参数原样透传
set -e
cd "$(dirname "$0")"

PY=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
        if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
            PY="$candidate"
            break
        fi
    fi
done

if [ -z "$PY" ]; then
    echo "[x] 未找到 Python 3.9+，请先安装：" >&2
    echo "    sudo apt install -y python3     # Debian/Ubuntu" >&2
    echo "    sudo yum install -y python3     # CentOS/RHEL" >&2
    exit 2
fi

TARGET="examples/vulnerable_demo"
if [ "$#" -gt 0 ] && [ "${1#-}" = "$1" ]; then
    TARGET="$1"
    shift
fi

exec "$PY" auditkit.py scan "$TARGET" "$@"
