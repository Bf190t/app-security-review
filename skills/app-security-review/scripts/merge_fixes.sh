#!/bin/sh
# usage: merge_fixes.sh BASE MERGED FIX_DIR...
# 把几组修复三方合并到一起。真正的逻辑在同目录的 merge_fixes.py（说明、退出码都写在那里）。
# Three-way merges several fix copies of BASE into MERGED; see merge_fixes.py for details and exit codes.
# 用 PYTHON 环境变量可以指定解释器（Python 3.9+）。
case "$0" in
    */*) here=${0%/*} ;;
    *) here=. ;;
esac
if [ ! -f "$here/merge_fixes.py" ]; then
    echo "找不到 $here/merge_fixes.py / merge_fixes.py not found next to $0" >&2
    exit 2
fi
exec "${PYTHON:-python3}" -I "$here/merge_fixes.py" "$@"
