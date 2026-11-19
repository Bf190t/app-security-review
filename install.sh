#!/bin/bash
# app-security-review installer · https://github.com/Bf190t/app-security-review
# Idea and workflow: Bf190t. SPDX-License-Identifier: MIT
#
# 把 skills/app-security-review 复制到 Claude Code 和/或 Codex 的 skills 目录。
# Copies skills/app-security-review into the Claude Code and/or Codex skills folder.
#
#   ./install.sh            Claude Code  (~/.claude/skills/app-security-review)
#   ./install.sh --codex    Codex        (~/.codex/skills/app-security-review)
#   ./install.sh --all      both
#
# 已有旧版时先移到 skills 目录外的 skill-backups/ 里备份，不删除、不覆盖。
# An existing copy is moved to skill-backups/ (outside the skills folder) first, never deleted.
set -euo pipefail

SOURCE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/skills/app-security-review"
NAME="app-security-review"

if [ ! -f "$SOURCE/SKILL.md" ]; then
    echo "找不到 $SOURCE/SKILL.md，请在仓库根目录运行。/ Run this from the repository root." >&2
    exit 1
fi

if [ $# -gt 1 ]; then
    echo "只接受一个参数 / only one option at a time  (用 / use --help)" >&2
    exit 2
fi
case "${1:-}" in
    ""|--claude) roots=("$HOME/.claude") ;;
    --codex)     roots=("$HOME/.codex") ;;
    --all)       roots=("$HOME/.claude" "$HOME/.codex") ;;
    -h|--help)   sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "不认识的参数 / unknown option: $1  (用 / use --help)" >&2; exit 2 ;;
esac

SOURCE_REAL="$(CDPATH= cd -- "$SOURCE" && pwd -P)"
# 先把所有目标都检查一遍，免得 --all 装到一半才拒绝
# check every target first, so --all never stops half way
for root in "${roots[@]}"; do
    dest="$root/skills/$NAME"
    if [ -d "$dest" ]; then
        # 在装好的目录里（或它下面的克隆里）运行时，备份会把来源一起挪走，所以拒绝
        # refuse when this checkout lives inside the folder it would replace
        dest_real="$(CDPATH= cd -- "$dest" && pwd -P)"
        case "$SOURCE_REAL/" in
            "$dest_real"/*)
                echo "拒绝：要装到的 $dest 就是（或包含）这个仓库本身。请把仓库克隆到别处再运行。" >&2
                echo "Refusing: $dest is (or contains) this checkout. Clone the repository elsewhere first." >&2
                exit 1 ;;
        esac
    fi
done

for root in "${roots[@]}"; do
    dir="$root/skills"
    dest="$dir/$NAME"
    mkdir -p "$dir"
    if [ -e "$dest" ] || [ -L "$dest" ]; then
        # 备份放在 skills 目录外面，免得被当成第二个同名 skill 加载
        # keep backups outside the skills folder so they are not loaded as a second skill
        mkdir -p "$root/skill-backups"
        backup="$root/skill-backups/$NAME-$(date +%Y%m%d-%H%M%S)"
        n=1
        while [ -e "$backup" ] || [ -L "$backup" ]; do
            backup="$root/skill-backups/$NAME-$(date +%Y%m%d-%H%M%S)-$n"
            n=$((n + 1))
        done
        mv "$dest" "$backup"
        echo "旧版已备份 / previous copy moved to: $backup"
    fi
    mkdir -p "$dest"
    # 只复制 skill 本身，不带缓存 / copy the skill only, no caches
    (cd "$SOURCE" && tar --exclude='__pycache__' --exclude='.DS_Store' -cf - .) | (cd "$dest" && tar -xf -)
    echo "已安装 / installed: $dest"
done

cat <<'MSG'

装好了。可以先跑一次自测：python3 <上面装好的目录>/scripts/selftest_scan.py（还有 selftest_stage.py、selftest_merge.py）
重开一个会话，直接说"给这个项目做一次安全审查，先告诉我你打算怎么查"即可。
Done. Start a new session and ask, e.g. "Do a security review of this project. Tell me your plan first."
只审查你自己的代码和本机服务 / Only for code and local services you own.
MSG
