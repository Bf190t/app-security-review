#!/usr/bin/env python3
"""Make an isolated copy of a project (code and/or data) for security testing, leaving secrets behind.

* Files are cloned (APFS `cp -c`) when possible, otherwise copied; the source is never modified.
* SQLite databases are copied with the online backup API (read-only on the source), so a running app's WAL is
  captured consistently.
* Secret locations are NOT copied: the default patterns below plus every --exclude. Matching ignores case
  (macOS file systems usually do too). --exclude accepts a name (any level), a relative path (a/b, ./a/b, */b)
  or an absolute path inside SRC.
* Safety: refuses when DST is SRC, inside SRC, contains SRC (compared by inode, so a different letter case or a
  symlink cannot fool it), is a symlink, or is an existing non-empty folder. --replace only deletes a folder that
  this script created earlier (it carries the marker file .stage_copy_marker).
* A copy is not proof that no secret is left: config files and databases may hold keys. Run the scanner on the
  copy and look at the skipped list.

usage:
  python stage_copy.py SRC DST [--exclude runtime/private --exclude '*.key'] [--replace] [--dry-run]
"""
from __future__ import annotations

import argparse
import fnmatch
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys

MARKER = '.stage_copy_marker'
DEFAULT_EXCLUDES = (
    # environment and config secrets
    '.env', '.env.*', '*.env', '.envrc', '.netrc', '.npmrc', '.pypirc', '.pgpass', '.htpasswd', '.git-credentials',
    'auth.json', '*credential*', '*secret*', '*token*.json', 'service-account*.json', '*.kdbx',
    # keys and certificates
    '*.pem', '*.key', '*.p8', '*.p12', '*.pfx', '*.jks', '*.keystore', '*.gpg', 'AuthKey_*',
    'id_rsa*', 'id_dsa*', 'id_ecdsa*', 'id_ed25519*', '*.keychain*', '*.keychain-db',
    # home-style secret folders and browser profiles
    '.ssh', '.gnupg', '.aws', '.azure', '.kube', '.docker', '.config/gcloud', 'Cookies', 'Cookies-journal',
    'Login Data*', 'Web Data*', 'Local State', 'cookies*',
    # not useful in a test copy
    '.git', '__pycache__', 'node_modules', '.venv', 'venv',
)
SQLITE_SUFFIXES = ('.sqlite', '.sqlite3', '.db')


def normalise_patterns(patterns, src):
    out = []
    for raw in patterns:
        pattern = str(raw).strip()
        if not pattern:
            continue
        if os.path.isabs(pattern):
            path = Path(pattern).resolve()
            try:
                pattern = path.relative_to(src).as_posix()
            except ValueError:
                raise SystemExit(f'--exclude {raw} 不在源目录 {src} 里面')
        while pattern.startswith('./'):
            pattern = pattern[2:]
        out.append(pattern.strip('/').lower())
    return out


def excluded(rel, patterns):
    rel = rel.lower()
    parts = rel.split('/')
    prefixes = ['/'.join(parts[:i]) for i in range(1, len(parts) + 1)]
    for pattern in patterns:
        if '/' in pattern:
            if any(fnmatch.fnmatchcase(p, pattern) or fnmatch.fnmatchcase(p, '*/' + pattern) for p in prefixes):
                return True
        elif any(fnmatch.fnmatchcase(part, pattern) for part in parts):
            return True
    return False


def same_or_inside(a, b):
    """True when a is b or inside b (by device and inode, so case and symlinks do not matter)."""
    try:
        target = os.stat(b)
    except OSError:
        return False
    current = a
    while True:
        try:
            st = os.stat(current)
            if (st.st_dev, st.st_ino) == (target.st_dev, target.st_ino):
                return True
        except OSError:
            pass
        parent = current.parent
        if parent == current:
            return False
        current = parent


def clone(src, dst):
    dst.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform == 'darwin':
        if subprocess.run(['/bin/cp', '-c', '-p', str(src), str(dst)], capture_output=True).returncode == 0:
            return
    shutil.copy2(src, dst)


def copy_sqlite(src, dst):
    dst.parent.mkdir(parents=True, exist_ok=True)
    source = sqlite3.connect(src.resolve().as_uri() + '?mode=ro', uri=True, timeout=10)
    target = sqlite3.connect(str(dst))
    try:
        source.execute('SELECT count(*) FROM sqlite_master').fetchone()     # not a database -> DatabaseError
        source.backup(target)
    finally:
        target.close()
        source.close()
    os.chmod(dst, 0o600)


def check_destination(src, dst, replace, dry_run):
    if dst.is_symlink():
        raise SystemExit(f'拒绝：目标 {dst} 是符号链接。')
    resolved = dst.resolve()
    if same_or_inside(resolved, src) or same_or_inside(src, resolved) or (dst.exists() and same_or_inside(src, dst)):
        raise SystemExit('拒绝：目标和源目录相同或互相包含（按文件系统身份比较，大小写不同也算）。')
    # also check the nearest existing ancestor of a not-yet-existing destination
    probe = resolved
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    if same_or_inside(probe, src):
        raise SystemExit('拒绝：目标在源目录里面。')
    if dst.exists():
        if not dst.is_dir():
            raise SystemExit(f'拒绝：目标 {dst} 已存在而且不是文件夹。')
        if any(dst.iterdir()):
            if not replace:
                raise SystemExit(f'目标已存在且不是空的：{dst}（要重建由本脚本建过的副本，请加 --replace）')
            if not (dst / MARKER).is_file():
                raise SystemExit(f'拒绝 --replace：{dst} 不是本脚本建的副本（没有 {MARKER}），不会删除它。')
            if not dry_run:
                shutil.rmtree(dst)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Isolated copy of a project for security testing (secrets left out)')
    parser.add_argument('src', type=Path)
    parser.add_argument('dst', type=Path)
    parser.add_argument('--exclude', action='append', default=[], help='extra pattern: a name (any level), a/b, */b, or an absolute path inside SRC')
    parser.add_argument('--no-default-excludes', action='store_true', help='do NOT apply the default secret patterns')
    parser.add_argument('--replace', action='store_true', help='recreate a copy this script made before')
    parser.add_argument('--dry-run', action='store_true', help='only list what would be copied / skipped')
    args = parser.parse_args(argv)
    src = args.src.resolve()
    if not src.is_dir():
        print(f'源目录不存在：{src}', file=sys.stderr)
        return 2
    try:
        check_destination(src, args.dst.absolute(), args.replace, args.dry_run)
    except SystemExit as exc:
        print(exc, file=sys.stderr)
        return 2
    dst = args.dst.absolute()
    patterns = normalise_patterns(list(args.exclude) + ([] if args.no_default_excludes else list(DEFAULT_EXCLUDES)), src)
    copied = skipped = dbs = 0
    skipped_list = []
    if not args.dry_run:
        dst.mkdir(parents=True, exist_ok=True)
        (dst / MARKER).write_text(f'stage copy of {src}\n', encoding='utf-8')
    for path in sorted(src.rglob('*')):
        rel = path.relative_to(src).as_posix()
        if excluded(rel, patterns):
            skipped += 1
            if not any(rel.startswith(s + '/') for s in skipped_list):
                skipped_list.append(rel)
            continue
        if path.is_symlink() or not path.is_file():
            continue
        if path.name.endswith(('-wal', '-shm', '-journal')):
            continue                                   # captured by the backup API copy of the database itself
        target = dst / rel
        if args.dry_run:
            copied += 1
            continue
        if path.suffix.lower() in SQLITE_SUFFIXES:
            try:
                copy_sqlite(path, target)
                dbs += 1
                continue
            except sqlite3.DatabaseError:
                pass                                   # not really SQLite: plain copy
        clone(path, target)
        copied += 1
    print(f'{"（演练）" if args.dry_run else ""}复制 {copied} 个文件、{dbs} 个数据库到 {dst}；按规则跳过 {skipped} 项。')
    if skipped_list:
        shown = skipped_list[:30]
        print('跳过的项目：' + '、'.join(shown) + (f' 等 {len(skipped_list)} 项' if len(skipped_list) > 30 else ''))
    print('提醒：跳过规则只认文件名和路径。配置文件和数据库里如果存着密钥，要另外确认；'
          '复制后请对副本跑一次 security_scan.py --include-tests，并让被测程序在副本里自己生成测试密钥。')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
