#!/usr/bin/env python3
"""Self-test for stage_copy.py: secret files are left out, nothing outside the copy is ever deleted, databases are
copied consistently. Works in a throw-away temp folder only. stdlib only, offline.

usage: python selftest_stage.py        (exit code 0 = all checks passed)
"""
from __future__ import annotations

from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

STAGE = Path(__file__).resolve().parent / 'stage_copy.py'


def run(*args):
    return subprocess.run([sys.executable, str(STAGE), *map(str, args)], capture_output=True, text=True)


def main():
    checks = []

    def check(name, condition):
        checks.append((name, bool(condition)))

    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp)
        src = base / 'Proj'
        for rel, body in {'app/main.py': 'print(1)\n', 'runtime/private/owner_token': 'x', '.env': 'A=1', '.envrc': 'A=1',
                          'prod.env': 'A=1', 'keys/id_ecdsa': 'k', 'keys/AuthKey_ABC.p8': 'k', '.git-credentials': 'k',
                          'config/Secrets.json': '{}', 'config/Credentials.json': '{}', 'config/settings.json': '{}'}.items():
            (src / rel).parent.mkdir(parents=True, exist_ok=True)
            (src / rel).write_text(body, encoding='utf-8')
        db_path = src / 'data' / 'we?ird#.db'
        db_path.parent.mkdir(parents=True)
        db = sqlite3.connect(str(db_path))
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('CREATE TABLE t(x)')
        db.execute('INSERT INTO t VALUES (42)')
        db.commit()                                     # left open: the WAL holds the row

        def listing(folder):
            return sorted(p.relative_to(folder).as_posix() for p in folder.rglob('*')
                          if not p.name.endswith(('-wal', '-shm')))
        before = listing(src)

        for label, pattern in (('相对路径', 'runtime/private'), ('绝对路径', src / 'runtime' / 'private'),
                               ('./ 开头', './runtime/private'), ('*/ 开头', '*/private')):
            dst = base / f'copy-{len(checks)}'
            out = run(src, dst, '--exclude', pattern)
            files = sorted(p.relative_to(dst).as_posix() for p in dst.rglob('*') if p.is_file())
            check(f'exclude 写成{label}也生效', out.returncode == 0 and 'runtime/private/owner_token' not in files)
        check('默认跳过 .env/.envrc/prod.env/id_ecdsa/AuthKey/.git-credentials/Secrets.json（不分大小写）',
              not any(name in files for name in ('.env', '.envrc', 'prod.env', 'keys/id_ecdsa', 'keys/AuthKey_ABC.p8',
                                                  '.git-credentials', 'config/Secrets.json', 'config/Credentials.json')))
        check('普通文件照常复制', 'app/main.py' in files and 'config/settings.json' in files)
        copied_db = dst / 'data' / 'we?ird#.db'
        check('路径带 ? # 的数据库连同 WAL 里的数据一起复制',
              copied_db.is_file() and sqlite3.connect(str(copied_db)).execute('SELECT x FROM t').fetchall() == [(42,)])
        db.close()
        check('源目录里没有多出或少掉文件', listing(src) == before)

        # never delete what this script did not create
        other = base / 'thesis'
        other.mkdir()
        (other / 'thesis.docx').write_text('important', encoding='utf-8')
        out = run(src, other, '--replace')
        check('--replace 拒绝删除不是本脚本建的目录', out.returncode == 2 and (other / 'thesis.docx').is_file())
        link = base / 'link'
        link.symlink_to(other)
        out = run(src, link, '--replace')
        check('目标是符号链接时拒绝', out.returncode == 2 and (other / 'thesis.docx').is_file())
        out = run(src, base / 'proj', '--replace')            # same folder in another letter case (macOS)
        check('目标和源只差大小写时拒绝，源码还在', (src / 'app' / 'main.py').is_file() and
              (out.returncode == 2 or not (base / 'proj').samefile(src) if (base / 'proj').exists() else True))
        out = run(src, base / 'PROJ' / 'stage')
        check('目标在源目录里面（换了大小写）时拒绝', not (src / 'stage').exists())
        out = run(src, src)
        check('目标等于源时拒绝', out.returncode == 2)
        again = base / 'copy-again'
        run(src, again)
        out = run(src, again, '--replace')
        check('本脚本建的副本可以 --replace 重建', out.returncode == 0 and (again / 'app' / 'main.py').is_file())
        afile = base / 'afile'
        afile.write_text('x', encoding='utf-8')
        out = run(src, afile, '--replace')
        check('目标是普通文件时给出明确报错', out.returncode == 2 and afile.is_file())

    for name, ok in checks:
        print(('通过  ' if ok else '失败  ') + name)
    good = all(ok for _name, ok in checks)
    print('自测通过' if good else '自测失败')
    return 0 if good else 1


if __name__ == '__main__':
    raise SystemExit(main())
