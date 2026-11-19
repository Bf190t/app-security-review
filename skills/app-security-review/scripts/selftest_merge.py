#!/usr/bin/env python3
"""merge_fixes.sh / merge_fixes.py 的自测：内容三方合并、新增、删除、文件权限，以及合并不了时必须报冲突、
不能清空文件、不能写到 MERGED 外面、不能悄悄丢改动的各种情况（多数来自独立复查员的复现）。

Self-test for merge_fixes: three-way merge, new and deleted files, modes, and the cases that must be
reported as conflicts instead of losing changes. Uses only a temporary folder it creates itself.

usage: python3 selftest_merge.py
"""
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / 'merge_fixes.sh'
LINES = ''.join(f'line {i}\n' for i in range(1, 11))


def write(path: Path, data, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or path.exists():
        path.chmod(0o644) if not path.is_symlink() else None
        path.unlink()
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data)
    path.chmod(mode)


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def merge(base, merged, *fixes, shell='/bin/sh', cwd=None):
    env = {'PATH': '/usr/bin:/bin:' + os.path.dirname(sys.executable), 'PYTHON': sys.executable}
    return subprocess.run([shell, str(SCRIPT), str(base), str(merged), *map(str, fixes)],
                          capture_output=True, text=True, cwd=cwd, env=env)


def copies(root: Path, base: Path, *names: str):
    out = []
    for n in names:
        shutil.copytree(base, root / n, symlinks=True)
        out.append(root / n)
    return out


def main() -> int:
    if shutil.which('git') is None:
        print('跳过：没有 git（merge_fixes 用 git merge-file）')
        return 0
    failures = []

    def check(name: str, ok: bool) -> None:
        print(('通过 ' if ok else '失败 ') + name)
        if not ok:
            failures.append(name)

    with tempfile.TemporaryDirectory(prefix='selftest-merge-') as tmp:
        root = Path(tmp)

        # 1. 正常合并：两组改同一文件不同位置、权限、新增、删除、带空格和中文的文件名、符号链接、要跳过的文件
        d = root / 't1'
        base = d / 'base'
        write(base / 'build.sh', '#!/bin/sh\necho 1.0\n' + LINES, 0o755)
        write(base / 'app.py', LINES)
        write(base / 'tool.sh', '#!/bin/sh\necho tool\n')
        write(base / 'old.txt', 'remove me\n')
        write(base / '说明 文档.md', LINES)
        write(base / 'app.py.merge', 'a real file that must survive\n')
        fix1, fix2 = copies(d, base, 'fix1', 'fix2')
        write(fix1 / 'build.sh', '#!/bin/sh\necho 1.1\n' + LINES, 0o755)
        write(fix1 / 'app.py', LINES.replace('line 1\n', 'line 1 fixed\n'))
        (fix1 / 'old.txt').unlink()
        write(fix1 / 'new.sh', '#!/bin/sh\necho new\n', 0o755)
        os.symlink('new.sh', fix1 / 'latest.sh')
        write(fix1 / '说明 文档.md', LINES.replace('line 2\n', '第二行\n'))
        write(fix1 / '.git' / 'HEAD', 'ref: refs/heads/main\n')
        write(fix1 / '.DS_Store', b'\0\0\0\1Bud1')
        write(fix2 / 'build.sh', '#!/bin/sh\necho 1.0\n' + LINES.replace('line 10\n', 'line 10 fixed\n'), 0o755)
        (fix2 / 'old.txt').unlink()
        (fix2 / 'tool.sh').chmod(0o755)
        write(fix2 / '.git' / 'HEAD', 'ref: refs/heads/other\n')
        merged = d / 'merged'
        r = merge(base, merged, fix1, fix2)
        check('正常合并退出码 0（用 /bin/sh 运行）', r.returncode == 0)
        build = (merged / 'build.sh').read_text()
        check('两组对同一文件的改动都合进来', 'echo 1.1' in build and 'line 10 fixed' in build)
        check('合并后的 build.sh 仍可执行（755）', mode(merged / 'build.sh') == 0o755)
        check('普通文件合并后还是 644', mode(merged / 'app.py') == 0o644)
        check('只改了权限的 tool.sh 变成 755', mode(merged / 'tool.sh') == 0o755)
        check('新增文件保留可执行位', (merged / 'new.sh').exists() and mode(merged / 'new.sh') == 0o755)
        check('新增的符号链接还是链接', (merged / 'latest.sh').is_symlink() and os.readlink(merged / 'latest.sh') == 'new.sh')
        check('带空格和中文的文件名照常合并', '第二行' in (merged / '说明 文档.md').read_text())
        check('两组都删的文件被删掉', not (merged / 'old.txt').exists())
        check('项目里本来叫 *.merge 的文件没被冲掉', (merged / 'app.py.merge').read_text() == 'a real file that must survive\n')
        check('.git 和 .DS_Store 不合并', not (merged / '.git').exists() and not (merged / '.DS_Store').exists())
        check('记录写在 MERGED 外面', (d / 'merged.merge_fixes.log').exists() and not (merged / '.merge_fixes.log').exists())
        r = merge(base, d / 'merged-bash', fix1, fix2, shell='/bin/bash')
        check('用 /bin/bash 运行结果一样', r.returncode == 0 and 'line 10 fixed' in (d / 'merged-bash' / 'build.sh').read_text())

        # 2. 两组都改同一处：写冲突标记，权限保留，退出码 1
        d = root / 't2'
        base = d / 'base'
        write(base / 'run.sh', '#!/bin/sh\necho a\n', 0o755)
        fa, fb = copies(d, base, 'fixa', 'fixb')
        write(fa / 'run.sh', '#!/bin/sh\necho b\n', 0o755)
        write(fb / 'run.sh', '#!/bin/sh\necho c\n', 0o755)
        r = merge(base, d / 'merged', fa, fb)
        check('文本冲突退出码 1', r.returncode == 1 and '冲突' in r.stdout)
        check('写了冲突标记的文件仍可执行', mode(d / 'merged' / 'run.sh') == 0o755 and '<<<<<<<' in (d / 'merged' / 'run.sh').read_text())

        # 3. 一组删了、另一组改了：两种顺序都报冲突，不留空文件
        d = root / 't3'
        base = d / 'base'
        write(base / 'config.py', LINES)
        fdel, fmod = copies(d, base, 'fdel', 'fmod')
        (fdel / 'config.py').unlink()
        write(fmod / 'config.py', LINES.replace('line 3\n', 'line 3 fixed\n'))
        r = merge(base, d / 'm1', fdel, fmod)
        check('先删后改：报冲突、退出码 1', r.returncode == 1 and '删掉了 config.py' in r.stdout)
        check('先删后改：没有留下空文件', not (d / 'm1' / 'config.py').exists())
        saved = d / 'm1.conflicts' / '2-fmod' / 'config.py'
        check('先删后改：改过的版本另存了', saved.exists() and 'line 3 fixed' in saved.read_text())
        r = merge(base, d / 'm2', fmod, fdel)
        check('先改后删：报冲突、保留改过的版本', r.returncode == 1 and 'line 3 fixed' in (d / 'm2' / 'config.py').read_text())

        # 4. 二进制文件：只有一组改时直接采用；两组都改时报冲突；NUL 在 40 KB 以后也算二进制
        d = root / 't4'
        base = d / 'base'
        write(base / 'icon.png', b'\x89PNG\r\n\x1a\n\x00\x00old')
        write(base / 'late.dat', ('x' * 40000 + '\n').encode() + b'\x00end\n')
        fi1, fi2 = copies(d, base, 'fimg1', 'fimg2')
        write(fi1 / 'icon.png', b'\x89PNG\r\n\x1a\n\x00\x00new-one')
        r = merge(base, d / 'm1', fi1)
        check('只有一组改二进制文件：直接采用', r.returncode == 0 and (d / 'm1' / 'icon.png').read_bytes().endswith(b'new-one'))
        write(fi2 / 'icon.png', b'\x89PNG\r\n\x1a\n\x00\x00new-two')
        write(fi1 / 'late.dat', ('y' + 'x' * 39999 + '\n').encode() + b'\x00end\n')
        write(fi2 / 'late.dat', ('x' * 40000 + '\n').encode() + b'\x00END\n')
        r = merge(base, d / 'm2', fi1, fi2)
        check('两组都改二进制文件：报冲突、没被清空', r.returncode == 1 and '二进制' in r.stdout and (d / 'm2' / 'icon.png').stat().st_size > 0)
        check('NUL 在 40 KB 以后的文件也按二进制处理', 'late.dat，没法自动合并' in r.stdout)
        check('后一组的版本另存在 <序号>-<组名> 下',
              (d / 'm2.conflicts' / '2-fimg2' / 'icon.png').read_bytes().endswith(b'new-two'))
        r = merge(base, d / 'm1', fi1)
        check('脚本以前建、正常跑完的目录可以接着合并', r.returncode in (0, 1) and '拒绝' not in r.stderr)

        # 5. 目录问题：已存在的目录、和 BASE / 修复重叠、BASE 是链接、上次中途出错
        d = root / 't5'
        base = d / 'base'
        write(base / 'f.txt', LINES)
        f1, f2 = copies(d, base, 'fix1', 'fix2')
        write(f1 / 'f.txt', LINES.replace('line 1\n', 'line 1 A\n'))
        write(f2 / 'f.txt', LINES.replace('line 9\n', 'line 9 B\n'))
        (d / 'premade').mkdir()
        r = merge(base, d / 'premade', f1)
        check('目标目录已存在：拒绝（退出码 2）', r.returncode == 2 and not list((d / 'premade').iterdir()))
        r = merge(base, base, f1)
        check('MERGED 就是 BASE：拒绝', r.returncode == 2)
        r = merge(base, f1 / 'merged', f1)
        check('MERGED 在修复目录里面：拒绝', r.returncode == 2 and not (f1 / 'merged').exists())
        (d / 'linkbase').symlink_to('base')
        r = merge(d / 'linkbase', d / 'm-link', f1, f2)
        check('BASE 是符号链接：照常合并，不改 BASE、不丢改动',
              r.returncode == 0 and not (d / 'm-link').is_symlink() and (base / 'f.txt').read_text() == LINES
              and 'line 1 A' in (d / 'm-link' / 'f.txt').read_text() and 'line 9 B' in (d / 'm-link' / 'f.txt').read_text())
        shutil.copytree(base, d / 'crashed')
        (d / 'crashed.merge_fixes.log').write_text('基线：x\n状态：出错，合并结果不完整\n')
        r = merge(base, d / 'crashed', f1)
        check('上次中途出错的目录：拒绝接着合并', r.returncode == 2)

        # 6. 上级目录是链接、文件变目录：报冲突，不写到 MERGED 外面，后面的组照常合并
        d = root / 't6'
        base = d / 'base'
        write(d / 'shared' / 'keep.txt', 'outside\n')
        write(base / 'a', 'file a\n')
        write(base / 'z.txt', LINES)
        (base / 'lib').symlink_to('../shared')
        f1, f2, f3 = copies(d, base, 'fix1', 'fix2', 'fix3')
        (f1 / 'lib').unlink()
        write(f1 / 'lib' / 'new.txt', 'new\n')
        (f2 / 'a').unlink()
        write(f2 / 'a' / 'b', 'b\n')
        write(f3 / 'z.txt', LINES.replace('line 5\n', 'line 5 fixed\n'))
        r = merge(base, d / 'merged', f1, f2, f3)
        check('上级目录类型变了：报冲突、退出码 1', r.returncode == 1)
        check('没有写到 MERGED 外面', not (d / 'shared' / 'new.txt').exists())
        check('文件变目录：报冲突，原文件还在', (d / 'merged' / 'a').is_file())
        check('后面的组照常合并', 'line 5 fixed' in (d / 'merged' / 'z.txt').read_text())

        # 7. 权限：只读文件两组都改、同样的改动其中一组加了可执行位、两组改成不同的权限
        d = root / 't7'
        base = d / 'base'
        write(base / 'secret.cfg', LINES, 0o444)
        write(base / 'run.sh', '#!/bin/sh\necho a\n')
        write(base / 'key.txt', 'k\n')
        f1, f2 = copies(d, base, 'fix1', 'fix2')
        write(f1 / 'secret.cfg', LINES.replace('line 1\n', 'line 1 A\n'), 0o444)
        write(f2 / 'secret.cfg', LINES.replace('line 9\n', 'line 9 B\n'), 0o444)
        write(f1 / 'run.sh', '#!/bin/sh\necho b\n')
        write(f2 / 'run.sh', '#!/bin/sh\necho b\n', 0o755)
        (f1 / 'key.txt').chmod(0o600)
        (f2 / 'key.txt').chmod(0o640)
        r = merge(base, d / 'merged', f1, f2)
        text = (d / 'merged' / 'secret.cfg').read_text()
        check('只读文件两组都改：照常合并、还是只读', 'line 1 A' in text and 'line 9 B' in text and mode(d / 'merged' / 'secret.cfg') == 0o444)
        check('同样的改动、一组加了可执行位：用 755', mode(d / 'merged' / 'run.sh') == 0o755)
        check('两组把权限改成不同的值：报冲突', r.returncode == 1 and 'key.txt 的权限改成了不同的值' in r.stdout)

        # 8. 修复目录里有读不了的子目录：出错退出 3，不能当成「删掉了」
        d = root / 't8'
        base = d / 'base'
        write(base / 'locked' / 'a.txt', 'a\n')
        (f1,) = copies(d, base, 'fix1')
        (f1 / 'locked').chmod(0)
        try:
            r = merge(base, d / 'merged', f1)
        finally:
            (f1 / 'locked').chmod(0o755)
        check('读不了的子目录：退出码 3，没有删掉任何文件',
              r.returncode == 3 and (d / 'merged' / 'locked' / 'a.txt').exists() and '删除' not in r.stdout)

        # 10. 第三轮复查的情况
        d = root / 't10'
        base = d / 'base'
        write(base / 'f.txt', LINES)
        write(base / 'g.txt', LINES)
        write(base / 'old' / 'sub' / 'a.py', LINES)
        write(base / 'secrets' / 'k.txt', 'k\n')
        write(base / 'ro' / 'r.txt', LINES)
        f1, f2, f3 = copies(d, base, 'fix1', 'fix2', 'fix3')
        write(f1 / 'f.txt', LINES.replace('line 1\n', 'line 1 A\n'))
        write(f2 / 'f.txt', LINES.replace('line 1\n', 'line 1 B\n'))
        r = merge(base, d / 'merged', f1, f2)
        check('前置：第一轮有冲突', r.returncode == 1)
        write(f3 / 'g.txt', LINES.replace('line 2\n', 'line 2 C\n'))
        r = merge(base, d / 'merged', f3)
        check('接着合并时之前的冲突没处理：仍然退出 1', r.returncode == 1 and '之前的冲突还没处理完' in r.stdout)
        check('接着合并的组编号接着往下排', (d / 'merged.merge_fixes.log').read_text().count('—— 合并') == 3)
        r = merge(d / 'fix1', d / 'merged', f3)
        check('接着合并换了 BASE：拒绝', r.returncode == 2)

        d = root / 't11'
        base = d / 'base'
        write(base / 'f.txt', LINES)
        write(base / 'same.txt', 'aaaa\n')
        os.utime(base / 'same.txt', (1_000_000_000, 1_000_000_000))
        (base / 'ro').mkdir()
        write(base / 'ro' / 'r.txt', LINES)
        write(base / 'old' / 'sub' / 'a.py', LINES)
        write(base / 'secrets' / 'k.txt', 'k\n')
        f1, f2 = copies(d, base, 'Fix1', 'fix2')
        write(f1 / 'same.txt', 'bbbb\n')
        os.utime(f1 / 'same.txt', (1_000_000_000, 1_000_000_000))      # same size and mtime as base
        write(f1 / 'ro' / 'r.txt', LINES.replace('line 4\n', 'line 4 A\n'))
        write(f2 / 'ro' / 'r.txt', LINES.replace('line 8\n', 'line 8 B\n'))
        shutil.rmtree(f1 / 'old')
        (f2 / 'secrets').chmod(0o700)
        (f2 / 'empty-new').mkdir()
        for folder in (base / 'ro', f1 / 'ro', f2 / 'ro'):
            folder.chmod(0o555)
        r = merge(base, d / 'fix1' / 'merged', f1)
        check('换个大小写也算重叠：拒绝', r.returncode == 2 and not (f1 / 'merged').exists())
        r = merge(base, d / 'merged', f1, f2)
        out = r.stdout
        check('大小和修改时间都没变的改动也合进来', (d / 'merged' / 'same.txt').read_text() == 'bbbb\n')
        check('只读目录里的文件照常合并，目录还是只读',
              'line 4 A' in (d / 'merged' / 'ro' / 'r.txt').read_text() and 'line 8 B' in (d / 'merged' / 'ro' / 'r.txt').read_text()
              and mode(d / 'merged' / 'ro') == 0o555)
        check('删掉的目录不留空壳', not (d / 'merged' / 'old').exists())
        check('改了目录权限：报冲突', '目录 secrets 的权限' in out)
        check('新建空目录：报冲突', '空目录 empty-new' in out and r.returncode == 1)
        for folder in (base / 'ro', f1 / 'ro', f2 / 'ro', d / 'merged' / 'ro'):
            folder.chmod(0o755)

        d = root / 't12'
        base = d / 'base'
        write(base / 'f.txt', LINES)
        f1, f2 = copies(d, base, 'fix1', 'fix2')
        write(f1 / 'f.txt', LINES.replace('line 1\n', 'line 1 A\n'))
        write(f2 / 'f.txt', LINES.replace('line 9\n', 'line 9 B\n'))
        import socket
        sock = socket.socket(socket.AF_UNIX)
        sock_path = f2 / 's.sock'
        try:
            sock.bind(str(sock_path))
        except OSError:
            sock_path = None
        long_name = 'L' * 240
        os.symlink('f.txt', f1 / long_name)
        os.symlink('/etc/hosts', f1 / 'abs-link')
        r = merge(base, d / 'merged', f1, f2)
        sock.close()
        check('名字很长的符号链接照常合并', (d / 'merged' / long_name).is_symlink())
        check('指向绝对路径的链接会提醒', '注意：abs-link' in r.stdout)
        if sock_path:
            check('socket 报冲突、不复制、不留临时文件',
                  's.sock 是 socket' in r.stdout and not (d / 'merged' / 's.sock').exists()
                  and not list((d / 'merged').glob('.mf-*')))
        check('文本合并照常', 'line 1 A' in (d / 'merged' / 'f.txt').read_text() and 'line 9 B' in (d / 'merged' / 'f.txt').read_text())
        (d / 'linkconf').mkdir()
        os.symlink(d / 'linkconf', d / 'm2.conflicts')
        r = merge(base, d / 'm2', f1)
        check('MERGED.conflicts 是链接：拒绝', r.returncode == 2 and not (d / 'm2').exists())
        fake = d / 'fakebin'
        fake.mkdir()
        write(fake / 'git', '#!/bin/sh\necho "xcrun: error: invalid active developer path" >&2\nexit 1\n', 0o755)
        env = {'PATH': f'{fake}:/usr/bin:/bin', 'PYTHON': sys.executable}
        r = subprocess.run(['/bin/sh', str(SCRIPT), str(base), str(d / 'm3'), str(f1)], capture_output=True, text=True, env=env)
        check('git 坏掉：退出码 2，什么都没建', r.returncode == 2 and not (d / 'm3').exists())
        import fcntl
        r0 = merge(base, d / 'm4', f1)
        with open(d / 'm4.merge_fixes.log', 'a') as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            r = merge(base, d / 'm4', f2)
        check('同时跑两次：后一个被拒绝', r0.returncode == 0 and r.returncode == 2 and '另一个合并' in r.stderr)

        # 9. 参数不够：给出用法，退出码 2
        r = subprocess.run(['/bin/sh', str(SCRIPT)], capture_output=True, text=True)
        check('不带参数：给出用法、退出码 2', r.returncode == 2 and 'usage' in r.stderr)

    print('全部通过' if not failures else f'{len(failures)} 项失败')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
