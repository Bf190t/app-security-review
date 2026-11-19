#!/usr/bin/env python3
"""把几组修复三方合并到一起 / Three-way merge several fix copies of one base.

usage: merge_fixes.py BASE MERGED FIX_DIR...      (merge_fixes.sh 是同一个东西的外壳)

每组修复都是 BASE 的一份副本、各自改过。脚本先把 BASE 复制成 MERGED，再按顺序把每组的改动合进去：
- 改过的文件：别的组没动过就直接采用；都动过就用 `git merge-file` 三方合并（只用这一个 git 命令，不需要仓库）。
- 新加的、删掉的文件照做（删空的目录跟着删）；文件权限（可执行位）保留，某组改了权限就用那组的；符号链接按链接本身处理。
- 合并不了、或者会悄悄丢掉的改动，一律算冲突：一组删了另一组改了（不论先后）；两组都改了二进制文件或链接；两组新建了
  不一样的同名文件；两组把权限改成不同的值；文件和目录、链接互相换了类型（包括上级目录）；改了目录权限；新建了空目录；
  修复里有 socket、FIFO 这类特殊文件；git merge-file 出错。文本冲突写进 <<<<<<< 冲突标记；「新建 / 改动 / 类型变了」
  这几类，这组的版本另存在 MERGED.conflicts/<序号>-<组名>/ 下；其余的只记在记录里，按记录手工处理。
- 绝对路径的符号链接、带 setuid/setgid 的文件会照常合并，但会打一行「注意」。
- 记录写在 MERGED 旁边的 MERGED.merge_fixes.log（不放进 MERGED，部署时不会带出去）。运行期间锁住记录，同时跑两次会被拒绝。

MERGED 必须还不存在；或者是这个脚本以前用同一个 BASE 建的、上一次正常跑完（记录最后一行是「状态：完成」或「状态：有冲突」），
这样才能接着合并更多组。接着合并时，只要之前的冲突还没处理完（记录里有过冲突、MERGED.conflicts 不为空、或者 MERGED 里
还有冲突标记），退出码仍是 1。MERGED 不能和 BASE、任何一组修复重叠（同一个目录、在里面、或包含它们；按文件系统身份比较，
大小写、Unicode 写法不同也算）。

退出码：0 合并完成、没有冲突；1 有冲突（包括之前没处理完的），要人工处理；2 参数或目录不对，什么都没改；
3 中途出错，MERGED 不完整，请删掉 MERGED、MERGED.conflicts 和记录后重跑（目录是只读的话先 chmod -R u+w）。

不处理（要人工看）：只改了大小写的改名（在不区分大小写的磁盘上看不出来）。
跳过：__pycache__、.git、*.pyc、.DS_Store。只用标准库，Python 3.9+。
"""
import fcntl
import os
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SKIP_ANY = {'__pycache__', '.git', '.DS_Store'}
DONE_MARKS = ('状态：完成', '状态：有冲突')


class Usage(Exception):
    pass


def skipped(name: str, is_dir: bool) -> bool:
    return name in SKIP_ANY or (not is_dir and name.endswith('.pyc'))


def identity(p: Path):
    st = os.stat(p)
    return (st.st_dev, st.st_ino)


def self_and_ancestors(p: Path):
    p = Path(os.path.abspath(p))
    return [p, *p.parents]


def entries(root: Path) -> list:
    """Relative paths of files, links and special files under root (links are not followed). Unreadable folders are an
    error, not 'deleted files'."""
    found = []

    def fail(err):
        raise err

    for here, dirs, files in os.walk(root, onerror=fail, followlinks=False):
        rel_here = Path(here).relative_to(root)
        keep = []
        for d in dirs:
            if skipped(d, True):
                continue
            if os.path.islink(os.path.join(here, d)):
                found.append((rel_here / d).as_posix())        # a link to a folder is an entry itself
            else:
                keep.append(d)
        dirs[:] = sorted(keep)
        for f in sorted(files):
            if not skipped(f, False):
                found.append((rel_here / f).as_posix())
    return found


def directories(root: Path) -> list:
    out = []
    for here, dirs, _files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not skipped(d, True) and not os.path.islink(os.path.join(here, d)))
        rel = Path(here).relative_to(root).as_posix()
        if rel != '.':
            out.append(rel)
    return out


def kind(root: Path, rel: str):
    """'file' / 'link' / 'dir' / 'other', None when missing, 'blocked' when a parent is a link or not a folder."""
    p = root
    parts = rel.split('/')
    for part in parts[:-1]:
        p = p / part
        if os.path.islink(p):
            return 'blocked'
        if not os.path.lexists(p):
            return None
        if not os.path.isdir(p):
            return 'blocked'
    p = p / parts[-1]
    if os.path.islink(p):
        return 'link'
    if not os.path.lexists(p):
        return None
    if os.path.isdir(p):
        return 'dir'
    if os.path.isfile(p):
        return 'file'
    return 'other'


def mode(p: Path) -> int:
    return stat.S_IMODE(os.lstat(p).st_mode)


def same_bytes(a: Path, b: Path) -> bool:
    if os.path.getsize(a) != os.path.getsize(b):
        return False
    with open(a, 'rb') as fa, open(b, 'rb') as fb:
        while True:
            x, y = fa.read(1 << 20), fb.read(1 << 20)
            if x != y:
                return False
            if not x:
                return True


def same(a: Path, b: Path) -> bool:
    """Same type and content (links compare their targets). Modes are compared separately."""
    if os.path.islink(a) or os.path.islink(b):
        return os.path.islink(a) and os.path.islink(b) and os.readlink(a) == os.readlink(b)
    return os.path.isfile(a) and os.path.isfile(b) and same_bytes(a, b)


def binary(p: Path) -> bool:
    if os.path.islink(p) or not os.path.isfile(p):
        return False
    with open(p, 'rb') as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                return False
            if b'\0' in chunk:
                return True


def temp_name(folder: Path) -> Path:
    return folder / f'.mf-{secrets.token_hex(6)}'


def put(src: Path, dst: Path, file_mode=None) -> None:
    """Copy a file or a link (as a link) to dst, replacing whatever file or link is there, even a read-only one."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = temp_name(dst.parent)
    try:
        if os.path.islink(src):
            os.symlink(os.readlink(src), tmp)
        else:
            shutil.copy2(src, tmp)
            os.chmod(tmp, file_mode if file_mode is not None else mode(src))
        os.replace(tmp, dst)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def write_into(dst: Path, data: bytes, file_mode: int) -> None:
    tmp = temp_name(dst.parent)
    try:
        with open(tmp, 'xb') as f:
            f.write(data)
        shutil.copystat(dst, tmp, follow_symlinks=False)
        os.chmod(tmp, file_mode)
        os.replace(tmp, dst)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def has_markers(p: Path) -> bool:
    if not os.path.isfile(p) or os.path.islink(p) or binary(p):
        return False
    with open(p, 'rb') as f:
        return any(line.startswith(b'<<<<<<< ') for line in f)


def git_merge_works() -> bool:
    with tempfile.TemporaryDirectory(prefix='merge-fixes-check-') as tmp:
        a, b, c = (Path(tmp) / n for n in ('a', 'b', 'c'))
        a.write_text('1\n2\n3\n')
        b.write_text('1\n2\n3\n')
        c.write_text('1\n2\n3 changed\n')
        try:
            r = subprocess.run(['git', 'merge-file', '-q', '-p', str(a), str(b), str(c)], capture_output=True)
        except OSError:
            return False
        return r.returncode == 0 and r.stdout == b'1\n2\n3 changed\n'


class Merger:
    def __init__(self, base: Path, merged: Path, log_file, conflict_root: Path):
        self.base, self.merged, self.log_file, self.conflict_root = base, merged, log_file, conflict_root
        self.conflicts = 0

    def say(self, text: str) -> None:
        print(text)
        self.log_file.write(text + '\n')
        self.log_file.flush()

    def note(self, text: str) -> None:
        self.say('注意：' + text)

    def conflict(self, text: str) -> None:
        self.conflicts += 1
        self.say('冲突：' + text)

    def keep(self, fix: Path, tag: str, rel: str) -> str:
        dest_root = self.conflict_root / tag
        dest = dest_root / rel
        if kind(dest_root, rel) == 'blocked':
            dest = dest_root / rel.replace('/', '__')
        put(fix / rel, dest)
        return str(dest)

    @staticmethod
    def want_mode(b: int, f: int, m: int):
        """Mode the merged file should get, or None for a conflict."""
        if f == b:
            return m
        if m in (b, f):
            return f
        return None

    def notes_for(self, fix: Path, rel: str) -> None:
        p = fix / rel
        if os.path.islink(p) and os.path.isabs(os.readlink(p)):
            self.note(f'{rel} 是指向绝对路径的链接（{os.readlink(p)}），合并后它指向的还是那个位置，请确认')
        elif os.path.isfile(p) and not os.path.islink(p) and mode(p) & (stat.S_ISUID | stat.S_ISGID):
            self.note(f'{rel} 带 setuid/setgid 位，请确认')

    def remove_empty_parents(self, fix: Path, rel: str) -> None:
        parent = Path(rel).parent
        while parent.as_posix() != '.':
            path = self.merged / parent
            if kind(fix, parent.as_posix()) is not None or not path.is_dir() or os.path.islink(path) or any(os.scandir(path)):
                return
            os.rmdir(path)
            self.say(f'删除空目录：{parent.as_posix()}')
            parent = parent.parent

    def merge_fix(self, fix: Path, tag: str) -> None:
        base, merged = self.base, self.merged
        for rel in entries(fix):
            kb, kf, km = kind(base, rel), kind(fix, rel), kind(merged, rel)
            if kf == 'other':
                self.conflict(f'{rel} 是 socket、FIFO 这类特殊文件，没有合并')
                continue
            if 'blocked' in (kb, km) or kb in ('dir', 'other') or km in ('dir', 'other'):
                self.conflict(f'{rel}：文件、目录或链接的类型变了（或上级目录是链接），没法自动合并；这组的版本在 {self.keep(fix, tag, rel)}')
                continue
            if kb is None:                                          # new in this fix
                if km is None:
                    put(fix / rel, merged / rel)
                    self.say(f'新增：{rel}')
                    self.notes_for(fix, rel)
                elif same(fix / rel, merged / rel) and (kf == 'link' or mode(fix / rel) == mode(merged / rel)):
                    pass                                            # added identically before
                else:
                    self.conflict(f'两组都新建了 {rel}，内容或权限不一样；这组的版本在 {self.keep(fix, tag, rel)}')
                continue
            if same(base / rel, fix / rel):                         # content unchanged in this fix
                if kf == 'file' and kb == 'file' and mode(base / rel) != mode(fix / rel):
                    if km != 'file':
                        self.conflict(f'这组改了 {rel} 的权限，但别的组删掉了它或换了类型')
                        continue
                    want = self.want_mode(mode(base / rel), mode(fix / rel), mode(merged / rel))
                    if want is None:
                        self.conflict(f'两组把 {rel} 的权限改成了不同的值（{oct(mode(merged / rel))[2:]} 和 {oct(mode(fix / rel))[2:]}），保留了前一个')
                    elif want != mode(merged / rel):
                        os.chmod(merged / rel, want)
                        self.say(f'权限：{rel} → {oct(want)[2:]}')
                        self.notes_for(fix, rel)
                continue
            # changed in this fix
            if km is None:
                self.conflict(f'别的组删掉了 {rel}，这组改了它；这组的版本在 {self.keep(fix, tag, rel)}')
                continue
            files = kb == kf == km == 'file'
            want = self.want_mode(mode(base / rel), mode(fix / rel), mode(merged / rel)) if files else None
            if files and want is None:
                self.conflict(f'两组把 {rel} 的权限改成了不同的值；这组的版本在 {self.keep(fix, tag, rel)}')
                continue
            if same(fix / rel, merged / rel):                       # this change is already in
                if files and want != mode(merged / rel):
                    os.chmod(merged / rel, want)
                    self.say(f'权限：{rel} → {oct(want)[2:]}')
                continue
            if same(base / rel, merged / rel):                      # nobody else touched it yet
                put(fix / rel, merged / rel, want if files else None)
                self.say(f'采用：{rel}')
                self.notes_for(fix, rel)
                continue
            if not files or binary(base / rel) or binary(fix / rel) or binary(merged / rel):
                self.conflict(f'两组都改了二进制文件或链接 {rel}，没法自动合并；合并结果里留着前面那组的，这组的版本在 {self.keep(fix, tag, rel)}')
                continue
            result = subprocess.run(['git', 'merge-file', '-q', '-p', str(merged / rel), str(base / rel), str(fix / rel)],
                                    capture_output=True)
            if result.returncode == 0:
                write_into(merged / rel, result.stdout, want)
                self.say(f'合并：{rel}')
            elif 1 <= result.returncode <= 127 and b'<<<<<<<' in result.stdout and b'>>>>>>>' in result.stdout:
                write_into(merged / rel, result.stdout, want)
                self.conflict(f'{rel} 已写入冲突标记（{result.returncode} 处），要人工处理')
            else:
                err = result.stderr.decode('utf-8', 'replace').strip().splitlines()[-1:] or ['']
                self.conflict(f'git merge-file 处理 {rel} 出错（退出码 {result.returncode}：{err[0]}），合并结果没动；这组的版本在 {self.keep(fix, tag, rel)}')

        for rel in entries(base):                                   # deleted in this fix
            kf = kind(fix, rel)
            if kf == 'blocked' or kf in ('dir', 'other'):
                self.conflict(f'这组把 {rel} 换成了别的类型（目录或上级目录变了），要人工处理')
                continue
            if kf is not None:
                continue
            km = kind(merged, rel)
            if km is None:
                continue
            if km == 'blocked' or km in ('dir', 'other'):
                self.conflict(f'这组删掉了 {rel}，但别的组把它换了类型')
            elif same(base / rel, merged / rel) and (km == 'link' or mode(base / rel) == mode(merged / rel)):
                os.unlink(merged / rel)
                self.say(f'删除：{rel}')
                self.remove_empty_parents(fix, rel)
            else:
                self.conflict(f'这组删掉了 {rel}，但别的组改了它（内容或权限）；合并结果里保留了改过的版本')

        for rel in directories(fix):                                # folder modes and new empty folders
            kb = kind(base, rel)
            if kb is None:
                if not any(os.scandir(fix / rel)):
                    self.conflict(f'这组新建了空目录 {rel}，没有合并；需要的话手工建')
            elif kb == 'dir' and mode(base / rel) != mode(fix / rel):
                if kind(merged, rel) == 'dir' and mode(merged / rel) == mode(fix / rel):
                    continue
                self.conflict(f'这组把目录 {rel} 的权限从 {oct(mode(base / rel))[2:]} 改成了 {oct(mode(fix / rel))[2:]}，目录权限不会自动合并，要手工改')


def open_writable(merged: Path) -> dict:
    """Give every folder in MERGED owner-write so read-only folders can be merged into; returns the modes to restore."""
    restore = {}
    for here, dirs, _files in os.walk(merged, followlinks=False):
        for d in [here, *[os.path.join(here, x) for x in dirs]]:
            if os.path.islink(d) or d in restore:
                continue
            m = mode(Path(d))
            if not m & stat.S_IWUSR:
                restore[d] = m
                os.chmod(d, m | stat.S_IWUSR | stat.S_IXUSR)
    return restore


def main(argv) -> int:
    if len(argv) < 3:
        raise Usage('用法 / usage: merge_fixes.sh BASE MERGED FIX_DIR...')
    base_arg, merged_arg, fix_args = Path(argv[0]), Path(argv[1]), [Path(a) for a in argv[2:]]
    if not base_arg.is_dir():
        raise Usage(f'BASE 不是目录：{base_arg}')
    for fix in fix_args:
        if not fix.is_dir():
            raise Usage(f'修复目录不存在：{fix}')
    if shutil.which('git') is None or not git_merge_works():
        raise Usage('需要能用的 git（只用 git merge-file）；装好 Xcode 命令行工具后再试')
    base = Path(os.path.realpath(base_arg))
    fixes = [Path(os.path.realpath(f)) for f in fix_args]
    parent = Path(os.path.abspath(merged_arg)).parent
    if not parent.is_dir():
        raise Usage(f'MERGED 的上级目录不存在：{parent}')
    merged = Path(os.path.realpath(parent)) / Path(os.path.abspath(merged_arg)).name
    log = merged.parent / (merged.name + '.merge_fixes.log')
    conflict_root = merged.parent / (merged.name + '.conflicts')
    for p in (merged, log, conflict_root):
        if os.path.islink(p):
            raise Usage(f'不能是符号链接：{p}')
    # overlap by file-system identity (case and Unicode spellings do not matter)
    guarded = {identity(p): p for p in [base, *fixes]}
    for p in self_and_ancestors(merged):
        if os.path.exists(p) and identity(p) in guarded:
            raise Usage(f'MERGED 不能和 BASE 或修复目录重叠：{merged} / {guarded[identity(p)]}')
    if os.path.exists(merged):
        mid = identity(merged)
        for p in [base, *fixes]:
            if any(identity(q) == mid for q in self_and_ancestors(p) if os.path.exists(q)):
                raise Usage(f'MERGED 不能包含 BASE 或修复目录：{merged} / {p}')

    fresh = False
    try:
        os.mkdir(merged)                                            # atomic claim of a new MERGED
        fresh = True
    except FileExistsError:
        pass
    except OSError as e:
        raise Usage(f'建不了 MERGED：{e}')
    if fresh:
        if os.path.lexists(conflict_root) or os.path.lexists(log):
            os.rmdir(merged)
            raise Usage(f'拒绝：{conflict_root.name} 或 {log.name} 已经存在，先挪走再合并，免得新旧记录混在一起。')
    log_file = open(log, 'a+', encoding='utf-8')
    try:
        fcntl.flock(log_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        log_file.close()
        raise Usage(f'另一个合并正在用 {merged}，等它结束再来。')
    prior = 0
    previous_groups = 0
    if fresh:
        shutil.copytree(base, merged, symlinks=True, dirs_exist_ok=True,
                        ignore=lambda d, names: [n for n in names if skipped(n, os.path.isdir(os.path.join(d, n)))])
        log_file.write(f'基线：{base}\n')
        log_file.flush()
    else:
        log_file.seek(0)
        try:
            lines = log_file.read().splitlines()
        except UnicodeDecodeError:
            raise Usage(f'拒绝：{log.name} 不是这个脚本写的记录。')
        if not lines or not lines[-1].startswith(DONE_MARKS):
            raise Usage(f'拒绝：{merged} 已经存在，但不是这个脚本建的，或者上次没跑完（看 {log.name}）。请换一个还不存在的目录。')
        if lines[0] != f'基线：{base}':
            raise Usage(f'拒绝：{merged} 是用别的 BASE 建的（{lines[0]}），不能接着合并。')
        previous_groups = sum(1 for line in lines if line.startswith('—— 合并 '))
        if lines[-1].startswith('状态：有冲突'):
            prior += 1
        if os.path.isdir(conflict_root) and any(os.scandir(conflict_root)):
            prior += 1
        if any(has_markers(merged / rel) for rel in entries(merged)):
            prior += 1
    restore = open_writable(merged)
    merger = Merger(base, merged, log_file, conflict_root)
    try:
        for number, fix in enumerate(fixes, previous_groups + 1):
            merger.say(f'—— 合并 {fix}')
            merger.merge_fix(fix, f'{number}-{fix.name}')
    except Exception:
        log_file.write('状态：出错，合并结果不完整\n')
        log_file.close()
        raise
    finally:
        for d, m in sorted(restore.items(), key=lambda item: -len(item[0])):
            if os.path.isdir(d) and not os.path.islink(d):
                os.chmod(d, m)
    try:
        if merger.conflicts or prior:
            extra = '；之前的冲突还没处理完（记录、MERGED.conflicts 或冲突标记）' if prior else ''
            merger.say(f'状态：有冲突（这次 {merger.conflicts} 处{extra}），要人工处理后再跑全量测试。')
            return 1
        merger.say('状态：完成，没有冲突。')
        return 0
    finally:
        log_file.close()


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except Usage as e:
        print(e, file=sys.stderr)
        sys.exit(2)
    except Exception as e:                                          # anything unexpected: say so, exit 3
        print(f'出错：{type(e).__name__}: {e}', file=sys.stderr)
        print('合并结果不完整：请删掉 MERGED、MERGED.conflicts 和 MERGED.merge_fixes.log 后重跑'
              '（目录是只读的话先 chmod -R u+w）。', file=sys.stderr)
        sys.exit(3)
