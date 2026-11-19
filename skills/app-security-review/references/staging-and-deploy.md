# 隔离副本、测试服务器、路由矩阵、部署和换密钥

## 1. 目录布局（建议）

```
<scratchpad>/sec/
  base/            正式代码的只读副本（stage_copy.py 从代码目录生成），三方合并时作基线
  home/            正式数据的副本（stage_copy.py 从数据目录生成，不含密钥）
  checklist.md     从 references/checklist.md 改成目标项目版
  routes.json      路由清单
  serve_stage.py   测试服务器（拒绝正式数据和正式端口）
  rv1..rv4/        四组审查员各自的副本和复现脚本
  fix1..fix4/      四组修复的代码副本
  merged/          合并后的代码
  rvA/ rvB/        两名复查员的工作目录
```

## 2. 测试服务器防呆模板（以 Starlette / FastAPI 的 app 工厂为例）

```python
"""Staging server for security tests: code dir, home copy, port. Never the live home or port."""
import sys
from pathlib import Path

code, home, port = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), int(sys.argv[3])
LIVE_HOME = Path('<正式数据目录>').resolve()
LIVE_PORTS = {<正式端口>}
if home == LIVE_HOME or LIVE_HOME in home.parents or port in LIVE_PORTS:
    raise SystemExit('refusing: live home or live port')
sys.path.insert(0, str(code))
import uvicorn
from <package>.web import create_app          # 换成目标项目的 app 工厂

uvicorn.run(create_app(home, port, start_worker=False), host='127.0.0.1', port=port, log_level='warning')
```

要点：
- 只监听 127.0.0.1；
- 不启动后台进程（采集、模型、推送）；
- 副本里第一次启动时，让程序自己生成测试密钥。

## 3. 路由 × 身份矩阵（进程内 TestClient）

```python
from starlette.testclient import TestClient
app = create_app(HOME, port=18999, start_worker=False)
routes = [(r.path, sorted(getattr(r, 'methods', None) or ['GET'])) for r in app.router.routes if hasattr(r, 'path')]
json.dump(routes, open('routes.json', 'w'), ensure_ascii=False, indent=1)

identities = {
    'anonymous': {},
    'client_key': login(client_key),   # 低权限 / 只读密钥
    'owner': login(owner_key),         # 测试副本自己生成的主密钥，不要打印
}
for path, methods in routes:
    for name, cookies in identities.items():
        for method in methods:
            r = client.request(method, fill(path), cookies=cookies, headers={'Origin': ORIGIN, 'X-CSRF-Token': csrf.get(name, '')})
            record(path, method, name, r.status_code, leaks(r.text))
```

`leaks()` 用正则查响应里有没有这些东西：
- 令牌、key、绑定码；
- 本机绝对路径（`/Users/`、`/home/`）；
- 只在本机看的正文。

最后把矩阵和设计对照：低权限身份只该能读某些接口、只该能提交某种任务，多出来的权限都算问题。

上面只测了能用 HTTP 模拟的 3 种身份。另外 2 种要读代码去想：
- **本机其他程序**：能不能抢先监听服务的端口、连浏览器调试端口、读权限太宽的文件、冒充代理加的请求头；
- **同一局域网 / VPN 里的设备**：能不能伪造 `X-Forwarded-For`、代理加的用户名头，能不能绕过只在本机放行的逻辑。

## 4. 修复的三方合并

```bash
<技能目录>/scripts/merge_fixes.sh <S>/base <S>/merged <S>/fix1 <S>/fix2 <S>/fix3 <S>/fix4
```

- `merged` 必须是还不存在的目录，脚本先从 `base` 复制一份（`base` 是符号链接也没关系）。记录写在旁边的 `merged.merge_fixes.log`，不放进 `merged`，部署时不会带出去；运行期间锁住记录，同时跑两次会被拒绝。`merged` 已经存在时，只有它是脚本上次用**同一个 base**、**正常跑完**建的（记录最后一行是「状态：完成 / 有冲突」）才接着合并，否则拒绝；接着合并时，之前的冲突没处理完（记录里有冲突、`merged.conflicts` 不为空、还有冲突标记），退出码仍是 1。`merged` 不能和 `base`、任何一组修复重叠（按文件系统身份比，大小写、Unicode 写法不同也算）。
- 每组的改动依次处理：
  - **改过的文件**：别的组没动过就直接采用；都动过就用 `git merge-file` 三方合并，不需要 git 仓库；
  - **新文件**（比如新加的测试）：直接复制；两组都新建了同名文件、内容或权限不同时，报冲突；
  - **删掉的文件**：其他组没改过（内容和权限）就删掉；一组删了、另一组改了，不管先后都报冲突；
  - **二进制文件和符号链接**：只有一组改时直接采用；两组都改时报冲突。二进制按整个文件里有没有 NUL 判断；
  - **权限**：保留；某组改了就用那组的；两组改成不同的值时报冲突；只读文件照常合并；
  - **类型变了**（文件变目录、目录变链接、上级目录是链接）、socket / FIFO 这类特殊文件：报冲突，不会顺着链接写到 `merged` 外面；
  - **目录**：删光文件的目录跟着删；改了目录权限、新建了空目录都报冲突（目录权限不会自动合并）；只读目录照常合并，合并完恢复原权限；
  - 指向绝对路径的链接、带 setuid/setgid 的文件照常合并，但打一行「注意」。
- 跳过 `__pycache__`、`.git`、`*.pyc`、`.DS_Store`。
- 退出码：0 没有冲突；1 有冲突（文本冲突写进 `<<<<<<<` 冲突标记；新建 / 改动 / 类型变了这几类，这组的版本另存在 `merged.conflicts/<序号>-<组名>/` 下；其余的记在记录里）；2 参数或目录不对、git 不能用，什么都没改；3 中途出错（比如某组里有读不了的目录或文件），`merged` 不完整，删掉 `merged`、`merged.conflicts` 和记录后重跑（目录是只读的话先 `chmod -R u+w`）。
- 不处理、要人工看的：只改了大小写的改名（不区分大小写的磁盘上看不出来）。
- 合并完先跑全量测试，再交给复查员。

## 5. 把扫描接进项目测试

```python
class SecurityScanTests(unittest.TestCase):
    def test_no_unreviewed_findings(self):
        out = subprocess.run([sys.executable, 'scripts/security_scan.py', '--root', str(ROOT), '--json'],
                             capture_output=True, text=True)
        new = json.loads(out.stdout)
        self.assertEqual(new, [], '有没复查过的安全扫描发现：先修复，或在基线里写明理由')
```

- 把 `security_scan.py` 复制进项目的 `scripts/`，基线文件也一起提交。
- 基线里每条都要写理由，比如「列名来自写死的白名单」「这里的 URL 已经过平台白名单校验」。

## 6. 部署

1. 确认没有任务在跑：看队列、后台进程的状态文件、正在运行的采集。
2. 备份到 `backups/<说明>-<日期时间>/`：
   - 代码、配置、脚本直接复制；
   - 每个 sqlite 库用 backup 接口复制：`src.backup(dst)`。
3. 停服务，确认进程都退出了。
4. 只复制改动过的代码文件。**不要覆盖**正式配置、数据、运行目录和密钥目录。
   - 复制后比一次文件权限：脚本的可执行位不能丢（git 项目看 `git diff --summary` 里的 `mode change`）。
5. 需要迁移的数据先跑迁移，迁移只能放宽、不能丢数据。
6. 启动服务，然后检查：
   - 健康检查接口；
   - 每个后台进程都在；
   - 日志里没有新错误；
   - 再用扫描跑一次正式代码（只读），确认没有新发现。
7. 请主人亲手验证一次登录或启动。
8. 回滚：停服务，把备份复制回去，再启动。

## 6b. 开源项目：发布和改写历史

- 发布前审计**当前代码、打好的包和全部 git 历史**；私人词表放在仓库外，CI 里用 Secret。
- 发现历史里有不该公开的东西：先问主人要不要改写历史。改写后：
  - 写一份公开说明：为什么改、新旧提交对照、怎么核对（用 `git diff --stat 旧 新`，不要用不带 `--stat` 的 `git diff`，那会把删掉的内容打印出来）、怎么更新克隆。更新克隆要写全，并在一个模拟的旧克隆里逐条走一遍：
    0. 开头写「先别 `git pull`」——大多数人会先 pull，pull 失败时 `origin/main` 已经变成新历史；
    1. 整体备份（`git bundle create ../before.bundle --all`，提醒别分享，里面有被删的内容），再 `git branch old-upstream origin/main`；已经 pull / fetch 过的，改用表里自己有的最新旧编号（`git cat-file -t <编号>` 显示 commit 的）；
    2. `git fetch --force --tags`；
    3. 逐个分支 `git log --oneline old-upstream..<分支>`：有输出就 `git rebase --onto origin/main old-upstream <分支>`；没有输出的 main `git reset --hard origin/main`，别的分支删掉（直接写「包括 main 都 reset」会让 main 上有自己提交的人丢东西）；
    4. 用 `git for-each-ref --contains <旧的第一个提交> --format='%(refname)'` 核对：分支、标签、`refs/stash` 都能列出来（`git branch --contains` 只查分支，漏掉自己的标签和 stash）；应该只剩 `old-upstream`，确认后删掉，不要推送；
    5. 说明 `git pull` 可能报 unrelated histories / divergent branches / not possible to fast-forward（设了 pull.rebase 的可能直接成功，但标签要等 fetch --force 才更新），**不要**加 `--allow-unrelated-histories`（会把旧历史合回来）；
    6. 在模拟的旧克隆里把几种情况都照做一遍：main 上有自己的提交、多个分支、自己的标签和 stash、先 pull 过、更早版本的克隆；
  - 改写会丢掉原提交上的签名（比如在 GitHub 网页上建的提交带的 Verified 签名），所以即使文件没变，编号也会变，说明里要写清楚；
  - README 顶部和 SECURITY 加一句提醒，旧版发布页加提醒，有问题的旧下载包撤下（先在本机留一份）。**只改发布页的文字、删附件，不要把旧版发布页取消发布再重新发布**：CI 如果是按「发布」触发的，会用旧标签上的旧代码重新构建，把有问题的包传回去；
  - 强制推送、改标签、设 Secret、发新版，都要主人逐项点头。
- 改写和推送之前，把改写好的仓库存成一个 bundle 文件，改写前的历史也存一份，出问题能恢复。
- 推送时：
  - 先删掉本地仓库里指向旧历史的备份 ref（`git for-each-ref` 查一遍），只推指定的分支和标签，不要用 `--mirror` 或 `push 'refs/*'`；用 `--force-with-lease=<分支>:<远端现在的提交>`，防止覆盖别人刚推的东西；
  - 推完用 `git ls-remote` 核对远端只剩这些 ref。
- 推送之后，旧提交在 GitHub 上按编号仍然打得开，直到 GitHub 自己回收；fork 和 PR 里的引用会一直留着。先查有没有 fork 和 PR（`gh api repos/<仓库>/forks`、`gh pr list --state all`），再请主人按 GitHub 文档「从仓库中删除敏感数据」联系 GitHub Support，清除缓存视图和不可达的对象。



## 7. 密钥泄露后的处理

查和换都不打印密钥内容。动主人的文件之前，先征得同意。

1. **确认泄露范围，只看元数据**：
   - 系统里有没有「上次更换时间」；
   - 带密钥的连接包、备份、导出叫什么、在哪、权限多少、什么时候生成的。
   - 需要确认某个文件里是不是当前密钥时，写脚本在内存里比对，只输出「一致 / 不一致」。
   - 浏览器历史、别的程序的目录不要自己去翻：请主人自己查，或者逐项问过再看。
2. **换密钥**（先征得同意）：新密钥生成后，旧密钥立即失效，已登录的会话也作废。
3. **旧文件**：经主人同意后移进废纸篓，不要直接删，并列出移了哪些。
4. **以后的连接包**只带低权限密钥，不再带主密钥。
5. **告诉主人**：新密钥在哪个文件（只说路径，不说内容），哪些设备要重新登录，哪些不受影响。
