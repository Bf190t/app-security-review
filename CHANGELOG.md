# 更新记录 / Changelog

## 1.6.1 · 2026-12-09 · Windows 上脚本要加 `-X utf8`

- 在一台中文 Windows 上第一次走完整审查时发现：技能自带的脚本（自测、扫描等）不加 `-X utf8` 会因中文编码报错。SKILL.md 第 2 步 `P=` 那行和 `references/windows.md`「编码」一条写明 Windows 上一律加 `-X utf8`。
- 只改了说明，扫描器和脚本没变。

## 1.6.0 · 2026-12-08 · Windows 上要多看的地方

- 新参考页 `references/windows.md`：审查 Windows 上的程序时补查的地方——数据目录（`%APPDATA%`、`%LOCALAPPDATA%`、`%PROGRAMDATA%`）、自启动（注册表 Run 键、启动文件夹、计划任务、服务路径没加引号）、监听端口和防火墙规则（对「公用」网络放行、没限远程地址）、`shell=True` / `.bat` 参数被 `cmd.exe` 二次解析（BatBadBut 一类）/ PowerShell 拼 `-Command`、路径比较（大小写、8.3 短名、结尾点和空格、`::$DATA`、保留名、UNC 路径）、普通用户能建的目录联接、`chmod 600` 基本不管用、只按进程号 `taskkill /PID … /T` 结束自己起的进程、共享临时目录、杀毒软件拦样本、GBK 控制台和 zip 中文名；测试防呆要同时换 `HOME` 和 `USERPROFILE`。
- 这一页按 Windows 的常见机制整理，还没在真实 Windows 项目上走过完整审查；第一次用先跑两个自测脚本。
- SKILL.md：描述里加了「Windows 程序」；「摸清攻击面」一步加了指向新页的一行；「文件」一节列上新页。扫描器和脚本没变。

## 1.5.0 · 2026-11-21 · 审查员的测试别碰真家目录

- 新案例五（`references/lessons.md`）：一次审查里，功能复查员要在临时 HOME 里测一个「往 `~/.ssh/authorized_keys` 加钥匙」的安装脚本，命令在 zsh 里同时写了 `< 文件` 和 `<<<""`（zsh 默认开着 MULTIOS，会把两份输入接起来；bash 只用最后一个），临时 HOME 没起作用，脚本在主人电脑的真实家目录里跑了一遍：`authorized_keys` 多了一行测试钥匙，还多了一个数据文件夹。私钥当场删了，影响不大，但这是审查员自己的测试改了安全配置。写清了现象、原因和两条防法：
  - 被测脚本自带防呆：平台或 HOME 不对就拒绝运行；测试必须显式声明，HOME 不能等于 `pwd.getpwuid(os.getuid()).pw_dir`（附示例代码）；
  - 审查员只用临时 HOME，一条命令只用一种输入重定向，跑之前先用只读方式确认目标路径；`ssh` 按账户找家目录、不看 `HOME`。
- `references/reviewer-briefs.md`：四组审查员的公共「规则」加了一条：会写家目录（`~/.ssh`、`~/Library`、`~/.config`、`~/.local` 等）的脚本只在临时 HOME 下跑，先确认被测脚本有防呆，没有就先读代码判断、不跑。复查员 A 的「规则同四组」改成把四组的规则整段贴进去；复查员 B（这次出事的就是功能复查员）以前没有规则段，现在也有了。
- SKILL.md「常见坑」加了一行摘要。脚本没有改动。

## 1.4.0 · 2026-11-20 · 扫描器多认几类密钥、视频制作 app 的案例

- 扫描器（`security_scan.py`）补了认不出的密钥，都来自一次发布前检查时的实测，又经过独立复查员两轮：
  - 敏感字段名下的十六进制密钥（`secrets.token_hex(16)` 生成的 32 位，带不带 `0x`）和 UUID：以前熵不够高就放过了。新规则 `secret_hex_or_uuid_literal`；`cache_key`、`etag`、`commit`、`public_key` 这类名字下的哈希不算。
  - 写在环境变量默认值里的密钥：`os.getenv("X", "<密钥>")`、`default=`、`getenv(…) or "…"`、`process.env.X || "…"`、`import.meta.env`、`Deno.env.get`、Swift `environment["X"] ?? "…"`、Kotlin `?:`、Java `getOrDefault`、Ruby `ENV.fetch` / `ENV["X"] ||`、Laravel / django-environ 的 `env("X", …)`、`${X:-…}` / `${X:=…}`。以前整行只要有 `os.environ` 就跳过。新规则 `secret_env_default`：变量名敏感时宽松判断，不敏感时（模型名、路径、版本号）只认十六进制、UUID 和明显随机的长串。
  - `.env`、YAML、`.npmrc`、shell 脚本里不带引号的值：新规则 `secret_unquoted_value`（不在代码文件里查，那里不带引号的是表达式或类型）；名字和值必须在同一行，空键不会吞掉下一行。
  - XML / Android / .NET 配置里的值（`<string name="api_key">…</string>`、`<add key="ApiSecret" value="…"/>`、`.resx` 的 `<data><value>`）：新规则 `secret_config_value`。
  - `TOKEN_MODEL`、`SECRET_KEY_FILE`、`AUTH_PROVIDER`、`TOKENIZER` 这类「关于密钥的设置」名字下的模型名、路径、普通取值不报；名字里有 secret / password / pass / token / encryption / master / salt 这类词的永远照报。
  - 空内容的 MD5 / SHA、教科书 UUID、`0123…f` 这类常见示例值，所有密钥规则都不报。
- 打码更彻底：同一个文件里认出的密钥值，在这个文件所有发现的源码行里统一打码（跨行写的调用、`password=<前半>,<后半>` 这种被分隔符切开的值都不会漏半截）。
- 扫的文件多了：别的语言（Go、Kotlin、Java、Ruby、PHP、Rust、C …）、密钥文件（`.pem` / `.key` / `.p8` / `.tfvars`）、XML 和 .NET 配置（`.xml` / `.resx` / `.config`）、模板副本（`.example` / `.sample` / `.template` / `.dist` …）、没有后缀的文件（Makefile、`.npmrc`、脚本）。二进制和含 NUL 的文件自动跳过；虚拟环境（带 `pyvenv.cfg` 的目录，不论名字）、内置的 Python 运行时、`.uv-cache` 也跳过。新开关 `--all-files`：每个文件夹、每种后缀都扫，项目公开发布前用，还会报出跳过了几个大文件和读不出的文件。
- 升级提醒：在几个真实项目上用 1.3 和 1.4 比对过，已有基线条目的指纹都不变（被新跳过的目录里的条目会消失）；新规则和新扫的文件可能多报几条，逐条看过再写进基线。数据目录默认仍只扫代码和 `.env`。还认不出的写法写在扫描器开头的说明里。
- 自测加了五组 1.4 用例：该报的 60 多种写法（含 400 个带斜杠的 AWS 式密钥、同一行后面跟网址的令牌）、不该报的 30 多种常见值、半截泄露、反斜杠、跨行、空键、虚拟环境、`--all-files`、1.5 万行 `.env` 和 100KB 单行文本的耗时，并检查输出和基线里不出现任何假密钥（Python 3.9 和 3.14）。
- 新案例四：本机视频制作 app（`references/lessons.md`）。「只留本机」的话题换个写法就进了云端请求，要先还原再查、在所有云端请求出门前加一道总闸；云端配音也要过闸；过滤词按左右两边配对来放行，避免把「居中美观」拦下；「断网沙盒」还要限读取、本机通道、监听端口、UDP、终端设备和 Chrome 的偏好域（Chrome 在 macOS 认 `MAC_CHROMIUM_TMPDIR`）；确认框要绑内容指纹；花钱账本别放缓存。
- SKILL.md 新规矩第 7 条：会结束进程的代码，先只列不杀地演练（真实案例里一个没演练的判定误结束了约 250 个进程）。复查员说明和清单也加了相应条目。

## 1.3.0 · 2026-11-19 · 第一次公开 / first public release

- 整理成 GitHub 仓库：中英 README、MIT 许可、Claude Code 插件清单、`install.sh`（Claude Code / Codex）。
- 加了两次原生 app 审查的经验：两个带本机模型的 macOS 桌宠、本机修图 app（`references/lessons.md` 案例二、三）。
- SKILL.md：原生 app 的 6 种身份和四组分法（`reviewer-briefs.md` 末尾有每组的重点）；新的常见坑：本机模型服务被冒充、`sandbox-exec` 只禁网络挡不住（还要禁偏好设置写入、剪贴板、登录项和给别的进程发信号，写入只放行模型进程自己的子目录）、过滤词要用漏拦和误伤两套句子一起调、公开发布要查全部 git 历史、解压炸弹要查到解码器。
- `staging-and-deploy.md`：部署时比对文件权限；开源项目的发布审计和改写历史（公开说明、旧版提醒、逐项征得同意）。
- 合并脚本改用 Python 重写（`merge_fixes.py`，`merge_fixes.sh` 只是外壳，用法不变），三名独立复查员先后试了几十种情况：
  - 以前合并后的文件会丢掉可执行位（脚本变成 644，CI 上 `./build.sh` 跑不起来）。现在保留原权限，某组改了就用那组的，两组改得不一样时报冲突。
  - 以前「一组删了、另一组改了」（看先后）、两组都改了二进制文件、目标目录已经存在、BASE 是符号链接、上级目录是链接、只读文件、用 `sh` 运行、git 坏掉、同时跑两次、换个大小写指定目录时，会留下空文件、写到外面或悄悄丢改动，还退出 0。现在这些都报冲突或拒绝运行；接着合并时之前的冲突没处理完也不会报 0；目录权限、新建空目录这类不会自动合并的改动也报冲突。
  - 退出码：0 完成，1 有冲突，2 参数不对（什么都没改），3 中途出错（例如读不了的目录，以前会被当成「删除」）。
  - 冲突时这组的版本另存在 `<merged>.conflicts/<序号>-<组名>/`；记录放在 `<merged>.merge_fixes.log`，不混进合并结果。
  - 自测 `selftest_merge.py` 55 项（Python 3.9 和 3.14）。
- `install.sh`：路径带空格时装错位置、在装好的目录里运行会把自己挪走、多余参数被忽略、设了 CDPATH 时找不到文件、`--all` 可能装一半才拒绝，都修好了。

## 1.2 · 2026-11-19

- 扫描器加了 8 条 Swift 原生 app 的规则（改证书校验、起子进程、内嵌网页、打开外部链接、渲染 Markdown、明文 http、日志打印密钥、不安全的反序列化）。这些是「要人工看一眼」的提示点，不一定都是问题。
- SKILL.md 写了原生 app 怎么分四组审查。

## 1.1 · 2026-11-19

- 修了扫描器的打码漏洞，并经独立复查两轮：字段名不在固定名单里、长行截断切在密钥中间、带「/」的 base64、命令行口令、`b"…"`、中文字段名、带类型声明、网址里只有令牌或口令，现在都会打码。指纹改成用打码后的代码计算；修了几种会让扫描卡住的超长输入；加扫 `.swift` 和 `.xcconfig`。
- 升级提醒：源码行里有哈希、UUID、随机串或行很长的基线条目，指纹会变，要重新跑 `--write-baseline` 后补写理由。

## 1.0 · 2026-11-18

- 第一版。
