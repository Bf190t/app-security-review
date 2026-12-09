# Windows 上要多看的地方（1.6 新加）

> 这一页是按 Windows 的常见机制整理的清单，**还没在真实的 Windows 项目上走过一遍完整审查**。第一次在 Windows 上用，先跑 `scripts/selftest_stage.py` 和 `scripts/selftest_scan.py`，用到的结论照常写复现脚本验证。

## 1. 摸攻击面时补这几样

- **数据放在哪**：`%APPDATA%\<程序>`（漫游）、`%LOCALAPPDATA%\<程序>`、`%PROGRAMDATA%\<程序>`（整台电脑共用，子目录常常普通用户也能写，要看权限）、程序自己的安装目录（装在 Program Files 以外时，普通用户往往能改程序文件）。代码和数据照旧分开复制。
- **自启动和常驻**（只读查询，不改）：
  - 注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`、`RunOnce`，以及 `HKLM` 下同名的键；
  - 启动文件夹（`shell:startup`）；
  - 计划任务：`schtasks /query /fo LIST /v`；
  - 服务：`sc qc <服务名>`。服务的程序路径带空格又没加引号，是经典的提权口子。
- **监听的端口和防火墙**：
  - `netstat -ano` 看谁在听 `0.0.0.0` / `[::]`（全网卡）还是只听 `127.0.0.1`；
  - `netsh advfirewall firewall show rule name=all verbose` 看放行规则：有没有对「公用」网络放行、是不是只绑了这个程序的路径、远程地址是不是限死了（例如只许 VPN 网段里的某几台）。
  - 第一次启动时 Windows 弹「允许访问」，点了「公用网络」就等于对咖啡厅 Wi-Fi 也开放。
- **身份**：除了 macOS 那 5 / 6 种，再看「Wi-Fi 被设成专用网络」时局域网里的设备，以及 Tailscale 这类 VPN 网段里的设备。
- **子进程**：PowerShell、`cmd /c`、`.bat` / `.cmd`、`start`。

## 2. Windows 特有的坑

- **命令拼接**：
  - `shell=True` 走 `cmd.exe`，`^ & | % < >` 都是元字符；外部文字永远别进 `shell=True` 的命令。
  - 传列表也不完全安全：子进程是 `.bat` / `.cmd` 时，参数会再被 `cmd.exe` 解析一遍（2024 年公开的 BatBadBut 一类问题，多种语言的子进程库都中）。外部文字不要当 `.bat` 的参数；要传就写进临时文件，只传文件路径。
  - PowerShell 用 `-File 脚本 参数…` 或 `-EncodedCommand`，别把外部文字拼进 `-Command "…"`。
- **路径比较**：不分大小写；`\` 和 `/` 都认；8.3 短名（`PROGRA~1`）；结尾的点和空格会被去掉；`文件::$DATA` 是同一个文件；`CON`、`NUL`、`COM1` 这类保留名；`\\服务器\共享` 会去连网络（还会顺带送出登录凭据的哈希）。做路径白名单：先 `os.path.realpath` 再 `os.path.normcase`，再比较；拒绝 UNC 路径和 `\\?\`、`\\.\` 设备路径。
- **目录联接（junction）和符号链接**：普通用户不用管理员就能建目录联接。复制、清理、解压、删除之前先判断是不是重解析点（Python 3.12+ 有 `os.path.isjunction`；更早的版本看 `os.lstat(p).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT`），别跟着它走出副本去删东西。
- **文件权限**：`os.chmod(…, 0o600)` 在 Windows 上基本不起作用（只管只读位）。要只给自己读：放进 `%LOCALAPPDATA%`（默认只有本人、SYSTEM 和管理员能读），或者用 `icacls` 收紧；密钥优先放 Windows 凭据管理器 / DPAPI（例如 `keyring` 库），别明文放在程序目录。
- **结束进程**：只用 `taskkill /PID <自己启动时记下的进程号> /T`，**绝不用 `/IM 程序名`**；进程号会被复用，结束前核对启动时间和程序路径。和 macOS 一样：会结束进程的代码，先只列不杀地演练。
- **临时目录**：`%TEMP%` 按用户分开；`C:\Windows\Temp`、`C:\ProgramData` 这类共享位置，文件名能猜到就会被别人先占坑。用 `tempfile` 建随机名。
- **杀毒软件**：扫描器的测试样本、带「像密钥的字符串」的文件，可能被 Defender 拦下或删掉。样本放在审查用的临时目录；不要为了审查去关杀毒软件。
- **编码**：中文 Windows 控制台默认 GBK（cp936）。这个技能自带的脚本（自测、扫描、建副本、合并）在 Windows 上一律加 `-X utf8` 运行，例如 `python -X utf8 scripts/selftest_scan.py`；不加会因中文编码报错（2026-12-08 在一台中文 Windows 上实测）。脚本读写文件一律显式 `encoding="utf-8"`；打包给 Windows 的 zip 用 Python `zipfile` 打（文件名带 UTF-8 标记，不然中文名会乱码）。

## 3. 隔离副本和测试

- `stage_copy.py`、`security_scan.py` 只用标准库，Windows 上用 `py -3 <脚本>`；`merge_fixes.sh` 要在 Git Bash 里跑。
- 测试服务器、被测脚本的防呆：Windows 上 `Path.home()` 读的是 `USERPROFILE`，没有 `pwd` 模块。测试要同时把 `HOME` 和 `USERPROFILE` 指到临时目录，防呆判断拿「当前用户真实的个人文件夹」（启动时记下的原值）比较，相等就拒绝。
- 修复里要动注册表、计划任务、服务、防火墙规则的，部署前一样要先征得主人同意；先写「只列出会改什么」的演练版。
