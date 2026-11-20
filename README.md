# 应用安全审查 · app-security-review

**让 AI 助手给你自己的程序做一次能落地的安全审查：查得出、复现得了、修得好、不再犯。**

一个给 Claude Code / Codex 用的 skill，也可以单独用里面的离线扫描器。免费；脚本都在本机离线运行，不需要任何云端 API（审查本身由你用的 AI 助手来做）。

> 💡 **创意和流程：[@Bf190t](https://github.com/Bf190t)**
> 作者给自己用 AI 写的几个程序（网页控制台、带本机模型的桌宠、修图 app、调云端写稿和配音的视频制作 app）做安全审查时，把真正有用的做法整理成了一套可以反复使用的流程，在 Claude Code 协助下写好脚本和清单。欢迎使用、修改、转载，请保留署名（MIT 许可）。

> ⚠️ **只审查你自己的代码和本机服务。** 它不是渗透工具，不会去扫别人的网站或服务器。

[English README](README.en.md)

---

## 为什么要有这套流程

让 AI 写程序很快，但 AI 写的代码里，拼接 SQL、`shell=True`、弱随机令牌、宽松 CORS、没口令的本机端口特别常见。只让 AI「看一眼有没有安全问题」，通常得到一串「理论上可能」，真问题反而漏掉。

这套流程的做法是：

1. **先问清你的硬性边界**：哪些数据不能上云、不能推送、只能在本机看。违反边界的按高危处理。
2. **建一份不含真实密钥的隔离副本**，一切实验都在副本里做，正式环境只读。
3. **离线扫描打底**：硬编码密钥（输出会打码；十六进制密钥、UUID、`.env` 里不带引号的值、写在环境变量默认值里的也认）、危险写法、幻觉包、没固定版本的依赖，也认 Swift 原生 app 的危险写法。
4. **四组审查员并行查**（网页鉴权 / 出站和子进程 / AI 与智能体 / 数据、密钥和依赖；原生 app 换一种分法）。**只有能在副本上复现的才算问题**，每条都写复现脚本。
5. **修复在各自的副本里做**，三方合并，复现脚本改写成回归测试。
6. **两名没写过代码的复查员**：一名专门试着绕过新防护（大小写、全角、繁体、零宽字符、换路径……），一名查有没有改坏功能。
7. 备份、部署、换掉泄露过的密钥（每一步先征得你同意），写一份**看得懂的中文报告**，把扫描接进项目测试，以后再写出没复查过的危险写法，测试直接失败。

## 实际查出过什么

用这套流程审过的程序里，查出并修好了这些（细节见 [lessons.md](skills/app-security-review/references/lessons.md)，已去掉私人信息）：

| 程序 | 最要紧的发现 |
|---|---|
| 网页控制台（Python、MCP、聊天机器人） | 主密钥从来没换过，还留在旧连接包和浏览器网址历史里；「不送云端」的内容经旁路和 MCP 漏到了云端模型；浏览器调试端口没鉴权（已缓解） |
| 连本机模型服务（LM Studio）的 macOS 桌宠（Swift） | 模型服务没开时，别的账户能占住它的端口冒充它，拿走整段聊天 |
| 开源桌宠 Desktop Companion（Swift + Python 模型进程） | 「禁网络」的沙盒能用 `/usr/bin/open` 绕出去；危机热线会被截掉；git 历史里留着不该发的文件 |
| 本机修图 app（Python） | 解压炸弹要查到解码器才挡得住；本机服务的慢连接要分三段限时 |
| 本机视频制作 app（Python + 浏览器渲染 + 云端写稿和配音） | 「只留本机」的话题换个写法（繁体、拼音、同音字、冒充字母）就进了云端请求，要在所有云端请求出门前加一道总闸；「断网沙盒」还能改日常 Chrome 的设置、经本机通道出去 |

[Desktop Companion](https://github.com/Bf190t/mac-desktop-companion) 0.2.2 的全部发现和修复写在它的[安全公告](https://github.com/Bf190t/mac-desktop-companion/blob/main/docs/SECURITY_NOTICE_2026-11.zh-CN.md)里。

## 需要什么

- Claude Code 或 Codex（当 skill 用时）。其他 AI 也可以：把整个文件夹给它，让它先读 `SKILL.md`。
- Python 3.9 以上。脚本只用标准库，不用装任何包。
- macOS 或 Linux。扫描器在 Windows 上应该也能跑，但没测过。
- 流程和报告是中文写的；你用英文提问，AI 也能照着做。

## 安装

**方式一：Claude Code 插件**（在 Claude Code 里输入）

```
/plugin marketplace add Bf190t/app-security-review
/plugin install app-security-review@bf190t-security
```

**方式二：克隆后用脚本装**

```bash
git clone https://github.com/Bf190t/app-security-review.git
cd app-security-review
./install.sh            # 装到 Claude Code（~/.claude/skills/）
./install.sh --codex    # 装到 Codex（~/.codex/skills/）
```

已经装过旧版时，`install.sh` 会先把旧的移到 `~/.claude/skill-backups/`（Codex 是 `~/.codex/skill-backups/`）备份，不删除、不覆盖。

**方式三：手动**：把 `skills/app-security-review/` 整个文件夹复制到 `~/.claude/skills/` 或 `~/.codex/skills/`。

装好后先跑三个自测，确认脚本在这台电脑上正常（下面是用 `install.sh` 或手动装到 Claude Code 时的路径；用插件装的，在克隆下来的仓库里把路径换成 `skills/app-security-review/scripts/...` 运行）：

```bash
python3 ~/.claude/skills/app-security-review/scripts/selftest_scan.py
python3 ~/.claude/skills/app-security-review/scripts/selftest_stage.py
python3 ~/.claude/skills/app-security-review/scripts/selftest_merge.py
```

都显示「自测通过」或「全部通过」就可以了。

## 怎么用

对 AI 说，例如：

- 「给这个项目做一次安全审查，先告诉我你打算怎么查。」
- 「查一下这个程序的密钥会不会泄露、MCP 和聊天机器人安不安全。」
- 「AI 写的这些代码有没有安全问题？」

AI 会先问清三件事：审查范围、你的硬性边界、能不能直接修改。然后按流程走。部署、换密钥、移动或删除文件之前，都会先问你。

## 单独用扫描器

**用被审项目自己的 Python 运行**（例如项目的 `.venv/bin/python`），换一个 Python，结果可能不同。

```bash
<项目的 Python> skills/app-security-review/scripts/security_scan.py --root <项目目录>                  # 列出没复查过的发现
<项目的 Python> skills/app-security-review/scripts/security_scan.py --root <项目目录> --write-baseline  # 生成基线，再逐条补写理由
```

- 项目要公开发布前，加 `--all-files` 再扫一遍：数据目录、测试、构建产物、没有后缀的文件都扫（平时这些目录会跳过或只扫代码）。
- 退出码：0 没有未复查的发现；1 有（可以接进测试或 CI）；2 参数写错；3 扫描器出错或基线文件坏了。
- 基线里理由是空的、null 或以 TODO 开头的条目，仍然算没复查过。
- 输出和基线里的密钥都会打码。打码是尽力而为：没有字段名、没有已知前缀、又不像随机串的密钥，或者被拆成几段拼起来的，仍可能露出来；文件名不打码。
- 扫描只是起点，真正的问题大多要靠人工按清单逐条查，并在副本里复现。

## 仓库里有什么

```
skills/app-security-review/
  SKILL.md                         规矩、流程、常见坑（先读这个）
  agents/openai.yaml               给 Codex 用的显示名和默认提示
  references/checklist.md          8 类问题 + A–H 分组的逐条检查项
  references/reviewer-briefs.md    研究、四组审查、修复、两名复查员的任务说明模板
  references/staging-and-deploy.md 测试服务器防呆、路由权限矩阵、三方合并、部署、换密钥、开源发布和改写历史
  references/report-template.md    给主人看的中文报告模板
  references/lessons.md            真实案例的发现和教训（已去掉私人信息）
  scripts/security_scan.py         离线静态扫描（标准库，Python 3.9+，带基线）
  scripts/stage_copy.py            建隔离副本，跳过密钥，sqlite 用 backup 接口复制
  scripts/merge_fixes.sh / .py     把几组修复三方合并到一起，保留文件权限；合并不了就报冲突，不会清空文件或悄悄丢改动
  scripts/selftest_*.py            三个脚本的自测
  THIRD_PARTY_NOTICES.md           借鉴项目的许可声明
install.sh                         安装到 Claude Code / Codex
.claude-plugin/                    Claude Code 插件清单
```

## 致谢和许可

- 检查思路和部分扫描规则借鉴了两个 MIT 许可的开源项目：Unclecheng-li 的 [DeepSec](https://github.com/Unclecheng-li/DeepSec)（前身 VibeGuard）和 [VulnClaw](https://github.com/Unclecheng-li/VulnClaw)。本仓库只读了它们的代码，没有包含、也不会运行它们；扫描器是按思路重新写的。许可声明见 [THIRD_PARTY_NOTICES.md](skills/app-security-review/THIRD_PARTY_NOTICES.md)。
- 本仓库使用 [MIT 许可](LICENSE)。创意和流程：Bf190t。
- 没有任何担保：它能帮你找到很多问题，但查不出问题不等于没有问题。
