# app-security-review

**Have your AI assistant run a security review of your own app that ends in fixes: findings it can reproduce, fixes that are checked again, and a scan that keeps them from coming back.**

A skill for Claude Code and Codex. The offline scanner also works on its own. Free; the scripts run locally and offline and need no cloud API (the review itself is done by the assistant you use).

> 💡 **Idea and workflow: [@Bf190t](https://github.com/Bf190t)**
> The author reviewed several AI-written apps of their own (a web console, a desktop companion with a local model, a photo editor, a video maker that writes and voices scripts in the cloud) and turned what actually worked into a reusable workflow, with scripts and checklists written with Claude Code. Use, change and share it freely; please keep the credit (MIT license).

> ⚠️ **Only for code and local services you own.** It is not a penetration-testing tool and does not scan other people's sites or servers.

[简体中文 README](README.md)

> **Language:** the skill, its checklists and its report template are written in Chinese. You can ask in English and the assistant will follow the same steps; reports default to the owner's language.

---

## Why a workflow

AI writes apps fast, and AI-written code often has string-built SQL, `shell=True`, weak random tokens, permissive CORS or local ports without a password. Asking an assistant to "check for security problems" usually gives a list of things that are "theoretically possible" and misses the real ones.

This workflow:

1. **Asks for your hard boundaries first**: which data must never reach the cloud, be pushed or leave the machine. Breaking one counts as high severity.
2. **Makes an isolated copy without real secrets.** All experiments run in the copy; production stays read-only.
3. **Runs an offline scan**: hard-coded secrets (redacted in every output; hex keys, UUIDs, unquoted `.env` values and secrets written as environment-variable defaults included), risky patterns, hallucinated packages, unpinned dependencies, and risky Swift patterns in native macOS apps.
4. **Has four reviewers work in parallel** (web auth, outbound requests and subprocesses, AI and agents, data/secrets/dependencies; native apps are split differently). **Only what reproduces in the copy counts as a finding**, each with a script.
5. **Fixes each group in its own copy**, merges them three-way, and turns the reproduction scripts into regression tests.
6. **Two reviewers who did not write the fixes**: one tries to bypass them (case, full-width forms, Traditional Chinese, zero-width characters, other paths…), one checks that nothing else broke.
7. Backs up, deploys and rotates leaked keys (each step only with your consent), writes a plain-language report, and wires the scan into the project's tests so an unreviewed risky pattern fails the build.

## What it has found

Found and fixed in apps reviewed this way (details, without private information, in [lessons.md](skills/app-security-review/references/lessons.md), in Chinese):

| App | Most important findings |
|---|---|
| Web console (Python, MCP, chat bot) | A master key that was never rotated and still sat in an old connection bundle and in browser history; "never to the cloud" content reaching a cloud model through a side path and through MCP; an unauthenticated browser debugging port (mitigated) |
| macOS desktop companion talking to a local model server (LM Studio) (Swift) | While the model server was off, another account could take its port, pose as it and receive whole conversations |
| Open-source desktop companion Desktop Companion (Swift + Python model helper) | A "no network" sandbox escaped with `/usr/bin/open`; the crisis line cut off; a file that should not have been published still in the Git history |
| Local photo editor (Python) | Decompression bombs need limits inside the decoder; slow connections need three separate time limits |
| Local video maker (Python + browser rendering + cloud writing and voice) | "Local only" topics reached cloud requests once spelled differently (traditional characters, pinyin, homophones, look-alike letters): one gate in front of every cloud request is what holds; a "no network" render sandbox could still change the everyday Chrome's settings and leave through local sockets |

All findings and fixes for [Desktop Companion](https://github.com/Bf190t/mac-desktop-companion) 0.2.2 are in its [security notice](https://github.com/Bf190t/mac-desktop-companion/blob/main/docs/SECURITY_NOTICE_2026-11.md).

## Requirements

- Claude Code or Codex to use it as a skill. Other assistants work too: give them the folder and ask them to read `SKILL.md` first.
- Python 3.9 or newer. The scripts use only the standard library.
- macOS or Linux. The scanner has not been tested on Windows.

## Install

**Option 1: Claude Code plugin** (type in Claude Code)

```
/plugin marketplace add Bf190t/app-security-review
/plugin install app-security-review@bf190t-security
```

**Option 2: clone and run the installer**

```bash
git clone https://github.com/Bf190t/app-security-review.git
cd app-security-review
./install.sh            # Claude Code (~/.claude/skills/)
./install.sh --codex    # Codex (~/.codex/skills/)
```

An existing copy is moved to `~/.claude/skill-backups/` (or `~/.codex/skill-backups/`) first, never deleted or overwritten.

**Option 3: by hand**: copy the whole `skills/app-security-review/` folder into `~/.claude/skills/` or `~/.codex/skills/`.

Then run the self-tests once (paths for `install.sh` or a manual install into Claude Code; after a plugin install, run them from a clone as `skills/app-security-review/scripts/...`):

```bash
python3 ~/.claude/skills/app-security-review/scripts/selftest_scan.py
python3 ~/.claude/skills/app-security-review/scripts/selftest_stage.py
python3 ~/.claude/skills/app-security-review/scripts/selftest_merge.py
```

## Use

Ask, for example:

- "Do a security review of this project. Tell me your plan first."
- "Can this app leak its keys? Are the MCP server and the chat bot safe?"
- "Is this AI-written code secure?"

The assistant first asks three things: the scope, your hard boundaries, and whether it may change code. It asks again before deploying, rotating keys, or moving or deleting files.

## The scanner on its own

**Run it with the reviewed project's own Python** (for example its `.venv/bin/python`); another interpreter can give different results.

```bash
<project python> skills/app-security-review/scripts/security_scan.py --root <project>                  # unreviewed findings
<project python> skills/app-security-review/scripts/security_scan.py --root <project> --write-baseline  # write a baseline, then add a reason to each entry
```

- Before publishing a project, scan again with `--all-files`: data folders, tests, build output and files without a suffix too (normally skipped or limited to code).
- Exit codes: 0 no unreviewed findings; 1 some (use it in tests or CI); 2 bad arguments; 3 scanner error or broken baseline.
- Baseline entries whose reason is empty, null or starts with TODO still count as unreviewed.
- Secrets are redacted in all output and in the baseline, on a best-effort basis: a secret with no field name, no known prefix and no random look, or one split into pieces, can still show; file names are not redacted.
- The scan is a starting point. Most real problems are found by working through the checklist and reproducing them in the copy.

## Credits and license

- Review ideas and some scan rules are adapted from two MIT-licensed projects by Unclecheng-li: [DeepSec](https://github.com/Unclecheng-li/DeepSec) (formerly VibeGuard) and [VulnClaw](https://github.com/Unclecheng-li/VulnClaw). Their code was only read; it is not included or run, and the scanner was written from scratch. Their notices are in [THIRD_PARTY_NOTICES.md](skills/app-security-review/THIRD_PARTY_NOTICES.md).
- This repository is under the [MIT license](LICENSE). Idea and workflow: Bf190t.
- No warranty: it finds many problems, but finding none does not mean there are none.
