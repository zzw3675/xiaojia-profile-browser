#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
小葭多账号隔离浏览器管理器 (Xiaojia Profile Browser)

本地运行的多账号隔离管理器:每个"环境"是一个独立的 Chrome/Edge
--user-data-dir 目录,Cookie / 登录态 / 缓存互不干扰,可各绑代理。

安全底线:
- 只监听 127.0.0.1,不对外提供服务
- 不存账号密码 / TOTP(干脆不做密码保险库)
- 不联网上报、无遥测、无自动更新
- 配置只存本地 JSON(data/profiles.json)

只用 Python 标准库,免装依赖。Python 3.9+ 即可。
"""
import base64
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

APP_NAME = "小葭多账号隔离浏览器"
VERSION = "0.1.1"
HOST = "127.0.0.1"
PORT = int(os.environ.get("XPB_PORT", "18765"))

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("XPB_DATA_DIR", BASE_DIR / "data"))
PROFILES_FILE = DATA_DIR / "profiles.json"
PROFILES_ROOT = DATA_DIR / "profiles"
# 每次启动随机生成,只注入本机管理页;防任意网页跨站调用本地接口(CSRF/DNS rebinding)
API_TOKEN = os.environ.get("XPB_TOKEN") or secrets.token_urlsafe(32)

_lock = threading.Lock()
_running = {}  # profile_id -> (subprocess.Popen, debug_port)


# ---------------------------------------------------------------- 数据层
def load_store():
    if PROFILES_FILE.exists():
        try:
            data = json.loads(PROFILES_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "profiles" in data:
                return data
        except Exception:
            pass
    return {"browser_path": "", "profiles": []}


def save_store(store):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp = PROFILES_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(store, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(PROFILES_FILE)


def sanitize_profile(raw, existing=None):
    p = dict(existing or {})
    p["name"] = str(raw.get("name", p.get("name", "未命名环境"))).strip()[:60] or "未命名环境"
    p["start_url"] = str(raw.get("start_url", p.get("start_url", ""))).strip()
    p["proxy"] = str(raw.get("proxy", p.get("proxy", ""))).strip()
    p["lang"] = str(raw.get("lang", p.get("lang", ""))).strip()
    p["timezone"] = str(raw.get("timezone", p.get("timezone", ""))).strip()
    p["user_agent"] = str(raw.get("user_agent", p.get("user_agent", ""))).strip()
    p["note"] = str(raw.get("note", p.get("note", ""))).strip()[:200]
    if "id" not in p:
        p["id"] = uuid.uuid4().hex[:12]
        p["created_at"] = int(time.time())
    return p


# ---------------------------------------------------------------- 浏览器探测
def detect_browsers():
    """返回 [(名称, 路径)],按优先级排序。"""
    found = []
    if sys.platform.startswith("win"):
        candidates = [
            ("Google Chrome", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            ("Google Chrome", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
            ("Microsoft Edge", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            ("Microsoft Edge", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
            ("Brave", r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"),
        ]
        local = os.environ.get("LOCALAPPDATA", "")
        if local:
            candidates.insert(0, ("Google Chrome", local + r"\Google\Chrome\Application\chrome.exe"))
        # 注册表 App Paths
        try:
            import winreg
            for exe, label in [("chrome.exe", "Google Chrome"), ("msedge.exe", "Microsoft Edge")]:
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\\" + exe) as k:
                        path = winreg.QueryValue(k, None)
                        if path:
                            candidates.insert(0, (label, path))
                except OSError:
                    pass
        except ImportError:
            pass
    elif sys.platform == "darwin":
        candidates = [
            ("Google Chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            ("Microsoft Edge", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            ("Brave", "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
            ("Chromium", "/Applications/Chromium.app/Contents/MacOS/Chromium"),
        ]
    else:
        candidates = []
        for exe, label in [("google-chrome", "Google Chrome"), ("google-chrome-stable", "Google Chrome"),
                           ("chromium", "Chromium"), ("chromium-browser", "Chromium"),
                           ("microsoft-edge", "Microsoft Edge"), ("brave-browser", "Brave")]:
            path = shutil.which(exe)
            if path:
                candidates.append((label, path))
    seen = set()
    for label, path in candidates:
        if path and path not in seen and os.path.isfile(path):
            seen.add(path)
            found.append((label, path))
    return found


def resolve_browser(store):
    custom = (store.get("browser_path") or "").strip()
    if custom:
        return custom
    found = detect_browsers()
    return found[0][1] if found else ""


# ---------------------------------------------------------------- 启动命令
def alloc_debug_port():
    """找一个空闲的本机端口给 CDP,避免多环境端口撞车。"""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def build_command(browser_path, profile, debug_port):
    """拼启动命令(纯函数,方便自检)。"""
    user_data_dir = PROFILES_ROOT / profile["id"]
    cmd = [
        browser_path,
        f"--user-data-dir={user_data_dir}",
        "--no-first-run",
        "--no-default-browser-check",
        f"--remote-debugging-port={debug_port}",
        "--remote-debugging-address=127.0.0.1",
    ]
    proxy = profile.get("proxy", "")
    if proxy:
        cmd.append(f"--proxy-server={proxy}")
        # 防 WebRTC 泄漏真实 IP(走代理时)
        cmd.append("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
    if profile.get("lang"):
        cmd.append(f"--lang={profile['lang']}")
    if profile.get("user_agent"):
        cmd.append(f"--user-agent={profile['user_agent']}")
    url = profile.get("start_url", "")
    if url:
        if "://" not in url:
            url = "https://" + url
        cmd.append(url)
    return cmd


def is_running(profile_id):
    entry = _running.get(profile_id)
    return bool(entry and entry[0].poll() is None)


def launch_profile(store, profile):
    browser = resolve_browser(store)
    if not browser:
        raise RuntimeError("没探测到 Chrome/Edge,请在设置里手动填浏览器路径")
    if is_running(profile["id"]):
        raise RuntimeError("这个环境已经在运行了")
    (PROFILES_ROOT / profile["id"]).mkdir(parents=True, exist_ok=True)
    debug_port = alloc_debug_port()
    cmd = build_command(browser, profile, debug_port)
    kwargs = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if sys.platform.startswith("win"):
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    proc = subprocess.Popen(cmd, **kwargs)
    _running[profile["id"]] = (proc, debug_port)
    if profile.get("timezone"):
        threading.Thread(target=apply_timezone, args=(profile, debug_port), daemon=True).start()
    return cmd


def stop_profile(profile_id):
    entry = _running.pop(profile_id, None)
    if not entry:
        return False
    proc, debug_port = entry
    if proc.poll() is not None:
        return False
    # 先试 CDP Browser.close 优雅退出(保住登录态落盘),不行再 terminate
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{debug_port}/json/version", timeout=2) as r:
            ws_url = json.loads(r.read()).get("webSocketDebuggerUrl", "")
        m = re.match(r"ws://([^:/]+):(\d+)(/.*)", ws_url)
        if m:
            host, wport, path = m.group(1), int(m.group(2)), m.group(3)
            sock = socket.create_connection((host, wport), timeout=3)
            key = base64.b64encode(os.urandom(16)).decode()
            sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}:{wport}\r\n"
                          f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                          f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
            if b"101" in sock.recv(4096).split(b"\r\n")[0]:
                _ws_send_text(sock, json.dumps({"id": 1, "method": "Browser.close"}))
            sock.close()
            proc.wait(timeout=5)
            return True
    except Exception:
        pass
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    return True


# ---------------------------------------------------------------- 时区(CDP)
def _ws_send_text(sock, text):
    payload = text.encode("utf-8")
    mask = os.urandom(4)
    header = bytearray([0x81])
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header += struct.pack(">H", n)
    else:
        header.append(0x80 | 127)
        header += struct.pack(">Q", n)
    header += mask
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def apply_timezone(profile, port):
    """通过 CDP Emulation.setTimezoneOverride 设置时区(尽力而为,失败不阻塞)。
    注意:只对设置之后新开的页面/标签稳定生效,已打开页面需刷新。"""
    tz = profile["timezone"]
    deadline = time.time() + 15
    targets = []
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=2) as r:
                targets = [t for t in json.loads(r.read()) if t.get("type") == "page"
                           and t.get("webSocketDebuggerUrl")]
            if targets:
                break
        except Exception:
            time.sleep(0.5)
    for t in targets:
        try:
            ws_url = t["webSocketDebuggerUrl"]
            m = re.match(r"ws://([^:/]+):(\d+)(/.*)", ws_url)
            if not m:
                continue
            host, wport, path = m.group(1), int(m.group(2)), m.group(3)
            sock = socket.create_connection((host, wport), timeout=3)
            key = base64.b64encode(os.urandom(16)).decode()
            sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}:{wport}\r\n"
                          f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                          f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
            resp = sock.recv(4096)
            if b"101" not in resp.split(b"\r\n")[0]:
                sock.close()
                continue
            _ws_send_text(sock, json.dumps({
                "id": 1, "method": "Emulation.setTimezoneOverride",
                "params": {"timezoneId": tz}}))
            time.sleep(0.3)
            sock.close()
        except Exception:
            continue


# ---------------------------------------------------------------- HTTP 服务
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _guard(self, api=False):
        """只认本机 Host/Origin;API 还须带管理页注入的随机令牌。
        挡住任意网页跨站调用本地接口(改浏览器路径/启动环境等)。"""
        host = (self.headers.get("Host") or "").lower()
        if host not in (f"127.0.0.1:{PORT}", f"localhost:{PORT}"):
            self._send_json({"error": "forbidden host"}, 403)
            return False
        origin = self.headers.get("Origin")
        if origin and origin.lower() not in (f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"):
            self._send_json({"error": "forbidden origin"}, 403)
            return False
        if api and not secrets.compare_digest(self.headers.get("X-XPB-Token") or "", API_TOKEN):
            self._send_json({"error": "forbidden"}, 403)
            return False
        return True

    def _read_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self):
        path = urlparse(self.path).path
        if not self._guard(api=path.startswith("/api/")):
            return
        if path == "/" or path == "/index.html":
            body = INDEX_HTML.replace("__XPB_TOKEN__", API_TOKEN).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/profiles":
            with _lock:
                store = load_store()
            profiles = [dict(p, running=is_running(p["id"])) for p in store["profiles"]]
            self._send_json({"profiles": profiles,
                             "browser_path": store.get("browser_path", ""),
                             "detected": [{"name": n, "path": p} for n, p in detect_browsers()]})
        elif path == "/api/health":
            self._send_json({"ok": True, "app": APP_NAME, "version": VERSION})
        else:
            self._send_json({"error": "not found"}, 404)

    def do_POST(self):
        if not self._guard(api=True):
            return
        path = urlparse(self.path).path
        body = self._read_json()
        try:
            if path == "/api/profiles":
                with _lock:
                    store = load_store()
                    p = sanitize_profile(body)
                    store["profiles"].append(p)
                    save_store(store)
                (PROFILES_ROOT / p["id"]).mkdir(parents=True, exist_ok=True)
                self._send_json({"ok": True, "profile": p})
            elif path == "/api/settings":
                with _lock:
                    store = load_store()
                    store["browser_path"] = str(body.get("browser_path", "")).strip()
                    save_store(store)
                self._send_json({"ok": True})
            else:
                m = re.match(r"^/api/profiles/([\w-]+)/(launch|stop)$", path)
                if not m:
                    return self._send_json({"error": "not found"}, 404)
                pid, action = m.group(1), m.group(2)
                with _lock:
                    store = load_store()
                profile = next((p for p in store["profiles"] if p["id"] == pid), None)
                if not profile:
                    return self._send_json({"error": "环境不存在"}, 404)
                if action == "launch":
                    launch_profile(store, profile)
                    self._send_json({"ok": True})
                else:
                    self._send_json({"ok": True, "stopped": stop_profile(pid)})
        except RuntimeError as e:
            self._send_json({"error": str(e)}, 400)

    def do_PUT(self):
        if not self._guard(api=True):
            return
        m = re.match(r"^/api/profiles/([\w-]+)$", urlparse(self.path).path)
        if not m:
            return self._send_json({"error": "not found"}, 404)
        body = self._read_json()
        with _lock:
            store = load_store()
            for i, p in enumerate(store["profiles"]):
                if p["id"] == m.group(1):
                    store["profiles"][i] = sanitize_profile(body, existing=p)
                    save_store(store)
                    return self._send_json({"ok": True, "profile": store["profiles"][i]})
        self._send_json({"error": "环境不存在"}, 404)

    def do_DELETE(self):
        if not self._guard(api=True):
            return
        parsed = urlparse(self.path)
        m = re.match(r"^/api/profiles/([\w-]+)$", parsed.path)
        if not m:
            return self._send_json({"error": "not found"}, 404)
        pid = m.group(1)
        wipe = parse_qs(parsed.query).get("wipe", ["0"])[0] == "1"
        stop_profile(pid)
        with _lock:
            store = load_store()
            store["profiles"] = [p for p in store["profiles"] if p["id"] != pid]
            save_store(store)
        if wipe:
            shutil.rmtree(PROFILES_ROOT / pid, ignore_errors=True)
        self._send_json({"ok": True})


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>小葭多账号隔离浏览器</title>
<style>
:root{--blue:#2563eb;--deep:#1d4ed8;--purple:#6c5ce7;--ink:#14142b;--muted:#6b7280;--line:#e5e7eb}
*{box-sizing:border-box;margin:0}body{font-family:"Microsoft YaHei","PingFang SC",system-ui,sans-serif;color:var(--ink);background:#f5f7ff;min-height:100vh}
.hero{background:linear-gradient(120deg,var(--blue),var(--purple));color:#fff;padding:44px 24px 64px;position:relative;overflow:hidden}
.hero::after{content:"";position:absolute;inset:0;background:radial-gradient(600px 300px at 85% -50px,rgba(255,255,255,.25),transparent),radial-gradient(500px 260px at 5% 120%,rgba(255,255,255,.18),transparent)}
.hero div{max-width:1080px;margin:auto;position:relative;z-index:1}
.hero h1{font-size:32px;letter-spacing:1px}.hero p{opacity:.9;margin-top:10px;font-size:15px}
.wrap{max-width:1080px;margin:-36px auto 60px;padding:0 24px;position:relative;z-index:2}
.bar{background:rgba(255,255,255,.85);backdrop-filter:blur(12px);border:1px solid var(--line);border-radius:20px;padding:16px 20px;display:flex;gap:12px;align-items:center;box-shadow:0 12px 32px rgba(37,99,235,.12);flex-wrap:wrap}
.bar .grow{flex:1}.hint{color:var(--muted);font-size:13px}
button{border:0;cursor:pointer;font:inherit;border-radius:12px;padding:10px 18px;transition:.18s}
.btn{background:linear-gradient(120deg,var(--blue),var(--purple));color:#fff;font-weight:600;box-shadow:0 6px 16px rgba(37,99,235,.35)}
.btn:hover{transform:translateY(-1px);box-shadow:0 10px 22px rgba(37,99,235,.4)}
.btn-ghost{background:#fff;border:1px solid var(--line);color:var(--ink)}
.btn-ghost:hover{border-color:var(--blue);color:var(--blue)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:18px;margin-top:20px}
.card{background:#fff;border:1px solid var(--line);border-radius:20px;padding:22px;box-shadow:0 4px 16px rgba(20,20,43,.05);transition:.18s;position:relative;overflow:hidden}
.card::before{content:"";position:absolute;top:0;left:0;right:0;height:4px;background:linear-gradient(90deg,var(--blue),var(--purple));opacity:0;transition:.18s}
.card:hover{transform:translateY(-3px);box-shadow:0 14px 30px rgba(37,99,235,.15)}.card:hover::before{opacity:1}
.card h3{font-size:18px;display:flex;align-items:center;gap:10px}
.avatar{width:40px;height:40px;border-radius:12px;background:linear-gradient(120deg,#dbeafe,#ede9fe);display:grid;place-items:center;color:var(--blue);flex:none}
.meta{color:var(--muted);font-size:13px;margin-top:12px;line-height:1.9;word-break:break-all}
.tag{display:inline-block;padding:2px 10px;border-radius:999px;background:#eef2ff;color:var(--deep);font-size:12px;margin-right:6px}
.dot{width:9px;height:9px;border-radius:50%;background:#cbd5e1;display:inline-block}
.dot.on{background:#22c55e;box-shadow:0 0 0 4px rgba(34,197,94,.18)}
.actions{display:flex;gap:8px;margin-top:16px}.actions .btn{flex:1}
.empty{text-align:center;color:var(--muted);padding:70px 0;background:#fff;border:1px dashed var(--line);border-radius:20px;margin-top:20px}
dialog{border:0;border-radius:20px;padding:0;width:min(520px,92vw);box-shadow:0 24px 60px rgba(20,20,43,.3)}
dialog::backdrop{background:rgba(20,20,43,.45)}
.form{padding:28px}.form h2{font-size:20px;margin-bottom:6px}.form label{display:block;font-size:13px;color:var(--muted);margin:14px 0 6px}
.form input{width:100%;padding:11px 14px;border:1.5px solid var(--line);border-radius:12px;font:inherit}
.form input:focus{outline:none;border-color:var(--blue);box-shadow:0 0 0 4px rgba(37,99,235,.15)}
.form .row{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.form .foot{display:flex;gap:10px;margin-top:24px}.form .foot .btn{flex:1}
#toast{position:fixed;bottom:28px;left:50%;transform:translateX(-50%) translateY(80px);background:var(--ink);color:#fff;padding:12px 22px;border-radius:999px;transition:.25s;z-index:9;font-size:14px}
#toast.show{transform:translateX(-50%)}
footer{text-align:center;color:var(--muted);font-size:13px;padding:0 24px 40px;line-height:2}
</style></head><body>
<header class="hero"><div><h1>小葭多账号隔离浏览器</h1>
<p>每个环境一个独立 Chrome 配置目录,账号互不串味 · 数据只在本机 · 不存密码 · 不联网上报</p></div></header>
<main class="wrap">
<div class="bar"><span class="hint" id="browserInfo">正在探测浏览器…</span><span class="grow"></span>
<button class="btn-ghost" onclick="openSettings()">浏览器设置</button>
<button class="btn" onclick="openForm()">＋ 新建环境</button></div>
<div class="grid" id="grid"></div>
<div class="empty" id="empty" style="display:none">还没有环境,点「新建环境」创建第一个吧</div>
</main>
<footer>IP 隔离靠自备代理(每环境填各自的代理) · 同内核共享 TLS 指纹,防关联效果有限,重要账号请谨慎<br>本地运行 127.0.0.1 · 配置与登录态都在本机 data/ 目录</footer>

<dialog id="dlg"><form class="form" method="dialog" onsubmit="return saveProfile(event)">
<h2 id="formTitle">新建环境</h2><p class="hint">名称必填,其余按需填</p>
<input type="hidden" id="f_id">
<label>环境名称 *</label><input id="f_name" required placeholder="如:Hark 账号 01">
<label>起始网址</label><input id="f_start_url" placeholder="如:hark.com">
<label>代理(HTTP / SOCKS5,可空)</label><input id="f_proxy" placeholder="如:socks5://127.0.0.1:1080 或 http://127.0.0.1:7890">
<div class="row"><div><label>语言</label><input id="f_lang" placeholder="如:en-US / zh-CN"></div>
<div><label>时区</label><input id="f_timezone" placeholder="如:America/New_York"></div></div>
<label>User-Agent(可空,空=默认)</label><input id="f_user_agent" placeholder="留空用浏览器默认 UA">
<label>备注</label><input id="f_note" placeholder="给自己看的备注">
<div class="foot"><button type="button" class="btn-ghost" onclick="dlg.close()">取消</button>
<button class="btn">保存</button></div></form></dialog>

<dialog id="dlgSettings"><form class="form" method="dialog" onsubmit="return saveSettings(event)">
<h2>浏览器设置</h2><p class="hint" id="detectedInfo"></p>
<label>浏览器路径(留空=自动探测)</label><input id="s_browser_path" placeholder="如:C:\Program Files\Google\Chrome\Application\chrome.exe">
<div class="foot"><button type="button" class="btn-ghost" onclick="dlgSettings.close()">取消</button>
<button class="btn">保存</button></div></form></dialog>
<div id="toast"></div>
<script>
const $=id=>document.getElementById(id);let profiles=[];
function toast(m){const t=$('toast');t.textContent=m;t.classList.add('show');setTimeout(()=>t.classList.remove('show'),2600)}
const TOKEN='__XPB_TOKEN__';
async function api(path,opt={}){opt.headers={...(opt.headers||{}),'X-XPB-Token':TOKEN};const r=await fetch(path,opt);const d=await r.json();if(!r.ok)throw new Error(d.error||'出错了');return d}
const esc=s=>String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function load(){
  const d=await api('/api/profiles');profiles=d.profiles;
  $('browserInfo').textContent=d.browser_path?('浏览器:'+d.browser_path)
    :(d.detected.length?('已探测到:'+d.detected[0].name+' · '+d.detected[0].path):'⚠ 没探测到 Chrome/Edge,请在浏览器设置里手填路径');
  $('detectedInfo').textContent=d.detected.length?('自动探测到:'+d.detected.map(x=>x.name).join('、')):'没探测到浏览器,请手填路径';
  $('s_browser_path').value=d.browser_path||'';
  $('empty').style.display=profiles.length?'none':'block';
  $('grid').innerHTML=profiles.map(p=>`<article class="card">
    <h3><span class="avatar"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3z"/></svg></span>
    ${esc(p.name)}<span class="grow" style="flex:1"></span><span class="dot ${p.running?'on':''}" title="${p.running?'运行中':'未运行'}"></span></h3>
    <div class="meta">
      ${p.start_url?`<span class="tag">${esc(p.start_url)}</span>`:''}
      ${p.proxy?`<span class="tag">代理 ${esc(p.proxy.replace(/\/\/[^/@]+@/, '//***@'))}</span>`:'<span class="tag">直连</span>'}
      ${p.lang?`<span class="tag">${esc(p.lang)}</span>`:''}${p.timezone?`<span class="tag">${esc(p.timezone)}</span>`:''}
      ${p.note?`<div>${esc(p.note)}</div>`:''}
    </div>
    <div class="actions">
      ${p.running?`<button class="btn" onclick="act('${p.id}','stop')">关闭窗口</button>`
                 :`<button class="btn" onclick="act('${p.id}','launch')">启动</button>`}
      <button class="btn-ghost" onclick="openForm('${p.id}')">编辑</button>
      <button class="btn-ghost" onclick="del('${p.id}')">删除</button>
    </div></article>`).join('');
}
async function act(id,action){try{await api(`/api/profiles/${id}/${action}`,{method:'POST'});
  toast(action==='launch'?'已启动':'已关闭');setTimeout(load,600)}catch(e){toast(e.message)}}
function openForm(id){const p=profiles.find(x=>x.id===id)||{};
  $('formTitle').textContent=id?'编辑环境':'新建环境';
  for(const k of['id','name','start_url','proxy','lang','timezone','user_agent','note'])
    $('f_'+k).value=p[k]||'';
  dlg.showModal()}
async function saveProfile(e){e.preventDefault();
  const body={};for(const k of['name','start_url','proxy','lang','timezone','user_agent','note'])
    body[k]=$('f_'+k).value.trim();
  try{const id=$('f_id').value;
    await api(id?'/api/profiles/'+id:'/api/profiles',
      {method:id?'PUT':'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    dlg.close();toast('已保存');load()}catch(err){toast(err.message)}return false}
async function del(id){const p=profiles.find(x=>x.id===id);
  if(!confirm(`删除环境「${p.name}」?\n点确定只删列表;随后会再问要不要连登录数据一起删。`))return;
  const wipe=confirm('连这个环境的登录数据(Cookie 等)一起删除吗?\n确定=一起删(不可恢复),取消=保留数据');
  await api(`/api/profiles/${id}?wipe=${wipe?1:0}`,{method:'DELETE'});toast('已删除');load()}
function openSettings(){dlgSettings.showModal()}
async function saveSettings(e){e.preventDefault();
  await api('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({browser_path:$('s_browser_path').value.trim()})});
  dlgSettings.close();toast('已保存');load();return false}
load();setInterval(load,5000);
</script></body></html>
"""


def main():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    PROFILES_ROOT.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    url = f"http://{HOST}:{PORT}/"
    print(f"{APP_NAME} v{VERSION} 已启动:{url}")
    print("按 Ctrl+C 退出。数据目录:", DATA_DIR)
    if os.environ.get("XPB_NO_BROWSER") != "1":
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已退出(已打开的环境窗口不受影响)")


if __name__ == "__main__":
    main()
