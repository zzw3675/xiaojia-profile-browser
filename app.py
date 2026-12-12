#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
小葭多账号隔离浏览器管理器 (Xiaojia Profile Browser)

本地运行的多账号隔离管理器:每个"环境"是一个独立的 Chrome/Edge
--user-data-dir 目录,Cookie / 登录态 / 缓存互不干扰,可各绑代理。
也支持粘贴节点分享链接(vless/trojan/ss/hysteria2),自动起本地
sing-box/xray 核心转换成 SOCKS5,每环境各走各的节点。

安全底线:
- 只监听 127.0.0.1,不对外提供服务(节点核心的本地入站同样只听 127.0.0.1)
- 不存账号密码 / TOTP(干脆不做密码保险库);节点链接含密钥,只存本地
  配置文件(权限收紧 600),界面打码,接口不回显
- 不联网上报、无遥测、无自动更新;唯一联网动作是用户在设置里点
  「一键下载核心」时,从 sing-box 官方 GitHub 下载并校验 SHA256
- 配置只存本地 JSON(data/profiles.json)

只用 Python 标准库,免装依赖。Python 3.9+ 即可。
"""
import base64
import hashlib
import io
import json
import os
import platform
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
import uuid
import zipfile
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote

APP_NAME = "小葭多账号隔离浏览器"
VERSION = "0.2.4"
HOST = "127.0.0.1"
PORT = int(os.environ.get("XPB_PORT", "18765"))

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("XPB_DATA_DIR", BASE_DIR / "data"))
PROFILES_FILE = DATA_DIR / "profiles.json"
PROFILES_ROOT = DATA_DIR / "profiles"
CORES_DIR = DATA_DIR / "cores"  # 节点核心的临时配置(含密钥,600,停环境即删)
# 每次启动随机生成,只注入本机管理页;防任意网页跨站调用本地接口(CSRF/DNS rebinding)
API_TOKEN = os.environ.get("XPB_TOKEN") or secrets.token_urlsafe(32)

_lock = threading.Lock()
# profile_id -> {"proc", "debug_port", "core_proc", "core_port", "core_config",
#                "core_log", "stop_event"}
_running = {}

# 环境颜色标记:每环境一种颜色,管理卡片色条 + 窗口标题彩色圆点 +
# 页面顶部色条三处同色,方便区分多个窗口。圆点用经典 emoji,Win10/11 都能显示。
COLOR_PALETTE = [
    ("#2563eb", "🔵"), ("#16a34a", "🟢"), ("#ea580c", "🟠"),
    ("#9333ea", "🟣"), ("#dc2626", "🔴"), ("#eab308", "🟡"),
    ("#92400e", "🟤"), ("#111827", "⚫"), ("#64748b", "⚪"),
]
_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")


def valid_color(value):
    value = str(value or "").strip().lower()
    return value if _COLOR_RE.match(value) else ""


def color_for(profile):
    """环境的有效颜色:存了合法颜色用存的;老环境没存过按 id 稳定分配,
    保证卡片与窗口标记同色、每次启动一致。"""
    color = valid_color(profile.get("color"))
    if color:
        return color
    seed = sum((profile.get("id") or profile.get("name") or "").encode())
    return COLOR_PALETTE[seed % len(COLOR_PALETTE)][0]


def color_dot(color):
    for hex_color, dot in COLOR_PALETTE:
        if hex_color == color:
            return dot
    return "🔵"


def assign_color(store, profile):
    """新建环境自动分配颜色:优先选现有环境里用得最少的,尽量不撞色。"""
    if valid_color(profile.get("color")):
        return
    used = [color_for(p) for p in store["profiles"]]
    profile["color"] = min(
        (c for c, _ in COLOR_PALETTE), key=lambda c: used.count(c))


# ---------------------------------------------------------------- 数据层
def load_store():
    if PROFILES_FILE.exists():
        try:
            data = json.loads(PROFILES_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "profiles" in data:
                return data
        except Exception:
            pass
    return {"browser_path": "", "core_path": "", "profiles": []}


def _chmod_private(path):
    """配置文件含节点密钥,POSIX 下收紧到 600(Windows 无此概念,靠目录权限)。"""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def save_store(store):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp = PROFILES_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(store, ensure_ascii=False, indent=2), encoding="utf-8")
    _chmod_private(tmp)
    tmp.replace(PROFILES_FILE)
    _chmod_private(PROFILES_FILE)


def sanitize_profile(raw, existing=None):
    """整理环境字段。代理与节点链接二选一:
    proxy_mode=none/manual/node 明确指定;不带 proxy_mode 时按传入字段推断
    (传了非空 node_link 用节点,传了非空 proxy 用手填代理)。
    节点链接非法抛 ValueError(不回显链接内容)。"""
    p = dict(existing or {})
    p["name"] = str(raw.get("name", p.get("name", "未命名环境"))).strip()[:60] or "未命名环境"
    p["start_url"] = str(raw.get("start_url", p.get("start_url", ""))).strip()
    p["lang"] = str(raw.get("lang", p.get("lang", ""))).strip()
    p["timezone"] = str(raw.get("timezone", p.get("timezone", ""))).strip()
    p["user_agent"] = str(raw.get("user_agent", p.get("user_agent", ""))).strip()
    p["note"] = str(raw.get("note", p.get("note", ""))).strip()[:200]
    if "color" in raw:
        p["color"] = valid_color(raw.get("color"))

    mode = str(raw.get("proxy_mode", "")).strip().lower()
    new_link = str(raw.get("node_link", "")).strip() if "node_link" in raw else None
    if mode == "none":
        p["proxy"] = ""
        p["node_link"] = ""
    elif mode == "manual":
        p["proxy"] = str(raw.get("proxy", "")).strip()
        p["node_link"] = ""
    elif mode == "node":
        p["proxy"] = ""
        if new_link:
            p["node_link"] = new_link
        elif not p.get("node_link"):
            raise ValueError("选了节点链接模式,但没填节点链接")
        # new_link 为空且已有节点:保留原节点(界面打码不回填)
    elif new_link is not None:
        p["node_link"] = new_link
        if new_link:
            p["proxy"] = ""
        elif "proxy" in raw:
            p["proxy"] = str(raw.get("proxy", "")).strip()
    elif "proxy" in raw:
        p["proxy"] = str(raw.get("proxy", "")).strip()
        if p["proxy"]:
            p["node_link"] = ""
    p.setdefault("proxy", "")
    p.setdefault("node_link", "")

    if p["node_link"]:
        node = parse_node_link(p["node_link"])  # 非法抛 ValueError
        p["node_name"] = node["name"]
        p["node_protocol"] = node["protocol"]
    else:
        p["node_name"] = ""
        p["node_protocol"] = ""
    if "id" not in p:
        p["id"] = uuid.uuid4().hex[:12]
        p["created_at"] = int(time.time())
    return p


def public_profile(p, running=False):
    """给界面的环境表示:节点链接含密钥,绝不回显,只给协议与名称。"""
    out = {k: v for k, v in p.items() if k != "node_link"}
    out["has_node"] = bool(p.get("node_link"))
    out.setdefault("node_name", "")
    out.setdefault("node_protocol", "")
    out["color"] = color_for(p)
    out["running"] = running
    return out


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


def browser_label(path):
    """按可执行文件名判断浏览器种类,给界面显示。"""
    name = re.split(r"[\\/]", path or "")[-1].lower()
    if name in ("chrome.exe", "chrome", "google-chrome", "google-chrome-stable"):
        return "Google Chrome"
    if name in ("msedge.exe", "msedge", "microsoft-edge", "microsoft edge"):
        return "Microsoft Edge"
    if name in ("brave.exe", "brave", "brave-browser", "brave browser"):
        return "Brave"
    if "chromium" in name:
        return "Chromium"
    return "其他浏览器" if name else ""


def _run_powershell(script, extra_env=None, timeout=300):
    """跑固定脚本的 PowerShell。用户路径一律经环境变量传入,不拼进脚本,
    防注入;输出强制 UTF-8,中文路径不乱码。"""
    env = dict(os.environ, **(extra_env or {}))
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-STA",
         "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True, timeout=timeout, env=env)
    return proc.stdout.decode("utf-8", "replace").strip()


def resolve_shortcut(path):
    """把 .lnk 快捷方式解析成真实目标路径;非 .lnk 原样返回。"""
    if not path.lower().endswith(".lnk"):
        return path
    if sys.platform.startswith("win"):
        out = _run_powershell(
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
            "$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:XPB_LNK);"
            "Write-Output $s.TargetPath",
            {"XPB_LNK": path}, timeout=30)
        if out:
            return out.splitlines()[-1].strip()
        raise ValueError("快捷方式解析失败,请直接选浏览器的 .exe 文件")
    return path


def pick_browser_file():
    """弹本机文件选择对话框选浏览器 .exe/.lnk,返回路径;取消返回空串。
    内嵌 embeddable Python 不含 tkinter,Windows 走 PowerShell
    System.Windows.Forms.OpenFileDialog(系统自带)。"""
    if sys.platform.startswith("win"):
        out = _run_powershell(
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
            "Add-Type -AssemblyName System.Windows.Forms;"
            "$d=New-Object System.Windows.Forms.OpenFileDialog;"
            "$d.Title='选择浏览器(Chrome/Edge 的 exe 或桌面快捷方式)';"
            "$d.Filter='浏览器程序或快捷方式 (*.exe;*.lnk)|*.exe;*.lnk|所有文件 (*.*)|*.*';"
            "$d.InitialDirectory=[Environment]::GetFolderPath('Desktop');"
            "if($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK)"
            "{Write-Output $d.FileName}")
        return out.splitlines()[-1].strip() if out else ""
    if sys.platform == "darwin":
        proc = subprocess.run(
            ["osascript", "-e",
             'POSIX path of (choose file with prompt "选择浏览器程序")'],
            capture_output=True, timeout=300)
        return proc.stdout.decode("utf-8", "replace").strip()
    for cmd in (["zenity", "--file-selection", "--title=选择浏览器程序"],
                ["kdialog", "--getopenfilename", os.path.expanduser("~")]):
        if shutil.which(cmd[0]):
            proc = subprocess.run(cmd, capture_output=True, timeout=300)
            return proc.stdout.decode("utf-8", "replace").strip()
    raise RuntimeError("这台机器没有可用的文件选择对话框,请手动填浏览器路径")


# ---------------------------------------------------------------- 节点链接解析
SUPPORTED_SCHEMES = {"vless", "trojan", "ss", "hysteria2", "hy2"}


def _b64decode_text(s):
    s = s.strip()
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s).decode("utf-8")


def _parse_host_port(hostport):
    u = urlparse("//" + hostport)
    if not u.hostname or not u.port:
        raise ValueError("节点链接缺服务器地址或端口")
    return u.hostname, u.port


def parse_node_link(link):
    """解析分享链接,返回节点 dict。非法抛 ValueError(不回显链接内容)。
    支持 vless:// trojan:// ss://(SIP002/旧式/SS2022) hysteria2:// hy2://"""
    link = (link or "").strip()
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://", link)
    if not m or m.group(1).lower() not in SUPPORTED_SCHEMES:
        raise ValueError("不支持的节点链接,只支持 vless:// trojan:// ss:// hysteria2://")
    scheme = m.group(1).lower()
    protocol = "hysteria2" if scheme == "hy2" else scheme
    rest = link[m.end():]
    name = ""
    if "#" in rest:
        rest, frag = rest.split("#", 1)
        name = unquote(frag).strip()
    query = ""
    if "?" in rest:
        rest, query = rest.split("?", 1)
    params = {k: v[0] for k, v in parse_qs(query).items()}
    node = {"protocol": protocol, "name": name[:80], "params": params}

    if protocol == "ss":
        if "@" in rest:
            userinfo, hostport = rest.rsplit("@", 1)
            if ":" in userinfo:  # 明文 method:password(SS2022 常见)
                method, password = userinfo.split(":", 1)
                method, password = unquote(method), unquote(password)
            else:  # SIP002:base64(method:password)
                try:
                    decoded = _b64decode_text(unquote(userinfo))
                except Exception:
                    raise ValueError("ss 链接的账号部分解码失败")
                if ":" not in decoded:
                    raise ValueError("ss 链接缺加密方式或密码")
                method, password = decoded.split(":", 1)
            server, port = _parse_host_port(hostport)
        else:  # 旧式:ss://base64(method:password@host:port)
            try:
                decoded = _b64decode_text(rest)
            except Exception:
                raise ValueError("ss 链接解码失败")
            if "@" not in decoded or ":" not in decoded.rsplit("@", 1)[0]:
                raise ValueError("ss 链接格式不对")
            cred, hostport = decoded.rsplit("@", 1)
            method, password = cred.split(":", 1)
            server, port = _parse_host_port(hostport)
        if not method or not password:
            raise ValueError("ss 链接缺加密方式或密码")
        node.update(server=server, port=port, method=method, password=password)
        return node

    u = urlparse("//" + rest)
    if not u.hostname:
        raise ValueError("节点链接缺服务器地址")
    try:
        port = u.port
    except ValueError:
        raise ValueError("节点链接端口不对")
    if not port or not (1 <= port <= 65535):
        raise ValueError("节点链接缺端口或端口不对")
    username = unquote(u.username or "")
    password = unquote(u.password or "")
    node.update(server=u.hostname, port=port)
    if protocol == "vless":
        if not username:
            raise ValueError("vless 链接缺 UUID")
        node["uuid"] = username
    elif protocol == "trojan":
        cred = f"{username}:{password}" if password else username
        if not cred:
            raise ValueError("trojan 链接缺密码")
        node["password"] = cred
    elif protocol == "hysteria2":
        cred = f"{username}:{password}" if password else username
        if not cred:
            raise ValueError("hysteria2 链接缺认证密码")
        node["password"] = cred
    return node


def _truthy(v):
    return str(v).strip().lower() in ("1", "true", "yes")


def _tls_params(node):
    p = node["params"]
    security = (p.get("security") or "").lower()
    if node["protocol"] == "trojan" and not security:
        security = "tls"
    if node["protocol"] == "hysteria2":
        security = "tls"
    return {
        "security": security,
        "sni": p.get("sni") or p.get("peer") or "",
        "fp": p.get("fp") or "",
        "alpn": [a for a in (p.get("alpn") or "").split(",") if a],
        "insecure": _truthy(p.get("allowInsecure") or p.get("insecure") or ""),
        "pbk": p.get("pbk") or "",
        "sid": p.get("sid") or "",
        "spx": p.get("spx") or "",
    }


# ---------------------------------------------------------------- 核心配置生成
def _singbox_transport(node):
    p = node["params"]
    net = (p.get("type") or "tcp").lower()
    if net in ("tcp", "none", ""):
        return None
    if net == "ws":
        t = {"type": "ws", "path": p.get("path") or "/"}
        if p.get("host"):
            t["headers"] = {"Host": p["host"]}
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": p.get("serviceName") or ""}
    if net in ("http", "h2"):
        t = {"type": "http", "path": p.get("path") or "/"}
        if p.get("host"):
            t["host"] = [p["host"]]
        return t
    if net == "httpupgrade":
        t = {"type": "httpupgrade", "path": p.get("path") or "/"}
        if p.get("host"):
            t["host"] = p["host"]
        return t
    raise ValueError(f"sing-box 不支持 {net} 传输,请换 xray 核心或换节点")


def build_singbox_config(node, local_port):
    p, tls = node["params"], _tls_params(node)
    out = {"type": node["protocol"], "tag": "proxy",
           "server": node["server"], "server_port": node["port"]}
    proto = node["protocol"]
    if proto == "vless":
        out["uuid"] = node["uuid"]
        if p.get("flow"):
            out["flow"] = p["flow"]
    elif proto == "trojan":
        out["password"] = node["password"]
    elif proto == "ss":
        out["type"] = "shadowsocks"
        out["method"] = node["method"]
        out["password"] = node["password"]
        if p.get("plugin"):
            plugin = p["plugin"]
            if ";" in plugin:
                plugin, opts = plugin.split(";", 1)
                out["plugin_opts"] = opts
            out["plugin"] = plugin
    elif proto == "hysteria2":
        out["password"] = node["password"]
        if p.get("obfs"):
            out["obfs"] = {"type": p["obfs"], "password": p.get("obfs-password", "")}
        for key, field in (("up", "up_mbps"), ("down", "down_mbps")):
            if p.get(key):
                try:
                    out[field] = int(re.sub(r"\D", "", p[key]) or 0)
                except ValueError:
                    pass
        if p.get("mport"):  # 端口跳跃:20000-30000 -> server_ports
            out["server_ports"] = [p["mport"].replace("-", ":")]
            out.pop("server_port", None)
    if proto in ("vless", "trojan"):
        transport = _singbox_transport(node)
        if transport:
            out["transport"] = transport
    if tls["security"] in ("tls", "reality"):
        t = {"enabled": True, "server_name": tls["sni"] or node["server"]}
        if tls["insecure"]:
            t["insecure"] = True
        if tls["alpn"]:
            t["alpn"] = tls["alpn"]
        if tls["fp"]:
            t["utls"] = {"enabled": True, "fingerprint": tls["fp"]}
        if tls["security"] == "reality":
            if not tls["pbk"]:
                raise ValueError("Reality 节点缺 pbk 公钥")
            t["reality"] = {"enabled": True, "public_key": tls["pbk"],
                            "short_id": tls["sid"]}
        out["tls"] = t
    return {
        "log": {"level": "warn"},
        "inbounds": [{"type": "socks", "tag": "in",
                      "listen": "127.0.0.1", "listen_port": local_port}],
        "outbounds": [out, {"type": "direct", "tag": "direct"}],
        "route": {"final": "proxy"},
    }


def build_xray_config(node, local_port):
    p, tls = node["params"], _tls_params(node)
    proto = node["protocol"]
    if proto == "hysteria2":
        raise ValueError("xray 不支持 hysteria2,请改用 sing-box 核心")
    if proto == "vless":
        user = {"id": node["uuid"], "encryption": "none"}
        if p.get("flow"):
            user["flow"] = p["flow"]
        settings = {"vnext": [{"address": node["server"], "port": node["port"],
                               "users": [user]}]}
    elif proto == "trojan":
        settings = {"servers": [{"address": node["server"], "port": node["port"],
                                 "password": node["password"]}]}
    else:  # ss
        settings = {"servers": [{"address": node["server"], "port": node["port"],
                                 "method": node["method"], "password": node["password"]}]}
    outbound = {"tag": "proxy", "protocol": proto if proto != "ss" else "shadowsocks",
                "settings": settings}
    if proto in ("vless", "trojan"):
        net = (p.get("type") or "tcp").lower()
        if net == "h2":
            net = "http"
        if net not in ("tcp", "ws", "grpc", "http", "xhttp", "httpupgrade", "kcp"):
            raise ValueError(f"xray 不支持 {net} 传输")
        stream = {"network": net, "security": tls["security"] or "none"}
        if tls["security"] == "tls":
            ts = {"serverName": tls["sni"] or node["server"]}
            if tls["insecure"]:
                ts["allowInsecure"] = True
            if tls["fp"]:
                ts["fingerprint"] = tls["fp"]
            if tls["alpn"]:
                ts["alpn"] = tls["alpn"]
            stream["tlsSettings"] = ts
        elif tls["security"] == "reality":
            if not tls["pbk"]:
                raise ValueError("Reality 节点缺 pbk 公钥")
            stream["realitySettings"] = {
                "serverName": tls["sni"] or node["server"],
                "fingerprint": tls["fp"] or "chrome",
                "publicKey": tls["pbk"], "shortId": tls["sid"],
                "spiderX": tls["spx"] or "/"}
        if net == "ws":
            ws = {"path": p.get("path") or "/"}
            if p.get("host"):
                ws["headers"] = {"Host": p["host"]}
            stream["wsSettings"] = ws
        elif net == "grpc":
            stream["grpcSettings"] = {"serviceName": p.get("serviceName") or ""}
        elif net == "http":
            hs = {"path": p.get("path") or "/"}
            if p.get("host"):
                hs["host"] = [p["host"]]
            stream["httpSettings"] = hs
        elif net == "xhttp":
            xs = {"path": p.get("path") or "/", "mode": p.get("mode") or "auto"}
            if p.get("host"):
                xs["host"] = p["host"]
            stream["xhttpSettings"] = xs
        elif net == "httpupgrade":
            stream["httpupgradeSettings"] = {"path": p.get("path") or "/",
                                             "host": p.get("host") or ""}
        outbound["streamSettings"] = stream
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": local_port,
                      "protocol": "socks", "settings": {"udp": True}}],
        "outbounds": [outbound, {"tag": "direct", "protocol": "freedom"}],
    }


def build_core_config(core_type, node, local_port):
    if core_type == "sing-box":
        return build_singbox_config(node, local_port)
    if core_type == "xray":
        return build_xray_config(node, local_port)
    raise ValueError("认不出核心类型,请用 sing-box 或 xray")


# ---------------------------------------------------------------- 核心探测与进程
CORE_DOWNLOAD_HINT = ("没找到 sing-box/xray 核心。请在「设置」里点一键下载,"
                      "或手动下载 sing-box"
                      "(https://github.com/SagerNet/sing-box/releases)或 xray"
                      "(https://github.com/XTLS/Xray-core/releases),把可执行文件放进"
                      "本工具目录的 bin/ 文件夹,或在设置里填核心路径")


def _core_type_of(path):
    name = Path(path).name.lower()
    if "sing" in name:
        return "sing-box"
    if "xray" in name:
        return "xray"
    return ""


def detect_core(store):
    """返回 (核心类型, 路径);找不到返回 ('', '')。优先 sing-box(支持 hy2)。"""
    custom = (store.get("core_path") or "").strip() or os.environ.get("XPB_CORE_PATH", "")
    if custom and os.path.isfile(custom):
        ctype = _core_type_of(custom)
        if not ctype:  # 用户自填的异名文件,跑 version 认一下
            try:
                out = subprocess.run([custom, "version"], capture_output=True,
                                     text=True, timeout=3).stdout.lower()
                ctype = "sing-box" if "sing-box" in out else ("xray" if "xray" in out else "")
            except Exception:
                ctype = ""
        return ctype, custom
    exe = ".exe" if sys.platform.startswith("win") else ""
    for ctype, fname in (("sing-box", "sing-box" + exe), ("xray", "xray" + exe)):
        for folder in (BASE_DIR / "bin", BASE_DIR, DATA_DIR / "bin"):
            cand = folder / fname
            if cand.is_file():
                return ctype, str(cand)
        found = shutil.which(fname[:-4] if exe else fname)
        if found:
            return ctype, found
    return "", ""



# 一键下载核心:版本与哈希钉死,下完校验 SHA256 才解压;只在用户点按钮时联网。
# 直连不通时依次试本机常见代理端口(Throne 2080 / Clash 7890)。
SINGBOX_VERSION = "1.14.9"
SINGBOX_ASSETS = {
    ("windows", "amd64"): ("sing-box-1.14.9-windows-amd64.zip",
        "51fe912f6b357aca1863a747e9e521603c922fdc1557eecbef5f1271186c76f1"),
    ("linux", "amd64"): ("sing-box-1.14.9-linux-amd64.tar.gz",
        "24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33"),
    ("darwin", "arm64"): ("sing-box-1.14.9-darwin-arm64.tar.gz",
        "eabde74438348b7e4566515eb76a7b575578fd38578189ecbd98586e50c462b5"),
    ("darwin", "amd64"): ("sing-box-1.14.9-darwin-amd64.tar.gz",
        "fd04b6a862e146e63d0669d2f94d390e128023a6a0290f25a16f243457d1a4c6"),
}
_core_download = {"state": "idle", "percent": 0, "message": ""}


def _singbox_asset():
    system = {"win32": "windows", "linux": "linux", "darwin": "darwin"}.get(
        sys.platform, sys.platform)
    machine = platform.machine().lower()
    machine = {"x86_64": "amd64", "amd64": "amd64",
               "arm64": "arm64", "aarch64": "arm64"}.get(machine, machine)
    asset = SINGBOX_ASSETS.get((system, machine))
    if not asset:
        raise RuntimeError(f"暂不支持自动下载:{system}/{machine},请手动下载核心放进 bin/")
    return asset


def _fetch_core_archive(url, expected_size):
    """直连优先,失败试本机代理;返回完整字节,进度写进 _core_download。"""
    routes = [None, "http://127.0.0.1:2080", "http://127.0.0.1:7890"]
    errors = []
    for route in routes:
        try:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler(
                    {"http": route, "https": route} if route else {}))
            req = urllib.request.Request(url, headers={"User-Agent": "xiaojia-profile-browser"})
            chunks, got = [], 0
            with opener.open(req, timeout=30) as r:
                total = int(r.headers.get("Content-Length") or 0) or expected_size
                while True:
                    chunk = r.read(1 << 18)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    got += len(chunk)
                    if total:
                        _core_download["percent"] = min(99, got * 100 // total)
            return b"".join(chunks)
        except Exception as e:  # 换下一条路
            errors.append(f"{'直连' if route is None else route}:{e}")
    raise RuntimeError("下载失败," + "; ".join(errors))


def _install_core_archive(data, filename):
    """校验后只抽 sing-box 本体、libcronet 与 LICENSE 到 bin/,其余不落盘。"""
    wanted = ("sing-box", "sing-box.exe", "libcronet.dll", "libcronet.so",
              "libcronet.dylib", "LICENSE")
    members = {}
    if filename.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for name in z.namelist():
                base = Path(name).name
                if base in wanted:
                    members[base] = z.read(name)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            for m in t.getmembers():
                base = Path(m.name).name
                if m.isfile() and base in wanted:
                    members[base] = t.extractfile(m).read()
    exe_name = "sing-box.exe" if sys.platform.startswith("win") else "sing-box"
    if exe_name not in members:
        raise RuntimeError("下载包里没找到 sing-box 本体")
    for folder in (BASE_DIR / "bin", DATA_DIR / "bin"):
        try:
            folder.mkdir(parents=True, exist_ok=True)
            for base, blob in members.items():
                tmp = folder / (base + ".tmp")
                tmp.write_bytes(blob)
                os.replace(tmp, folder / base)
            if not sys.platform.startswith("win"):
                (folder / exe_name).chmod(0o755)
            return str(folder / exe_name)
        except OSError:
            continue
    raise RuntimeError("bin/ 目录写不进去,请手动下载核心")


def _download_core_worker():
    try:
        filename, sha256 = _singbox_asset()
        url = (f"https://github.com/SagerNet/sing-box/releases/download/"
               f"v{SINGBOX_VERSION}/{filename}")
        _core_download.update(state="downloading", percent=0,
                              message=f"正在下载 sing-box v{SINGBOX_VERSION}…")
        data = _fetch_core_archive(url, 0)
        if hashlib.sha256(data).hexdigest() != sha256:
            raise RuntimeError("SHA256 校验不通过,已丢弃下载内容")
        path = _install_core_archive(data, filename)
        _core_download.update(state="done", percent=100,
                              message=f"核心已就绪:{path}")
    except Exception as e:
        _core_download.update(state="error", percent=0, message=str(e))


def start_core_download():
    if _core_download["state"] == "downloading":
        return dict(_core_download)
    _core_download.update(state="downloading", percent=0, message="准备下载…")
    threading.Thread(target=_download_core_worker, daemon=True).start()
    return dict(_core_download)


def start_core(store, profile, node):
    """起本地核心进程,返回 (proc, 本地端口, 配置文件, 日志句柄)。"""
    core_type, core_path = detect_core(store)
    if not core_path:
        raise RuntimeError(CORE_DOWNLOAD_HINT)
    if not core_type:
        raise RuntimeError("认不出核心类型,请确认填的是 sing-box 或 xray 的可执行文件")
    local_port = alloc_debug_port()
    try:
        config = build_core_config(core_type, node, local_port)
    except ValueError as e:
        raise RuntimeError(str(e))
    CORES_DIR.mkdir(parents=True, exist_ok=True)
    config_file = CORES_DIR / f"{profile['id']}.json"
    config_file.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
    _chmod_private(config_file)
    log_file = CORES_DIR / f"{profile['id']}.log"
    log_fh = open(log_file, "wb")
    _chmod_private(log_file)
    kwargs = {"stdout": log_fh, "stderr": subprocess.STDOUT}
    if sys.platform.startswith("win"):
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.Popen([core_path, "run", "-c", str(config_file)], **kwargs)
    except OSError as e:
        log_fh.close()
        config_file.unlink(missing_ok=True)
        raise RuntimeError(f"核心启动失败:{e}")
    deadline = time.time() + 8
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        try:
            with socket.create_connection(("127.0.0.1", local_port), timeout=0.5):
                return proc, local_port, config_file, log_fh
        except OSError:
            time.sleep(0.2)
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
    log_fh.close()
    config_file.unlink(missing_ok=True)
    raise RuntimeError(f"核心没起来(节点或配置可能有问题),日志看 {log_file}")


def _stop_core(entry):
    proc = entry.get("core_proc")
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    if entry.get("core_log"):
        try:
            entry["core_log"].close()
        except Exception:
            pass
    if entry.get("core_config"):
        Path(entry["core_config"]).unlink(missing_ok=True)


# ---------------------------------------------------------------- 启动命令
def alloc_debug_port():
    """找一个空闲的本机端口给 CDP,避免多环境端口撞车。"""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def build_command(browser_path, profile, debug_port, effective_proxy=None):
    """拼启动命令(纯函数,方便自检)。effective_proxy 是实际用的代理
    (节点模式下是本地核心的 socks5 入口),不传则用手填代理。"""
    user_data_dir = PROFILES_ROOT / profile["id"]
    cmd = [
        browser_path,
        f"--user-data-dir={user_data_dir}",
        "--no-first-run",
        "--no-default-browser-check",
        f"--remote-debugging-port={debug_port}",
        "--remote-debugging-address=127.0.0.1",
    ]
    proxy = effective_proxy if effective_proxy is not None else profile.get("proxy", "")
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
    if not entry:
        return False
    if entry["proc"].poll() is None:
        return True
    # 浏览器自己关了:顺手收掉节点核心与标题监听,别留孤儿进程/线程
    _running.pop(profile_id, None)
    if entry.get("stop_event"):
        entry["stop_event"].set()
    _stop_core(entry)
    return False


def launch_profile(store, profile):
    browser = resolve_browser(store)
    if not browser:
        raise RuntimeError("没探测到 Chrome/Edge,请在设置里手动填浏览器路径")
    if is_running(profile["id"]):
        raise RuntimeError("这个环境已经在运行了")
    (PROFILES_ROOT / profile["id"]).mkdir(parents=True, exist_ok=True)
    entry = {"core_proc": None, "core_port": None, "core_config": None, "core_log": None}
    effective_proxy = None
    if profile.get("node_link"):
        try:
            node = parse_node_link(profile["node_link"])
        except ValueError as e:
            raise RuntimeError(str(e))
        core_proc, core_port, config_file, log_fh = start_core(store, profile, node)
        entry.update(core_proc=core_proc, core_port=core_port,
                     core_config=config_file, core_log=log_fh)
        effective_proxy = f"socks5://127.0.0.1:{core_port}"
    debug_port = alloc_debug_port()
    cmd = build_command(browser, profile, debug_port, effective_proxy)
    kwargs = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if sys.platform.startswith("win"):
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    try:
        proc = subprocess.Popen(cmd, **kwargs)
    except OSError as e:
        _stop_core(entry)
        raise RuntimeError(f"浏览器启动失败:{e}")
    stop_event = threading.Event()
    entry.update(proc=proc, debug_port=debug_port, stop_event=stop_event)
    _running[profile["id"]] = entry
    # 标题前缀 + 颜色色条:常驻监听新标签页自动注入
    threading.Thread(
        target=watch_title_marker,
        args=(profile, debug_port, stop_event,
              lambda: proc.poll() is None),
        daemon=True).start()
    if profile.get("timezone"):
        threading.Thread(target=apply_timezone, args=(profile, debug_port), daemon=True).start()
    return cmd


def stop_profile(profile_id):
    entry = _running.pop(profile_id, None)
    if not entry:
        return False
    if entry.get("stop_event"):
        entry["stop_event"].set()
    proc, debug_port = entry["proc"], entry["debug_port"]
    if proc.poll() is not None:
        _stop_core(entry)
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
            _stop_core(entry)
            return True
    except Exception:
        pass
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    _stop_core(entry)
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


def _cdp_connect(ws_url):
    """连 CDP WebSocket,返回已完成握手的 socket;失败抛异常。"""
    m = re.match(r"ws://([^:/]+):(\d+)(/.*)", ws_url or "")
    if not m:
        raise ValueError("CDP 地址不对")
    host, wport, path = m.group(1), int(m.group(2)), m.group(3)
    sock = socket.create_connection((host, wport), timeout=3)
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}:{wport}\r\n"
                  f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                  f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = sock.recv(4096)
        if not chunk:
            sock.close()
            raise ConnectionError("CDP 握手被断开")
        resp += chunk
    if b"101" not in resp.split(b"\r\n")[0]:
        sock.close()
        raise ConnectionError("CDP 握手失败")
    return sock


def _ws_recv_frame(sock):
    """读一帧,返回 (opcode, payload);连接关闭抛 ConnectionError。"""
    def read_exact(n):
        data = b""
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:
                raise ConnectionError("CDP 连接关闭")
            data += chunk
        return data
    head = read_exact(2)
    opcode = head[0] & 0x0F
    length = head[1] & 0x7F
    if length == 126:
        length = struct.unpack(">H", read_exact(2))[0]
    elif length == 127:
        length = struct.unpack(">Q", read_exact(8))[0]
    if head[1] & 0x80:  # 服务端帧一般不掩码,兼容一下
        mask = read_exact(4)
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(read_exact(length)))
    else:
        payload = read_exact(length)
    return opcode, payload


def title_marker_script(profile):
    """生成注入脚本:标题加「彩色圆点 [环境名]」前缀 + 页面顶部同色色条。
    纯本地改显示,不联网、不读页面数据;前缀只加一次,SPA 改标题时
    MutationObserver 补回,自设标题触发的回调因已带前缀直接跳过,不循环。"""
    color = color_for(profile)
    prefix = f"{color_dot(color)} [{profile.get('name', '未命名环境')}] "
    return (
        "(()=>{if(window.top!==window.self)return;"
        f"const P={json.dumps(prefix, ensure_ascii=False)},C={json.dumps(color)};"
        "if(window.__xpbMarker===P)return;window.__xpbMarker=P;"
        "const fixTitle=()=>{const t=document.title||'';"
        "if(!t.startsWith(P))document.title=P+t};"
        "const fixBar=()=>{if(!document.body||document.getElementById('__xpb_bar'))return;"
        "const b=document.createElement('div');b.id='__xpb_bar';"
        "b.style.cssText='position:fixed;top:0;left:0;right:0;height:4px;z-index:2147483647;'"
        "+'pointer-events:none;background:'+C;"
        "document.body.appendChild(b)};"
        "const fix=()=>{fixTitle();fixBar()};"
        "fix();document.addEventListener('DOMContentLoaded',fix);"
        "new MutationObserver(fix).observe(document.documentElement,"
        "{childList:true,subtree:true,characterData:true});"
        "setInterval(fix,2000);})()"
    )


def _mark_target(ws_url, script, stop_event, done):
    """给一个标签页注册注入脚本并保持连接(连接断开注册可能失效,所以
    环境运行期间一直挂着;标签页关了连接自然断)。"""
    try:
        sock = _cdp_connect(ws_url)
    except Exception:
        done()
        return
    try:
        sock.settimeout(2)
        _ws_send_text(sock, json.dumps({"id": 1, "method": "Page.enable"}))
        _ws_send_text(sock, json.dumps({
            "id": 2, "method": "Page.addScriptToEvaluateOnNewDocument",
            "params": {"source": script}}))
        _ws_send_text(sock, json.dumps({
            "id": 3, "method": "Runtime.evaluate",
            "params": {"expression": script}}))
        while not stop_event.is_set():
            try:
                opcode, _ = _ws_recv_frame(sock)
            except socket.timeout:
                continue
            if opcode == 0x8:  # close
                break
    except Exception:
        pass
    finally:
        try:
            sock.close()
        except Exception:
            pass
        done()


def watch_title_marker(profile, debug_port, stop_event, is_alive,
                       poll_interval=1.0):
    """常驻监听:轮询标签页列表,新标签页(新开/导航产生的新 target)
    自动注入标题前缀与色条。chrome:// 等内部页注入会被浏览器拒绝,
    静默跳过(新标签页标题保持原样)。"""
    script = title_marker_script(profile)
    active = set()
    lock = threading.Lock()

    def make_done(target_id):
        def done():
            with lock:
                active.discard(target_id)
        return done

    while not stop_event.is_set() and is_alive():
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{debug_port}/json/list", timeout=2) as r:
                targets = json.loads(r.read())
        except Exception:
            stop_event.wait(poll_interval)
            continue
        for t in targets:
            if t.get("type") != "page" or not t.get("webSocketDebuggerUrl"):
                continue
            with lock:
                if t["id"] in active:
                    continue
                active.add(t["id"])
            threading.Thread(
                target=_mark_target,
                args=(t["webSocketDebuggerUrl"], script, stop_event,
                      make_done(t["id"])),
                daemon=True).start()
        stop_event.wait(poll_interval)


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
            profiles = [public_profile(p, running=is_running(p["id"]))
                        for p in store["profiles"]]
            core_type, core_path = detect_core(store)
            self._send_json({"profiles": profiles,
                             "browser_path": store.get("browser_path", ""),
                             "browser_label": browser_label(
                                 resolve_browser(store)),
                             "core_path": store.get("core_path", ""),
                             "core": {"found": bool(core_path), "type": core_type,
                                      "path": core_path},
                             "detected": [{"name": n, "path": p} for n, p in detect_browsers()]})
        elif path == "/api/core/download":
            self._send_json(dict(_core_download))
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
                    assign_color(store, p)
                    store["profiles"].append(p)
                    save_store(store)
                (PROFILES_ROOT / p["id"]).mkdir(parents=True, exist_ok=True)
                self._send_json({"ok": True, "profile": public_profile(p)})
            elif path == "/api/profiles/import":
                # 批量导入节点链接:一行一个,备注名当环境名
                lines = str(body.get("links", "")).splitlines()
                created, errors = [], []
                with _lock:
                    store = load_store()
                    for i, line in enumerate(lines, 1):
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        try:
                            node = parse_node_link(line)
                            p = sanitize_profile({
                                "name": node["name"] or f"{node['protocol']} 节点",
                                "start_url": str(body.get("start_url", "")).strip(),
                                "proxy_mode": "node", "node_link": line})
                        except ValueError as e:
                            errors.append({"line": i, "error": str(e)})
                            continue
                        assign_color(store, p)
                        store["profiles"].append(p)
                        created.append(p)
                    if created:
                        save_store(store)
                for p in created:
                    (PROFILES_ROOT / p["id"]).mkdir(parents=True, exist_ok=True)
                self._send_json({"ok": True, "created": len(created),
                                 "profiles": [public_profile(p) for p in created],
                                 "errors": errors})
            elif path == "/api/core/download":
                self._send_json(start_core_download())
            elif path == "/api/settings/pick-browser":
                # 弹本机文件对话框选浏览器(exe 或桌面快捷方式),选完自动保存
                picked = pick_browser_file()
                if not picked:
                    return self._send_json({"ok": True, "cancelled": True})
                target = resolve_shortcut(picked)
                if not os.path.isfile(target):
                    raise ValueError(f"选的文件不存在或快捷方式指向的目标不存在:{target}")
                with _lock:
                    store = load_store()
                    store["browser_path"] = target
                    save_store(store)
                self._send_json({"ok": True, "cancelled": False,
                                 "browser_path": target,
                                 "browser_label": browser_label(target)})
            elif path == "/api/settings":
                with _lock:
                    store = load_store()
                    if "browser_path" in body:
                        bp = str(body.get("browser_path", "")).strip()
                        store["browser_path"] = resolve_shortcut(bp) if bp else ""
                    if "core_path" in body:
                        store["core_path"] = str(body.get("core_path", "")).strip()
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
        except (RuntimeError, ValueError) as e:
            self._send_json({"error": str(e)}, 400)

    def do_PUT(self):
        if not self._guard(api=True):
            return
        m = re.match(r"^/api/profiles/([\w-]+)$", urlparse(self.path).path)
        if not m:
            return self._send_json({"error": "not found"}, 404)
        body = self._read_json()
        try:
            with _lock:
                store = load_store()
                for i, p in enumerate(store["profiles"]):
                    if p["id"] == m.group(1):
                        store["profiles"][i] = sanitize_profile(body, existing=p)
                        save_store(store)
                        return self._send_json(
                            {"ok": True, "profile": public_profile(store["profiles"][i])})
        except ValueError as e:
            return self._send_json({"error": str(e)}, 400)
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
.card::before{content:"";position:absolute;top:0;left:0;right:0;height:5px;background:var(--c,var(--blue))}
.card:hover{transform:translateY(-3px);box-shadow:0 14px 30px rgba(37,99,235,.15)}
.swatches{display:flex;gap:10px;margin-top:8px;flex-wrap:wrap}
.swatches label{margin:0;cursor:pointer}
.swatches input{position:absolute;opacity:0;width:0}
.swatches .sw{display:block;width:30px;height:30px;border-radius:50%;border:3px solid transparent;transition:.15s}
.swatches label:has(input:checked) .sw{border-color:#fff;box-shadow:0 0 0 2.5px var(--ink);transform:scale(1.12)}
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
.form input,.form textarea{width:100%;padding:11px 14px;border:1.5px solid var(--line);border-radius:12px;font:inherit}
.form textarea{resize:vertical;min-height:76px;word-break:break-all}
.form input:focus,.form textarea:focus{outline:none;border-color:var(--blue);box-shadow:0 0 0 4px rgba(37,99,235,.15)}
.modes{display:flex;gap:8px;margin-top:6px}
.modes label{flex:1;margin:0;padding:10px;border:1.5px solid var(--line);border-radius:12px;text-align:center;cursor:pointer;font-size:14px;color:var(--ink)}
.modes input{width:auto;margin-right:6px}
.modes label:has(input:checked){border-color:var(--blue);background:#eef2ff;color:var(--deep);font-weight:600}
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
<button class="btn-ghost" onclick="openSettings()">设置</button>
<button class="btn-ghost" onclick="dlgImport.showModal()">批量导入节点</button>
<button class="btn" onclick="openForm()">＋ 新建环境</button></div>
<div class="grid" id="grid"></div>
<div class="empty" id="empty" style="display:none">还没有环境,点「新建环境」创建第一个吧</div>
</main>
<footer>IP 隔离靠自备代理或节点(每环境各绑各的) · 同内核共享 TLS 指纹,防关联效果有限,重要账号请谨慎<br>本地运行 127.0.0.1 · 配置、节点链接与登录态都在本机 data/ 目录,不联网上报</footer>

<dialog id="dlg"><form class="form" method="dialog" onsubmit="return saveProfile(event)">
<h2 id="formTitle">新建环境</h2><p class="hint">名称必填,其余按需填</p>
<input type="hidden" id="f_id">
<label>环境名称 *</label><input id="f_name" required placeholder="如:Hark 账号 01">
<label>标记颜色(卡片色条 + 窗口标题圆点 + 页面顶部色条同色)</label>
<div class="swatches" id="f_colors"></div>
<label>起始网址</label><input id="f_start_url" placeholder="如:hark.com">
<label>出口方式</label>
<div class="modes">
<label><input type="radio" name="proxy_mode" value="none" onchange="toggleMode()">直连</label>
<label><input type="radio" name="proxy_mode" value="manual" onchange="toggleMode()">手填代理</label>
<label><input type="radio" name="proxy_mode" value="node" onchange="toggleMode()">节点链接</label>
</div>
<div id="box_proxy"><label>代理(HTTP / SOCKS5)</label><input id="f_proxy" placeholder="如:socks5://127.0.0.1:1080 或 http://127.0.0.1:7890"></div>
<div id="box_node"><label>节点分享链接(vless / trojan / ss / hysteria2)</label>
<textarea id="f_node_link" placeholder="粘贴 vless://… 之类的分享链接,启动时自动起本地核心转换"></textarea>
<p class="hint" id="nodeHint"></p></div>
<div class="row"><div><label>语言</label><input id="f_lang" placeholder="如:en-US / zh-CN"></div>
<div><label>时区</label><input id="f_timezone" placeholder="如:America/New_York"></div></div>
<label>User-Agent(可空,空=默认)</label><input id="f_user_agent" placeholder="留空用浏览器默认 UA">
<label>备注</label><input id="f_note" placeholder="给自己看的备注">
<div class="foot"><button type="button" class="btn-ghost" onclick="dlg.close()">取消</button>
<button class="btn">保存</button></div></form></dialog>

<dialog id="dlgSettings"><form class="form" method="dialog" onsubmit="return saveSettings(event)">
<h2>设置</h2><p class="hint" id="detectedInfo"></p>
<label>浏览器(留空=自动探测,推荐 Chrome)</label>
<div style="display:flex;gap:8px"><input id="s_browser_path" style="flex:1" placeholder="点右边「选择…」选 Chrome/Edge 的 exe 或桌面快捷方式">
<button type="button" class="btn-ghost" id="btnPickBrowser" onclick="pickBrowser()">选择…</button></div>
<p class="hint" id="browserLabelInfo"></p>
<label>节点核心路径(留空=自动探测 bin/ 文件夹与系统 PATH)</label>
<input id="s_core_path" placeholder="如:C:\tools\sing-box.exe">
<p class="hint" id="coreInfo"></p>
<button type="button" class="btn" id="btnCoreDl" onclick="downloadCore()">一键下载 sing-box 核心(约 32MB,官方 GitHub,校验哈希)</button>
<p class="hint" id="coreDlInfo"></p>
<p class="hint">节点链接需要 sing-box 或 xray 核心转换(试用包已自带 sing-box 核心,开箱可用;一键下载保留作更新/修复用)。也可以手动下载:
下载:<a href="https://github.com/SagerNet/sing-box/releases" target="_blank" rel="noreferrer">sing-box</a>(支持全部协议,含 hysteria2)/
<a href="https://github.com/XTLS/Xray-core/releases" target="_blank" rel="noreferrer">xray</a>(不支持 hysteria2),
把可执行文件放进本工具目录的 bin/ 文件夹即可,或在上面填路径。</p>
<div class="foot"><button type="button" class="btn-ghost" onclick="dlgSettings.close()">取消</button>
<button class="btn">保存</button></div></form></dialog>

<dialog id="dlgImport"><form class="form" method="dialog" onsubmit="return importLinks(event)">
<h2>批量导入节点</h2><p class="hint">一行一个分享链接(vless / trojan / ss / hysteria2),链接备注名当环境名</p>
<label>节点链接(可多行)</label><textarea id="i_links" style="min-height:140px" placeholder="vless://…#美国节点&#10;trojan://…#日本节点"></textarea>
<label>起始网址(可选,全部环境共用)</label><input id="i_start_url" placeholder="如:hark.com">
<div class="foot"><button type="button" class="btn-ghost" onclick="dlgImport.close()">取消</button>
<button class="btn">导入</button></div></form></dialog>
<div id="toast"></div>
<script>
const $=id=>document.getElementById(id);let profiles=[];
function toast(m){const t=$('toast');t.textContent=m;t.classList.add('show');setTimeout(()=>t.classList.remove('show'),2600)}
const TOKEN='__XPB_TOKEN__';
async function api(path,opt={}){opt.headers={...(opt.headers||{}),'X-XPB-Token':TOKEN};const r=await fetch(path,opt);const d=await r.json();if(!r.ok)throw new Error(d.error||'出错了');return d}
const esc=s=>String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const PALETTE=['#2563eb','#16a34a','#ea580c','#9333ea','#dc2626','#eab308','#92400e','#111827','#64748b'];
$('f_colors').innerHTML=PALETTE.map(c=>`<label><input type="radio" name="f_color" value="${c}"><span class="sw" style="background:${c}"></span></label>`).join('');
async function load(){
  const d=await api('/api/profiles');profiles=d.profiles;
  $('browserInfo').textContent=d.browser_path?('浏览器:'+(d.browser_label?d.browser_label+' · ':'')+d.browser_path)
    :(d.detected.length?('已探测到:'+d.detected[0].name+' · '+d.detected[0].path):'⚠ 没探测到 Chrome/Edge,请在设置里点「选择…」选浏览器');
  $('browserLabelInfo').textContent=d.browser_label?('当前使用:'+d.browser_label):'';
  $('detectedInfo').textContent=d.detected.length?('自动探测到:'+d.detected.map(x=>x.name).join('、')):'没探测到浏览器,请手填路径';
  $('s_browser_path').value=d.browser_path||'';
  $('s_core_path').value=d.core_path||'';
  $('coreInfo').textContent=d.core.found?('已找到核心:'+d.core.type+' · '+d.core.path)
    :'⚠ 还没找到 sing-box/xray 核心,节点链接暂时用不了(手填代理不受影响)';
  $('empty').style.display=profiles.length?'none':'block';
  $('grid').innerHTML=profiles.map(p=>`<article class="card" style="--c:${esc(p.color||'#2563eb')}">
    <h3><span class="avatar" style="background:${esc(p.color||'#2563eb')}22;color:${esc(p.color||'#2563eb')}"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3z"/></svg></span>
    ${esc(p.name)}<span class="grow" style="flex:1"></span><span class="dot ${p.running?'on':''}" title="${p.running?'运行中':'未运行'}"></span></h3>
    <div class="meta">
      ${p.start_url?`<span class="tag">${esc(p.start_url)}</span>`:''}
      ${p.has_node?`<span class="tag">节点 ${esc(p.node_protocol)}${p.node_name?' · '+esc(p.node_name):''}</span>`
        :(p.proxy?`<span class="tag">代理 ${esc(p.proxy.replace(/\/\/[^/@]+@/, '//***@'))}</span>`:'<span class="tag">直连</span>')}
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
function toggleMode(){const m=document.querySelector('input[name=proxy_mode]:checked').value;
  $('box_proxy').style.display=m==='manual'?'block':'none';
  $('box_node').style.display=m==='node'?'block':'none'}
function openForm(id){const p=profiles.find(x=>x.id===id)||{};
  $('formTitle').textContent=id?'编辑环境':'新建环境';
  for(const k of['id','name','start_url','proxy','lang','timezone','user_agent','note'])
    $('f_'+k).value=p[k]||'';
  $('f_node_link').value='';  // 链接含密钥不回填,留空=不改
  $('nodeHint').textContent=p.has_node
    ?`已保存节点:${p.node_protocol}${p.node_name?' · '+p.node_name:''}(留空不改,粘贴新链接则替换)`:'';
  const color=PALETTE.includes(p.color)?p.color:PALETTE[profiles.length%PALETTE.length];
  document.querySelector(`input[name=f_color][value="${color}"]`).checked=true;
  const mode=p.has_node?'node':(p.proxy?'manual':'none');
  document.querySelector(`input[name=proxy_mode][value=${mode}]`).checked=true;
  toggleMode();dlg.showModal()}
async function saveProfile(e){e.preventDefault();
  const body={};for(const k of['name','start_url','proxy','lang','timezone','user_agent','note'])
    body[k]=$('f_'+k).value.trim();
  body.color=document.querySelector('input[name=f_color]:checked').value;
  body.proxy_mode=document.querySelector('input[name=proxy_mode]:checked').value;
  body.node_link=$('f_node_link').value.trim();
  try{const id=$('f_id').value;
    await api(id?'/api/profiles/'+id:'/api/profiles',
      {method:id?'PUT':'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    dlg.close();toast('已保存');load()}catch(err){toast(err.message)}return false}
async function del(id){const p=profiles.find(x=>x.id===id);
  if(!confirm(`删除环境「${p.name}」?\n点确定只删列表;随后会再问要不要连登录数据一起删。`))return;
  const wipe=confirm('连这个环境的登录数据(Cookie 等)一起删除吗?\n确定=一起删(不可恢复),取消=保留数据');
  await api(`/api/profiles/${id}?wipe=${wipe?1:0}`,{method:'DELETE'});toast('已删除');load()}
function openSettings(){dlgSettings.showModal()}
async function pickBrowser(){
  const btn=$('btnPickBrowser');btn.disabled=true;btn.textContent='选择中…';
  try{const d=await api('/api/settings/pick-browser',{method:'POST'});
    if(!d.cancelled){$('s_browser_path').value=d.browser_path;
      $('browserLabelInfo').textContent='当前使用:'+d.browser_label;
      toast('已选好:'+d.browser_label);load()}
  }catch(e){toast(e.message)}
  btn.disabled=false;btn.textContent='选择…'}
async function downloadCore(){
  const btn=$('btnCoreDl'),info=$('coreDlInfo');btn.disabled=true;
  try{await api('/api/core/download',{method:'POST'});
    for(;;){await new Promise(r=>setTimeout(r,800));
      const d=await api('/api/core/download');
      info.textContent=d.state==='downloading'
        ?('下载中…'+(d.percent?d.percent+'%':'')):d.message;
      if(d.state==='done'){toast('核心已就绪');load();break}
      if(d.state==='error'){toast(d.message);break}}
  }catch(e){info.textContent=e.message}
  btn.disabled=false}

async function saveSettings(e){e.preventDefault();
  await api('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({browser_path:$('s_browser_path').value.trim(),
                         core_path:$('s_core_path').value.trim()})});
  dlgSettings.close();toast('已保存');load();return false}
async function importLinks(e){e.preventDefault();
  try{const d=await api('/api/profiles/import',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({links:$('i_links').value,start_url:$('i_start_url').value.trim()})});
    dlgImport.close();$('i_links').value='';
    toast(`导入 ${d.created} 个环境`+(d.errors.length?`,${d.errors.length} 行失败(第 ${d.errors.map(x=>x.line).join('、')} 行)`:''));
    load()}catch(err){toast(err.message)}return false}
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
        # 收掉所有环境与节点核心,别留孤儿进程
        for pid in list(_running):
            stop_profile(pid)
        print("\n已退出(环境窗口与节点核心已一并关闭)")


if __name__ == "__main__":
    main()
