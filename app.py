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
- 账号密码默认不存;只有用户主动建「加密密码池」(v0.6.4)时才把
  Chrome 导出的密码 CSV 用主密码(PBKDF2 派生密钥 +
  ChaCha20-Poly1305)加密存 data/password-vault.json,解锁还要
  2FAS 动态码双重验证,明文只进内存、临时文件覆写删除,接口
  不回显密码。节点链接含密钥,只存本地配置文件(权限收紧 600),
  界面打码,接口不回显
- 不联网上报、无遥测、无自动更新;联网动作只有用户主动触发的:
  设置里点「一键下载核心」(从 sing-box 官方 GitHub 下载并校验 SHA256)、
  点「刷新订阅」(只 GET 用户自己填的订阅地址)、节点测速/自动切换
  健康检查(经节点请求测速端点);定时自动刷新订阅(v0.5.0,用户在
  环境里设了间隔才开,同样只 GET 用户填的订阅地址);分流规则集
  自动更新(v0.6.0,开了「国内直连」才从 sing-box 官方仓库拉
  geosite-cn/geoip-cn,失败用本地缓存/包内离线版)
- 配置只存本地 JSON(data/profiles.json)

只用 Python 标准库,免装依赖。Python 3.9+ 即可。
"""
import base64
import ctypes
import hashlib
import hmac
import io
import json
import math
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
import traceback
import urllib.request
import uuid
import zipfile
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote, quote

APP_NAME = "小葭多账号隔离浏览器"
VERSION = "0.7.0-beta2"
HOST = "127.0.0.1"
PORT = int(os.environ.get("XPB_PORT", "18765"))

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("XPB_DATA_DIR", BASE_DIR / "data"))
PROFILES_FILE = DATA_DIR / "profiles.json"
PROFILES_ROOT = DATA_DIR / "profiles"
CORES_DIR = DATA_DIR / "cores"  # 节点核心的临时配置(含密钥,600,停环境即删)
# 每次启动随机生成,只注入本机管理页;防任意网页跨站调用本地接口(CSRF/DNS rebinding)
API_TOKEN = os.environ.get("XPB_TOKEN") or secrets.token_urlsafe(32)

_lock = threading.RLock()  # is_running 清理时会在持锁路径里再进锁
_server = None  # main() 里赋值,供「退出」接口关后端
_shutdown_started = False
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
def _node_entry(link, source="manual"):
    node = parse_node_link(link)  # 非法抛 ValueError
    return {"id": uuid.uuid4().hex[:10], "link": link,
            "name": node["name"], "protocol": node["protocol"],
            "source": source if source in ("manual", "subscription") else "manual"}


def active_node(p):
    """环境当前使用的节点条目(没有返回 None)。"""
    nodes = p.get("nodes") or []
    for n in nodes:
        if n.get("id") == p.get("active_node_id"):
            return n
    return nodes[0] if nodes else None


def proxy_mode_of(p):
    mode = str(p.get("proxy_mode", "")).strip().lower()
    if mode in ("none", "manual", "node"):
        return mode
    if p.get("nodes") or p.get("node_link"):
        return "node"
    return "manual" if p.get("proxy") else "none"


# ---------------------------------------------------------------- 分流(v0.6.0)
# 全局路由模式(设置里统一改,像 Throne):global=全部走节点(默认,旧行为)
# bypass_cn=国内直连/国外走节点,direct=全部直连。每环境可单独覆盖
# (profile["route_mode"] 空=跟随全局)。自定义直连/走节点域名在设置里填,
# 优先级高于默认规则集。规则集用 sing-box 官方 geosite-cn/geoip-cn(.srs),
# 试用包内带离线版(rules/),开启分流后自动从官方仓库更新到 data/rules/,
# 失败用缓存。DNS:国内域名走国内 DNS(223.5.5.5)直连解析,国外域名经节点
# 用 8.8.8.8 解析,防污染也防泄漏。
ROUTE_MODES = ("global", "bypass_cn", "direct")
ROUTE_MODE_LABELS = {"global": "全部走节点", "bypass_cn": "国内直连",
                     "direct": "全部直连"}
RULESET_URLS = {
    "geosite-cn": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
    "geoip-cn": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
}
RULESET_MAX_AGE = 24 * 3600  # 缓存超过一天后台自动更新
# 规则集拿不到时的兜底:常见国内域名后缀(不全,但保底)
CN_DOMAIN_SUFFIXES = [
    "cn", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "baidu.com", "qq.com", "taobao.com", "tmall.com", "jd.com",
    "bilibili.com", "zhihu.com", "weibo.com", "163.com", "126.com",
    "aliyun.com", "alipay.com", "weixin.qq.com", "douyin.com",
    "toutiao.com", "csdn.net", "gitee.com", "mi.com", "huawei.com",
]
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
_ruleset_lock = threading.Lock()
_ruleset_updating = False
_ruleset_last = None  # {at, ok, message} 上次更新结果,界面显示用


def sanitize_domains(raw, field="域名"):
    """整理自定义域名列表(字符串多行或列表):去协议/路径/通配符,小写去重。
    非法行抛 ValueError(指出是哪行)。"""
    if raw is None:
        return []
    lines = raw.splitlines() if isinstance(raw, str) else list(raw)
    out, seen = [], set()
    for line in lines:
        for part in str(line).replace(",", "\n").splitlines():
            d = part.strip().lower()
            if not d or d.startswith("#"):
                continue
            if "://" in d:
                d = urlparse(d).hostname or ""
            d = d.split("/")[0].split(":")[0].lstrip("*").lstrip(".").rstrip(".")
            if not _DOMAIN_RE.match(d):
                raise ValueError(f"{field}里有一行不是域名:{part.strip()[:60]}")
            if d not in seen:
                seen.add(d)
                out.append(d)
    return out[:500]


def route_mode_of(store, profile=None):
    """环境实际分流模式:环境覆盖优先,否则全局,默认全部走节点。"""
    own = str((profile or {}).get("route_mode", "")).strip().lower()
    if own in ROUTE_MODES:
        return own
    mode = str((store or {}).get("route_mode", "")).strip().lower()
    return mode if mode in ROUTE_MODES else "global"


# ---------------------------------------------------------------- 启动验 IP(v0.6.8 首开,v0.6.10 改每次)
# 所有环境每次正常启动只打开 IP 检测页核对出口,不打开起始网址/
# 网站账号页(如 Hark)——先确认出口 IP 对了再手动开要用的网页。
# 设置里可开关(默认开)、可改检测页地址;卡片「验IP」随时手动验。
# 配置键沿用 first_open_ip_check,旧配置升级不用迁移。
DEFAULT_IP_CHECK_URL = "https://ip.sb"
# 第二页用 ipinfo.io/json:浏览器打开直接显示出口 IP/城市/地区/国家;
# ipinfo.io 首页是产品页,不显示出口 IP(v0.6.11 修)。
DEFAULT_IP_CHECK_URL2 = "https://ipinfo.io/json"
_OLD_IP_CHECK_URL2 = {"ipinfo.io", "ipinfo.io/",
                      "http://ipinfo.io", "http://ipinfo.io/",
                      "https://ipinfo.io", "https://ipinfo.io/"}


def migrate_ip_check_url2(url):
    """旧默认第二检测页(ipinfo.io 首页)自动迁移到 /json;
    用户自填的其他地址原样保留。"""
    text = str(url or "").strip()
    return DEFAULT_IP_CHECK_URL2 if text.lower() in _OLD_IP_CHECK_URL2 else text


def ip_check_settings(store):
    """(是否开启, [检测页地址1, 地址2])。旧配置无字段默认开、
    默认 ip.sb + ipinfo.io/json 两个标签页;某个地址存空串则只开另一个,
    两个都空回落默认第一个。"""
    store = store or {}
    enabled = store.get("first_open_ip_check", True)
    urls = []
    for key, default in (("ip_check_url", DEFAULT_IP_CHECK_URL),
                         ("ip_check_url2", DEFAULT_IP_CHECK_URL2)):
        if key not in store:
            urls.append(default)
            continue
        url = str(store.get(key, "") or "").strip()
        if key == "ip_check_url2":
            url = migrate_ip_check_url2(url)
        if url and "://" not in url:
            url = "https://" + url
        if url:
            urls.append(url)
    return bool(enabled), urls or [DEFAULT_IP_CHECK_URL]


def sanitize_ip_check_url(raw, allow_empty=False):
    url = str(raw or "").strip()
    if not url:
        return "" if allow_empty else DEFAULT_IP_CHECK_URL
    if "://" not in url:
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", url):
            raise ValueError("IP 检测页地址不对,请填如 https://ip.sb")
        url = "https://" + url
    host = urlparse(url).hostname or ""
    if (not re.match(r"^https?://", url) or len(url) > 500
            or not ("." in host or host == "localhost")):
        raise ValueError("IP 检测页地址不对,请填如 https://ip.sb")
    return url


# ---------------------------------------------------------------- 默认搜索引擎(v0.6.15)
# 全局设置 default_search_engine:bing(默认)/google/none(不干预)。
# 每个环境启动前(浏览器未运行)把搜索引擎写进该 profile 的
# Default/Preferences;运行中 Chrome 退出时会覆盖 Preferences,
# 所以只在启动前写,运行中的环境下次启动自动生效。
SEARCH_ENGINES = ("bing", "google", "none")
DEFAULT_SEARCH_ENGINE = "bing"


def search_engine_of(store):
    """全局默认搜索引擎;旧配置无字段默认 Bing。"""
    value = str((store or {}).get("default_search_engine", "")).strip().lower()
    return value if value in SEARCH_ENGINES else DEFAULT_SEARCH_ENGINE


def _search_provider_template(engine):
    """Chrome Preferences 里 default_search_provider_data.template_url_data
    的完整字段(缺字段 Chrome 可能判定损坏重置,故给全默认值)。"""
    base = {
        "short_name": "", "keyword": "", "favicon_url": "", "url": "",
        "suggestions_url": "", "instant_url": "", "image_url": "",
        "new_tab_url": "", "search_url_post_params": "",
        "suggestions_url_post_params": "", "instant_url_post_params": "",
        "image_url_post_params": "", "alternate_urls": [],
        "input_encodings": ["UTF-8"], "date_created": "0",
        "last_modified": "0", "prepopulate_id": 0,
        "created_by_policy": False, "is_active": 1,
        "safe_for_autoreplace": False, "last_visited": "0",
        "usage_count": 0,
    }
    if engine == "bing":
        base.update({
            "short_name": "Bing", "keyword": "bing.com",
            "url": "https://www.bing.com/search?q={searchTerms}&PC=U316&FORM=CHROMN",
            "suggestions_url": "https://www.bing.com/osjson.aspx?query={searchTerms}&language={language}",
            "favicon_url": "https://www.bing.com/sa/simg/favicon-trans-bg-blue-mg.ico",
        })
    elif engine == "google":
        base.update({
            "short_name": "Google", "keyword": "google.com",
            "url": "https://www.google.com/search?q={searchTerms}",
            "suggestions_url": "https://www.google.com/complete/search?client=chrome&q={searchTerms}",
            "favicon_url": "https://www.google.com/favicon.ico",
        })
    return base


def apply_search_engine(profile_id, engine):
    """启动前把默认搜索引擎写进 profile 的 Default/Preferences。
    engine=none 什么都不写;Preferences 不存在则建最小 JSON(Chrome
    启动时合并其余默认);存在则读-改-写保留其他键;JSON 损坏跳过
    不弄坏 profile。返回 True=已写入。"""
    if engine not in ("bing", "google"):
        return False
    prefs_path = PROFILES_ROOT / profile_id / "Default" / "Preferences"
    prefs = {}
    if prefs_path.is_file():
        try:
            prefs = json.loads(prefs_path.read_text(encoding="utf-8"))
        except Exception:
            print(f"[search-engine] {profile_id} Preferences 损坏,跳过")
            return False
        if not isinstance(prefs, dict):
            print(f"[search-engine] {profile_id} Preferences 格式不对,跳过")
            return False
    template = _search_provider_template(engine)
    data = prefs.get("default_search_provider_data")
    if not isinstance(data, dict):
        data = {}
    data["template_url_data"] = template
    prefs["default_search_provider_data"] = data
    prefs["default_search_provider"] = {
        "enabled": True,
        "name": template["short_name"],
        "keyword": template["keyword"],
        "search_url": template["url"],
        "suggest_url": template["suggestions_url"],
        "favicon_url": template["favicon_url"],
    }
    try:
        prefs_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = prefs_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(prefs, ensure_ascii=False),
                       encoding="utf-8")
        tmp.replace(prefs_path)
    except OSError as e:
        print(f"[search-engine] {profile_id} Preferences 写入失败:{e}")
        return False
    return True


def _ruleset_file(name):
    """规则集文件:优先 data/rules/ 缓存(自动更新的),其次包内 rules/ 离线版。"""
    cache = DATA_DIR / "rules" / f"{name}.srs"
    if cache.is_file():
        return cache, "cache"
    bundled = BASE_DIR / "rules" / f"{name}.srs"
    if bundled.is_file():
        return bundled, "bundled"
    return None, ""


def rulesets_status():
    out = []
    for name in RULESET_URLS:
        path, source = _ruleset_file(name)
        out.append({"name": name, "available": bool(path), "source": source,
                    "size": path.stat().st_size if path else 0,
                    "updated_at": int(path.stat().st_mtime) if path else 0})
    return out


def _fetch_url_bytes(url, timeout=12, deadline=None):
    """直连优先,失败试本机常见代理端口(Throne 2080 / Clash 7890)。
    每条路线有连接超时,整段读取有总时限——慢速滴数据也拖不死,
    到点抛错走下一条路线/报错(v0.6.5 修规则集「更新中」卡死)。"""
    errors = []
    for route in (None, "http://127.0.0.1:2080", "http://127.0.0.1:7890"):
        if deadline and time.time() > deadline:
            errors.append("总时限已到")
            break
        try:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler(
                    {"http": route, "https": route} if route else {}))
            req = urllib.request.Request(
                url, headers={"User-Agent": "xiaojia-profile-browser"})
            left = timeout
            if deadline:
                left = max(1, min(timeout, deadline - time.time()))
            with opener.open(req, timeout=left) as r:
                chunks = []
                while True:
                    if deadline and time.time() > deadline:
                        raise TimeoutError("下载超时")
                    chunk = r.read(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                return b"".join(chunks)
        except Exception as e:
            errors.append(f"{'直连' if route is None else route}:{e}")
    raise RuntimeError("; ".join(errors))


def download_rulesets(fetch_fn=None, deadline_s=50):
    """从 sing-box 官方仓库拉 geosite-cn/geoip-cn 到 data/rules/。
    校验 SRS 魔数才落盘;单个失败不影响另一个,旧缓存保留。
    全程总时限 deadline_s 秒,结果记 _ruleset_last 供界面显示;
    已有更新在跑时直接返回,不并发下载。"""
    global _ruleset_updating, _ruleset_last
    with _ruleset_lock:
        if _ruleset_updating:
            return {"ok": False, "busy": True,
                    "message": "规则集正在更新中,请稍候",
                    "results": [], "rulesets": rulesets_status()}
        _ruleset_updating = True
    deadline = time.time() + deadline_s
    fetch = fetch_fn or (lambda url: _fetch_url_bytes(url, deadline=deadline))
    results = []
    try:
        for name, url in RULESET_URLS.items():
            try:
                if time.time() > deadline:
                    raise TimeoutError("更新超时")
                data = fetch(url)
                if not data.startswith(b"SRS") or len(data) < 1000:
                    raise RuntimeError("下载内容不是有效的 .srs 规则集")
                folder = DATA_DIR / "rules"
                folder.mkdir(parents=True, exist_ok=True)
                tmp = folder / f"{name}.srs.tmp"
                tmp.write_bytes(data)
                os.replace(tmp, folder / f"{name}.srs")
                results.append({"name": name, "ok": True, "size": len(data)})
            except Exception as e:
                results.append({"name": name, "ok": False,
                                "error": str(e)[:200]})
    finally:
        with _ruleset_lock:
            _ruleset_updating = False
    ok = all(r["ok"] for r in results)
    message = ("规则集已更新" if ok else
               "更新失败,继续用本地缓存:" +
               "; ".join(f"{r['name']} {r.get('error', '')}"
                         for r in results if not r["ok"])[:160])
    _ruleset_last = {"at": int(time.time()), "ok": ok, "message": message}
    return {"ok": ok, "message": message, "results": results,
            "rulesets": rulesets_status()}


def _rulesets_stale():
    for name in RULESET_URLS:
        path, source = _ruleset_file(name)
        if not path or source != "cache":
            return True
        if time.time() - path.stat().st_mtime > RULESET_MAX_AGE:
            return True
    return False


def _bypass_in_use(store):
    if route_mode_of(store) == "bypass_cn":
        return True
    return any(route_mode_of(store, p) == "bypass_cn"
               for p in store.get("profiles", []))


def maybe_update_rulesets_async(store):
    """开了国内直连且规则集过期/只有离线版时,后台自动更新;
    更新成功后重启运行中的核心让新规则生效。失败静默用缓存。"""
    if not _bypass_in_use(store) or not _rulesets_stale():
        return False
    with _ruleset_lock:
        if _ruleset_updating:
            return False

    def worker():
        try:
            result = download_rulesets()
            if result["ok"]:
                with _lock:
                    fresh = load_store()
                restart_running_cores(fresh)
        except Exception:
            pass

    threading.Thread(target=worker, daemon=True).start()
    return True


def watch_rulesets():
    """定时检查规则集是否过期(每 6 小时看一眼,过期才拉)。"""
    while True:
        time.sleep(6 * 3600)
        try:
            with _lock:
                store = load_store()
            maybe_update_rulesets_async(store)
        except Exception:
            pass


def _sync_node_fields(p):
    """把 nodes/active 同步到旧字段 node_link/node_name/node_protocol,
    保证旧版代码/数据互认;出口不是节点模式时 node_link 置空。"""
    nodes = p.get("nodes") or []
    act = active_node(p)
    if act and act.get("id") != p.get("active_node_id"):
        p["active_node_id"] = act["id"]
    if not nodes:
        p["active_node_id"] = ""
    if proxy_mode_of(p) == "node" and act:
        p["node_link"] = act["link"]
        p["node_name"] = act.get("name", "")
        p["node_protocol"] = act.get("protocol", "")
    else:
        p["node_link"] = ""
        p["node_name"] = act.get("name", "") if act else ""
        p["node_protocol"] = act.get("protocol", "") if act else ""


def migrate_profile_nodes(p):
    """旧版单节点(node_link)迁移成节点列表第一项。返回是否改动。"""
    changed = False
    nodes = p.get("nodes")
    if not isinstance(nodes, list):
        nodes = []
        p["nodes"] = nodes
        changed = True
    clean = []
    for n in nodes:
        if isinstance(n, dict) and str(n.get("link", "")).strip():
            entry = {"id": str(n.get("id") or uuid.uuid4().hex[:10]),
                     "link": str(n["link"]).strip(),
                     "name": str(n.get("name", "")),
                     "protocol": str(n.get("protocol", "")),
                     "source": n.get("source") if n.get("source") in
                     ("manual", "subscription") else "manual"}
            if isinstance(n.get("last_test"), dict):
                entry["last_test"] = n["last_test"]
            if not entry["protocol"]:
                try:
                    parsed = parse_node_link(entry["link"])
                    entry["name"], entry["protocol"] = parsed["name"], parsed["protocol"]
                except ValueError:
                    pass
            clean.append(entry)
    if clean != nodes:
        p["nodes"] = nodes = clean
        changed = True
    legacy = str(p.get("node_link", "")).strip()
    if legacy and all(n["link"] != legacy for n in nodes):
        try:
            nodes.insert(0, _node_entry(legacy))
        except ValueError:
            nodes.insert(0, {"id": uuid.uuid4().hex[:10], "link": legacy,
                             "name": str(p.get("node_name", "")),
                             "protocol": str(p.get("node_protocol", ""))})
        changed = True
    if nodes and p.get("active_node_id") not in [n["id"] for n in nodes]:
        # 旧数据当前节点就是 node_link 对应那条;找不到则用第一条
        match = next((n for n in nodes if n["link"] == legacy), nodes[0])
        p["active_node_id"] = match["id"]
        changed = True
    if "proxy_mode" not in p:
        p["proxy_mode"] = proxy_mode_of(p)
        changed = True
    before = (p.get("node_link"), p.get("node_name"), p.get("node_protocol"))
    _sync_node_fields(p)
    if before != (p.get("node_link"), p.get("node_name"), p.get("node_protocol")):
        changed = True
    return changed



def _text(v):
    """任意 JSON 值转文本:None/列表/字典一律当空,别把 None 存成 'None'。"""
    return v.strip() if isinstance(v, str) else (
        str(v).strip() if isinstance(v, (int, float)) else "")


SITE_MANUAL_LIMIT = 20    # 手动添加的网站行上限(卡片常显)
SITE_IMPORT_LIMIT = 100   # 密码导入生成的备注行上限(卡片默认折叠)


def is_junk_site_url(url):
    """密码导入生成备注时过滤垃圾行:IP 地址、localhost、内网域名、
    随机串域名(长十六进制/无元音的长字母数字标签)、浏览器内部页等。
    这类行对认账号没用,只会把卡片撑乱。"""
    u = str(url or "").strip().lower()
    if not u:
        return True
    if u.startswith(("chrome://", "chrome-extension://", "about:",
                     "file://", "data:", "javascript:", "view-source:")):
        return True
    host = urlparse(u if "://" in u else "//" + u).hostname or ""
    if not host:
        return True
    if host in ("localhost",) or host.endswith(
            (".localhost", ".local", ".lan", ".home", ".internal",
             ".intranet", ".corp")):
        return True
    # IP 地址(v4/v6,含带端口的 1.2.3.4:8080)
    try:
        import ipaddress
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2 or not labels[-1].isalpha() or len(labels[-1]) < 2:
        return True  # 无点主机名/数字结尾,不是正常网站
    for lab in labels[:-1]:
        if len(lab) >= 12 and all(c in "0123456789abcdef" for c in lab):
            return True  # 长十六进制随机串,如 06e702845e112abc…
        if len(lab) >= 16 and lab.isalnum():
            vowels = sum(c in "aeiou" for c in lab)
            digits = sum(c.isdigit() for c in lab)
            if vowels <= 1 or digits >= len(lab) * 0.4:
                return True  # 长随机串(几乎无元音或数字占比高)
    return False


def migrate_profile_sites(p):
    """多网站+账号(v0.5.2):sites=[{id,url,account,source}]。
    source=manual 是用户手动添加的(卡片常显);source=import 是密码
    导入自动生成的备注行(卡片默认折叠成「导入账号 N 个」)。
    旧数据无 source:第一个网站(启动网址)按手动,其余按特征识别——
    IP/随机串等垃圾行标 import,正常域名暂按手动(编辑里可一键收起
    其余行或逐行改)。手动行排前面,start_url/account 同步第一个
    手动行(没有手动行才用第一个导入行),兼容启动/搜索。"""
    changed = False
    sites = p.get("sites")
    if not isinstance(sites, list):
        sites = []
        changed = True
    clean = []
    for i, s in enumerate(sites):
        if isinstance(s, dict) and _text(s.get("url")):
            src = s.get("source")
            if src not in ("manual", "import"):
                src = "manual" if i == 0 or not is_junk_site_url(s["url"]) \
                    else "import"
            clean.append({
                "id": _text(s.get("id")) or uuid.uuid4().hex[:10],
                "url": _text(s.get("url"))[:300],
                "account": _text(s.get("account"))[:120],
                "source": src})
    # 手动行在前、导入行在后(各自保持原顺序),并按来源分别限量
    manual = [x for x in clean if x["source"] == "manual"][:SITE_MANUAL_LIMIT]
    imported = [x for x in clean if x["source"] == "import"][:SITE_IMPORT_LIMIT]
    clean = manual + imported
    if clean != sites:
        changed = True
    if not clean:
        url = str(p.get("start_url", "")).strip()
        account = str(p.get("account", "")).strip()
        if url or account:
            clean = [{"id": uuid.uuid4().hex[:10], "url": url,
                      "account": account, "source": "manual"}]
            changed = True
    p["sites"] = clean
    first = clean[0] if clean else {"url": "", "account": ""}
    if p.get("start_url") != first["url"]:
        p["start_url"] = first["url"]
        changed = True
    if p.get("account") != first["account"]:
        p["account"] = first["account"]
        changed = True
    return changed


def load_store():
    if PROFILES_FILE.exists():
        try:
            data = json.loads(PROFILES_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "profiles" in data:
                migrated = False
                for p in data.get("profiles", []):
                    if isinstance(p, dict) and (migrate_profile_nodes(p)
                                                or migrate_profile_sites(p)):
                        migrated = True
                if migrated:
                    # 迁移前备份一份旧 profiles.json(只备一次,不覆盖)
                    backup = PROFILES_FILE.with_name(
                        PROFILES_FILE.name + ".pre-multinode.bak")
                    if not backup.exists():
                        try:
                            shutil.copyfile(PROFILES_FILE, backup)
                            _chmod_private(backup)
                        except OSError:
                            pass
                    save_store(data)
                return data
        except Exception:
            pass
    return {"browser_path": "", "core_path": "", "route_mode": "global",
            "custom_direct_domains": [], "custom_proxy_domains": [],
            "first_open_ip_check": True,
            "ip_check_url": DEFAULT_IP_CHECK_URL,
            "ip_check_url2": DEFAULT_IP_CHECK_URL2,
            "default_search_engine": DEFAULT_SEARCH_ENGINE,
            "group_order": [],
            "notes": "",
            "notes_style": {"size": 15, "color": "#1c2430"},
            "profiles": []}


def _chmod_private(path):
    """配置文件含节点密钥,POSIX 下收紧到 600(Windows 无此概念,靠目录权限)。"""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def save_store(store):
    """写 profiles.json。失败(目录没权限/文件被占用/只读)抛中文
    RuntimeError 让接口回 JSON 错误,不能让连接直接断开——界面只会
    显示英文 Failed to fetch,用户根本不知道卡在哪(v0.6.7 修)。"""
    text = json.dumps(store, ensure_ascii=False, indent=2)
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = PROFILES_FILE.with_suffix(".tmp")
        tmp.write_text(text, encoding="utf-8")
        _chmod_private(tmp)
        try:
            tmp.replace(PROFILES_FILE)
        except PermissionError:
            # Windows 上目标文件被占用/只读时 replace 会拒:清只读位
            # 重试几次,再不行直接覆写目标文件兜底
            for _ in range(5):
                time.sleep(0.2)
                try:
                    if PROFILES_FILE.exists():
                        os.chmod(PROFILES_FILE, 0o600)
                    tmp.replace(PROFILES_FILE)
                    break
                except PermissionError:
                    continue
            else:
                PROFILES_FILE.write_text(text, encoding="utf-8")
                tmp.unlink(missing_ok=True)
        _chmod_private(PROFILES_FILE)
    except OSError as e:
        raise RuntimeError(
            f"保存失败:配置文件写不进去({PROFILES_FILE})。"
            "多半是文件夹权限不对或文件被占用——先点右上角「退出」"
            "彻底关掉工具再重新打开;还不行检查 data 文件夹"
            f"是不是只读。原始错误:{e}") from e


def sanitize_group_order(raw):
    """分组自定义顺序:字符串列表,去重、截断;新分组不在表里=排最后。"""
    if not isinstance(raw, list):
        raise ValueError("分组顺序格式不对")
    out = []
    for g in raw[:200]:
        g = str(g).strip()[:40]
        if g not in out:
            out.append(g)
    return out


def sanitize_profile_order(raw):
    """环境自定义顺序:环境 id 列表,去重;不在表里的环境按原顺序排最后。
    顺序就存在 profiles 数组本身,组内显示按数组顺序筛选。"""
    if not isinstance(raw, list):
        raise ValueError("环境顺序格式不对")
    out = []
    for pid in raw[:2000]:
        pid = str(pid).strip()[:80]
        if pid and pid not in out:
            out.append(pid)
    return out


NOTES_FONT_SIZES = (13, 15, 17, 20, 24)


def sanitize_notes_style(raw):
    """记事本字体设置:字号只收档位值,颜色只收 #rrggbb,非法回默认。"""
    style = {"size": 15, "color": "#1c2430"}
    if isinstance(raw, dict):
        try:
            size = int(raw.get("size"))
        except (TypeError, ValueError):
            size = 15
        if size in NOTES_FONT_SIZES:
            style["size"] = size
        color = str(raw.get("color") or "").strip().lower()
        if re.fullmatch(r"#[0-9a-f]{6}", color):
            style["color"] = color
    return style


def sanitize_profile(raw, existing=None):
    """整理环境字段。出口三选一 proxy_mode=none/manual/node;
    不带 proxy_mode 时按传入字段推断(传了节点链接用节点,传了 proxy 用手填)。
    一环境可存多个节点(p["nodes"] 列表),active_node_id 是当前使用的那个:
    - node_links:要新增的链接(列表,或多行字符串一行一个),重复的跳过
    - node_link:旧版单链接字段,非空时作为新增并切为当前(兼容旧接口)
    - remove_node_ids:要删除的节点 id 列表;删掉当前节点则自动切到剩下的第一条,
      删光最后一个节点且出口是节点模式时回落为直连
    - active_node_id:指定当前节点
    切到直连/手填代理不清节点列表,切回来还在。节点链接非法抛 ValueError。"""
    p = dict(existing or {})
    had_nodes = bool((existing or {}).get("nodes") or (existing or {}).get("node_link"))
    migrate_profile_nodes(p)
    p["name"] = str(raw.get("name", p.get("name", "未命名环境"))).strip()[:60] or "未命名环境"
    p["start_url"] = str(raw.get("start_url", p.get("start_url", ""))).strip()
    p["lang"] = str(raw.get("lang", p.get("lang", ""))).strip()
    p["timezone"] = str(raw.get("timezone", p.get("timezone", ""))).strip()
    p["user_agent"] = str(raw.get("user_agent", p.get("user_agent", ""))).strip()
    p["note"] = str(raw.get("note", p.get("note", ""))).strip()[:200]
    p["group"] = str(raw.get("group", p.get("group", ""))).strip()[:40]
    # 账号备注(v0.5.0):只记账号邮箱/用户名方便找号,明确不存密码
    p["account"] = str(raw.get("account", p.get("account", ""))).strip()[:120]
    # 多网站+账号(v0.5.2):传 sites 列表整表替换;没传则由旧字段迁移
    if isinstance(raw.get("sites"), (list, tuple)):
        p["sites"] = [{"id": _text(s.get("id")) or uuid.uuid4().hex[:10],
                       "url": _text(s.get("url"))[:300],
                       "account": _text(s.get("account"))[:120],
                       "source": s.get("source")
                       if s.get("source") in ("manual", "import")
                       else "manual"}
                      for s in raw["sites"] if isinstance(s, dict)
                      and _text(s.get("url"))]
        if p["sites"]:
            p["start_url"] = p["sites"][0]["url"]
            p["account"] = p["sites"][0]["account"]
        elif "start_url" not in raw and "account" not in raw:
            p["start_url"] = ""
            p["account"] = ""
    migrate_profile_sites(p)
    # 快捷键(v0.5.0):Ctrl+Alt+数字(1-9),空=不绑;唯一性在保存接口里处理
    if "hotkey" in raw:
        hk = str(raw.get("hotkey", "")).strip()
        if hk and hk not in "123456789":
            raise ValueError("快捷键只能选 Ctrl+Alt+1 到 Ctrl+Alt+9")
        p["hotkey"] = hk
    p.setdefault("hotkey", "")
    if "color" in raw:
        p["color"] = valid_color(raw.get("color"))
    p.setdefault("proxy", "")
    # ---- 订阅与自动切换(v0.4.0)
    # subscription_url 含 token:界面不回显,传空串=不改,clear_subscription 才清除
    if raw.get("clear_subscription"):
        p["subscription_url"] = ""
        p["subscription_updated_at"] = 0
    elif str(raw.get("subscription_url", "")).strip():
        sub_url = str(raw["subscription_url"]).strip()
        if not re.match(r"^https?://", sub_url):
            raise ValueError("订阅地址要以 http:// 或 https:// 开头")
        p["subscription_url"] = sub_url
    p.setdefault("subscription_url", "")
    p.setdefault("subscription_updated_at", 0)
    # 定时自动刷新订阅(v0.5.0):0=关,>0 为间隔小时数(上限一周)
    if "subscription_auto_hours" in raw:
        try:
            p["subscription_auto_hours"] = max(
                0, min(168, int(raw["subscription_auto_hours"])))
        except (TypeError, ValueError):
            raise ValueError("订阅自动刷新间隔要填小时数(0=关)")
    p.setdefault("subscription_auto_hours", 0)
    p.setdefault("subscription_last_attempt_at", 0)
    p.setdefault("subscription_last_result", None)
    p.setdefault("traffic_total_up", 0)
    p.setdefault("traffic_total_down", 0)
    if "auto_switch" in raw:
        p["auto_switch"] = bool(raw.get("auto_switch"))
    p.setdefault("auto_switch", False)
    if "auto_interval_min" in raw:
        try:
            p["auto_interval_min"] = max(1, min(120, int(raw["auto_interval_min"])))
        except (TypeError, ValueError):
            raise ValueError("自动检查间隔要填 1-120 的分钟数")
    p.setdefault("auto_interval_min", 5)
    # 分流覆盖(v0.6.0):空=跟随全局设置
    if "route_mode" in raw:
        rm = str(raw.get("route_mode", "")).strip().lower()
        if rm and rm not in ROUTE_MODES:
            raise ValueError("分流模式只能是跟随全局/全部走节点/国内直连/全部直连")
        p["route_mode"] = rm
    p.setdefault("route_mode", "")
    # 指纹伪装(v0.6.0):默认开;每环境固定种子,同环境每次启动指纹一致,
    # 不同环境不同。种子只存本地配置,不回显界面。
    if "fingerprint_enabled" in raw:
        p["fingerprint_enabled"] = bool(raw.get("fingerprint_enabled"))
    p.setdefault("fingerprint_enabled", True)
    if not str(p.get("fingerprint_seed", "")).strip():
        p["fingerprint_seed"] = uuid.uuid4().hex

    # ---- 节点列表增删
    remove_ids = raw.get("remove_node_ids") or []
    if isinstance(remove_ids, (list, tuple)):
        remove = {str(x) for x in remove_ids}
        if remove:
            p["nodes"] = [n for n in p["nodes"] if n["id"] not in remove]
    add_links = []
    raw_links = raw.get("node_links")
    if isinstance(raw_links, str):
        add_links += [ln.strip() for ln in raw_links.splitlines()]
    elif isinstance(raw_links, (list, tuple)):
        add_links += [str(ln).strip() for ln in raw_links]
    legacy_link = str(raw.get("node_link", "")).strip() if "node_link" in raw else ""
    if legacy_link:
        add_links.append(legacy_link)
    added = []
    for link in add_links:
        if not link or link.startswith("#"):
            continue
        existing_entry = next((n for n in p["nodes"] if n["link"] == link), None)
        if existing_entry:
            added.append(existing_entry)
            continue
        entry = _node_entry(link)  # 非法抛 ValueError(不回显链接)
        p["nodes"].append(entry)
        added.append(entry)
    if "active_node_id" in raw and str(raw.get("active_node_id") or ""):
        wanted = str(raw["active_node_id"])
        if wanted not in [n["id"] for n in p["nodes"]]:
            raise ValueError("要切换的节点不存在")
        p["active_node_id"] = wanted
    elif legacy_link and added:
        p["active_node_id"] = added[-1]["id"]
    elif added and not active_node(p):
        p["active_node_id"] = added[0]["id"]
    if p["nodes"] and p.get("active_node_id") not in [n["id"] for n in p["nodes"]]:
        p["active_node_id"] = p["nodes"][0]["id"]
    if not p["nodes"]:
        p["active_node_id"] = ""

    # ---- 出口方式
    mode = str(raw.get("proxy_mode", "")).strip().lower()
    if mode not in ("none", "manual", "node"):
        if added or legacy_link:
            mode = "node"
        elif "proxy" in raw and str(raw.get("proxy", "")).strip():
            mode = "manual"
        elif existing:
            mode = proxy_mode_of(p)
        else:
            mode = "manual" if str(raw.get("proxy", "")).strip() else "none"
    if "proxy" in raw:
        p["proxy"] = str(raw.get("proxy", "")).strip()
    if mode == "node" and not p["nodes"]:
        if had_nodes:
            mode = "none"  # 节点删光了:回落直连,不报错卡住保存
        elif p.get("subscription_url"):
            pass  # 只填了订阅还没刷新:允许保存,刷新后才有节点
        else:
            raise ValueError("选了节点链接模式,但没填节点链接")
    p["proxy_mode"] = mode
    _sync_node_fields(p)
    if "id" not in p:
        p["id"] = uuid.uuid4().hex[:12]
        p["created_at"] = int(time.time())
    # first_open_done 为旧版首开标记,v0.6.10 起每次启动都验 IP,
    # 标记保留兼容旧数据,不再影响启动打开什么。
    if existing is None:
        p["first_open_done"] = False
    elif "first_open_done" not in p:
        p["first_open_done"] = True
    else:
        p["first_open_done"] = bool(p["first_open_done"])
    return p


def public_profile(p, running=False, store=None):
    """给界面的环境表示:节点链接含密钥,绝不回显,只给协议与名称。"""
    migrate_profile_nodes(p)
    migrate_profile_sites(p)
    out = {k: v for k, v in p.items()
           if k not in ("node_link", "nodes", "subscription_url",
                        "fingerprint_seed")}
    out["fingerprint_enabled"] = bool(p.get("fingerprint_enabled", True))
    act = active_node(p)
    out["proxy_mode"] = proxy_mode_of(p)
    out["nodes"] = [{"id": n["id"], "name": n.get("name", ""),
                     "protocol": n.get("protocol", ""),
                     "source": n.get("source", "manual"),
                     "active": bool(act and n["id"] == act["id"]),
                     "last_test": n.get("last_test") or None}
                    for n in p.get("nodes", [])]
    # 订阅地址含 token 不回显,只给有没有 + 域名(方便认是哪家)
    sub_url = str(p.get("subscription_url", ""))
    out["has_subscription"] = bool(sub_url)
    out["subscription_host"] = urlparse(sub_url).hostname or "" if sub_url else ""
    out["subscription_node_count"] = sum(
        1 for n in p.get("nodes", []) if n.get("source") == "subscription")
    out.setdefault("subscription_updated_at", 0)
    out["auto_switch"] = bool(p.get("auto_switch"))
    out["auto_interval_min"] = int(p.get("auto_interval_min") or 5)
    out["last_switch"] = p.get("last_switch") or None
    entry = _running.get(p.get("id"))
    out["auto_paused"] = bool(running and entry and entry.get("auto_paused"))
    out.setdefault("group", "")
    out.setdefault("account", "")
    out["hotkey"] = str(p.get("hotkey", "") or "")
    out["subscription_auto_hours"] = int(p.get("subscription_auto_hours") or 0)
    out["subscription_last_result"] = p.get("subscription_last_result") or None
    out["traffic"] = profile_traffic(p, entry if running else None)
    out["disk"] = profile_disk_usage_cached(p)
    out["active_node_id"] = act["id"] if act else ""
    out["has_node"] = out["proxy_mode"] == "node" and bool(act)
    out["node_name"] = act.get("name", "") if act else ""
    out["node_protocol"] = act.get("protocol", "") if act else ""
    out["route_mode"] = str(p.get("route_mode", "") or "")
    out["effective_route_mode"] = route_mode_of(store or {}, p)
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


def install_shortcut():
    """把「小葭多账号隔离浏览器」快捷方式加到开始菜单和桌面(仅 Windows)。
    指向 start_windows.bat,工作目录=工具目录,带 icon.ico,窗口最小化启动。
    与包内 install_shortcut.bat 同一逻辑;路径经环境变量传入防注入。"""
    if not sys.platform.startswith("win"):
        raise RuntimeError("只有 Windows 能加开始菜单快捷方式")
    out = _run_powershell(
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
        "$dir=$env:XPB_DIR.TrimEnd('\\');"
        "$name=-join (@(0x5C0F,0x846D,0x591A,0x8D26,0x53F7,0x9694,0x79BB,"
        "0x6D4F,0x89C8,0x5668) | ForEach-Object { [char]$_ });"
        "$ws=New-Object -ComObject WScript.Shell;"
        "foreach($t in @([Environment]::GetFolderPath('Programs'),"
        "[Environment]::GetFolderPath('Desktop'))){"
        "$lnk=Join-Path $t ($name+'.lnk');"
        "$s=$ws.CreateShortcut($lnk);"
        "$s.TargetPath=Join-Path $dir 'start_windows.bat';"
        "$s.WorkingDirectory=$dir;"
        "$s.IconLocation=(Join-Path $dir 'icon.ico')+',0';"
        "$s.WindowStyle=7;"
        "$s.Description='Xiaojia Profile Browser';"
        "$s.Save();Write-Output $lnk}",
        {"XPB_DIR": str(BASE_DIR)}, timeout=30)
    created = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if not created:
        raise RuntimeError("创建快捷方式失败,请双击包里的 install_shortcut.bat 试试")
    return created


def ensure_shortcut():
    """启动时静默确保桌面/开始菜单有快捷方式(仅 Windows)。

    已有且指向当前目录 start_windows.bat 的不重复建;缺失或指向
    旧目录(覆盖升级换了文件夹)的自动补建/修正。返回新建的路径
    列表;非 Windows 或设了 XPB_NO_SHORTCUT=1 时直接返回 []。
    失败静默,不挡启动。
    """
    if not sys.platform.startswith("win"):
        return []
    if os.environ.get("XPB_NO_SHORTCUT") == "1":
        return []
    try:
        out = _run_powershell(
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
            "$dir=$env:XPB_DIR.TrimEnd('\\');"
            "$target=Join-Path $dir 'start_windows.bat';"
            "$name=-join (@(0x5C0F,0x846D,0x591A,0x8D26,0x53F7,0x9694,"
            "0x79BB,0x6D4F,0x89C8,0x5668) | ForEach-Object { [char]$_ });"
            "$ws=New-Object -ComObject WScript.Shell;"
            "foreach($t in @([Environment]::GetFolderPath('Programs'),"
            "[Environment]::GetFolderPath('Desktop'))){"
            "$lnk=Join-Path $t ($name+'.lnk');"
            "$cur='';if(Test-Path $lnk){"
            "$cur=$ws.CreateShortcut($lnk).TargetPath};"
            "if($cur -and ($cur.TrimEnd('\\') -ieq $target)){continue};"
            "$s=$ws.CreateShortcut($lnk);"
            "$s.TargetPath=$target;"
            "$s.WorkingDirectory=$dir;"
            "$s.IconLocation=(Join-Path $dir 'icon.ico')+',0';"
            "$s.WindowStyle=7;"
            "$s.Description='Xiaojia Profile Browser';"
            "$s.Save();Write-Output $lnk}",
            {"XPB_DIR": str(BASE_DIR)}, timeout=30)
    except Exception:
        return []
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


def ensure_shortcut_async():
    """后台线程跑 ensure_shortcut,建好了在控制台留一行,不弹窗。"""
    def _run():
        created = ensure_shortcut()
        if created:
            print("已自动创建快捷方式:" + ";".join(created))
    threading.Thread(target=_run, daemon=True).start()


# ---------------------------------------------------------------- 节点链接解析
SUPPORTED_SCHEMES = {"vless", "trojan", "ss", "hysteria2", "hy2", "wg", "wireguard"}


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
        raise ValueError("不支持的节点链接,只支持 vless:// trojan:// ss:// hysteria2:// wg://")
    scheme = m.group(1).lower()
    protocol = {"hy2": "hysteria2", "wg": "wireguard"}.get(scheme, scheme)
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

    if protocol == "hysteria2":
        # Throne 等客户端导出的是 host:20000-50000 这种端口段写法,
        # urlparse 会把端口段判非法;先摘出来转成 mport 参数。
        mrange = re.match(r"^(.*@[^:/]+):(\d+)-(\d+)$", rest)
        if mrange:
            rest = f"{mrange.group(1)}:{mrange.group(2)}"
            params.setdefault("mport", f"{mrange.group(2)}-{mrange.group(3)}")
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
    elif protocol == "wireguard":
        if not username:
            raise ValueError("wg 链接缺私钥")
        if not (params.get("publickey") or params.get("public-key")):
            raise ValueError("wg 链接缺 publickey(服务器公钥)")
        if not params.get("address"):
            raise ValueError("wg 链接缺 address(隧道内地址)")
        node["password"] = username  # 私钥
    return node


# ---------------------------------------------------------------- 订阅解析
_LINK_RE = re.compile(r"^(vless|trojan|ss|hysteria2|hy2|wg|wireguard)://\S+$", re.I)


def _links_from_text(text):
    links = []
    for line in text.splitlines():
        line = line.strip()
        if _LINK_RE.match(line):
            links.append(line)
    return links


def _yaml_scalar(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        return [_yaml_scalar(x) for x in v[1:-1].split(",") if x.strip()]
    if v.lower() in ("true", "false"):
        return v.lower() == "true"
    try:
        return int(v)
    except ValueError:
        return v


def _parse_clash_proxies(text):
    """极简 Clash YAML proxies 段解析(标准库无 YAML,只认常见写法):
    proxies: 下的 - name: ... 列表,含一层嵌套(ws-opts/grpc-opts/
    reality-opts/headers)。返回 [dict]。"""
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if re.match(r"^proxies\s*:\s*$", line):
            start = i + 1
            break
    if start is None:
        return []
    proxies, cur = [], None
    base_indent = None
    stack = []  # [(indent, dict)] 嵌套 dict 栈
    for line in lines[start:]:
        if not line.strip() or line.strip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()
        if indent == 0 and not stripped.startswith("- "):
            break  # proxies 段结束
        if stripped.startswith("- "):
            if base_indent is None:
                base_indent = indent
            if indent == base_indent:
                cur = {}
                proxies.append(cur)
                stack = [(base_indent + 2, cur)]
                stripped = stripped[2:].strip()
                indent = base_indent + 2
                if not stripped:
                    continue
            else:
                continue  # 嵌套列表(如 alpn 竖排)忽略
        if cur is None or ":" not in stripped:
            continue
        key, _, val = stripped.partition(":")
        key, val = key.strip(), val.strip()
        while stack and indent < stack[-1][0]:
            stack.pop()
        if not stack:
            stack = [(base_indent + 2, cur)]
        target = stack[-1][1]
        if not val:  # 嵌套 dict 开始
            child = {}
            target[key] = child
            stack.append((indent + 2, child))
        else:
            target[key] = _yaml_scalar(val)
    return proxies


def _clash_proxy_to_link(px):
    """Clash proxy dict 转分享链接;不支持的类型(vmss 等)返回 ""。"""
    ptype = str(px.get("type", "")).lower()
    name = quote(str(px.get("name", "")), safe="")
    server, port = str(px.get("server", "")), px.get("port")
    if not server or not port:
        return ""
    host = f"[{server}]" if ":" in server and not server.startswith("[") else server
    params = {}

    def put(k, v):
        if v not in (None, "", False):
            params[k] = str(v)

    network = str(px.get("network", "tcp")).lower()
    if network and network != "tcp":
        put("type", network)
    ws = px.get("ws-opts") or {}
    if isinstance(ws, dict):
        put("path", ws.get("path"))
        headers = ws.get("headers") or {}
        if isinstance(headers, dict):
            put("host", headers.get("Host") or headers.get("host"))
    grpc = px.get("grpc-opts") or {}
    if isinstance(grpc, dict):
        put("serviceName", grpc.get("grpc-service-name"))
    if px.get("skip-cert-verify"):
        put("allowInsecure", "1")
    alpn = px.get("alpn")
    if isinstance(alpn, list) and alpn:
        put("alpn", ",".join(str(a) for a in alpn))
    put("fp", px.get("client-fingerprint"))
    query = "&".join(f"{k}={quote(v, safe='')}" for k, v in params.items())
    suffix = (f"?{query}" if query else "") + (f"#{name}" if name else "")

    if ptype == "ss":
        cred = base64.urlsafe_b64encode(
            f"{px.get('cipher', '')}:{px.get('password', '')}".encode()
        ).decode().rstrip("=")
        if not px.get("cipher") or not px.get("password"):
            return ""
        return f"ss://{cred}@{host}:{port}#{name}"
    if ptype == "vless":
        if not px.get("uuid"):
            return ""
        reality = px.get("reality-opts") or {}
        if isinstance(reality, dict) and reality.get("public-key"):
            params.update(security="reality", pbk=str(reality["public-key"]),
                          sid=str(reality.get("short-id", "")))
        elif px.get("tls"):
            params["security"] = "tls"
        put("sni", px.get("servername") or px.get("sni"))
        put("flow", px.get("flow"))
        query = "&".join(f"{k}={quote(v, safe='')}" for k, v in params.items() if v)
        suffix = (f"?{query}" if query else "") + (f"#{name}" if name else "")
        return f"vless://{px['uuid']}@{host}:{port}{suffix}"
    if ptype == "trojan":
        if not px.get("password"):
            return ""
        put("sni", px.get("sni") or px.get("servername"))
        query = "&".join(f"{k}={quote(v, safe='')}" for k, v in params.items() if v)
        suffix = (f"?{query}" if query else "") + (f"#{name}" if name else "")
        return f"trojan://{quote(str(px['password']), safe='')}@{host}:{port}{suffix}"
    if ptype in ("hysteria2", "hy2"):
        password = px.get("password") or px.get("auth")
        if not password:
            return ""
        put("sni", px.get("sni"))
        if px.get("obfs"):
            put("obfs", px.get("obfs"))
            put("obfs-password", px.get("obfs-password"))
        put("mport", px.get("ports"))
        query = "&".join(f"{k}={quote(v, safe='')}" for k, v in params.items() if v)
        suffix = (f"?{query}" if query else "") + (f"#{name}" if name else "")
        return f"hysteria2://{quote(str(password), safe='')}@{host}:{port}{suffix}"
    return ""


def parse_subscription_text(text):
    """解析订阅内容,返回 (有效链接列表, 跳过条数)。
    支持:明文链接逐行 / 整体 base64 编码的链接列表 / Clash YAML。"""
    text = (text or "").strip()
    if not text:
        return [], 0
    links = _links_from_text(text)
    if not links and "proxies" in text:
        skipped = 0
        for px in _parse_clash_proxies(text):
            link = _clash_proxy_to_link(px)
            if link:
                links.append(link)
            else:
                skipped += 1
        valid, bad = _valid_links(links)
        return valid, skipped + bad
    if not links:
        compact = re.sub(r"\s+", "", text)
        try:
            decoded = _b64decode_text(compact)
            links = _links_from_text(decoded)
        except Exception:
            links = []
    return _valid_links(links)


def _valid_links(links):
    valid, bad, seen = [], 0, set()
    for link in links:
        if link in seen:
            continue
        seen.add(link)
        try:
            parse_node_link(link)
            valid.append(link)
        except ValueError:
            bad += 1
    return valid, bad


def fetch_subscription(url, timeout=20):
    """拉订阅:只 GET 用户填的地址,带常见客户端 UA(很多面板按 UA
    返回 base64 链接列表);直连不通试本机 2080/7890 代理(同核心下载)。"""
    if not re.match(r"^https?://", url or ""):
        raise ValueError("订阅地址要以 http:// 或 https:// 开头")
    routes = [None, "http://127.0.0.1:2080", "http://127.0.0.1:7890"]
    errors = []
    for route in routes:
        try:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler(
                    {"http": route, "https": route} if route else {}))
            req = urllib.request.Request(url, headers={
                "User-Agent": "v2rayN/6.0 xiaojia-profile-browser",
                "Accept": "*/*"})
            with opener.open(req, timeout=timeout) as r:
                data = r.read(4 * 1024 * 1024)
            return data.decode("utf-8", "replace")
        except Exception as e:
            errors.append(f"{'直连' if route is None else route}:{e}")
    raise RuntimeError("订阅拉取失败," + "; ".join(errors))


def refresh_subscription(store, profile, fetch_fn=None):
    """刷新环境订阅:订阅节点整表替换,手动节点保留;当前节点按
    备注名+服务器+协议匹配保留(保 id 与测速结果),匹配不到且原来用
    的是订阅节点则回落订阅第一个。返回 (订阅节点数, 跳过条数)。"""
    migrate_profile_nodes(profile)
    url = str(profile.get("subscription_url", "")).strip()
    if not url:
        raise ValueError("这个环境还没填订阅地址")
    text = (fetch_fn or fetch_subscription)(url)
    links, skipped = parse_subscription_text(text)
    if not links:
        raise RuntimeError("订阅里没解析到可用节点"
                           "(只支持 vless/trojan/ss/hysteria2 链接、"
                           "base64 列表或 Clash YAML)")
    old_sub = [n for n in profile["nodes"] if n.get("source") == "subscription"]
    manual = [n for n in profile["nodes"] if n.get("source") != "subscription"]
    act = active_node(profile)
    act_was_sub = bool(act and act.get("source") == "subscription")

    def match_key(link):
        try:
            node = parse_node_link(link)
            return (node["name"], node["server"], node["protocol"])
        except ValueError:
            return None

    old_by_key = {}
    for n in old_sub:
        key = match_key(n["link"])
        if key:
            old_by_key.setdefault(key, n)
    new_sub = []
    for link in links:
        entry = _node_entry(link, source="subscription")
        old = old_by_key.get(match_key(link))
        if old:  # 同一节点:保 id 与上次测速,界面不闪烁
            entry["id"] = old["id"]
            if old.get("last_test"):
                entry["last_test"] = old["last_test"]
        new_sub.append(entry)
    profile["nodes"] = new_sub + manual
    if act_was_sub:
        kept = next((n for n in new_sub if n["id"] == act["id"]), None)
        profile["active_node_id"] = (kept or new_sub[0])["id"]
    elif not act or act["id"] not in [n["id"] for n in profile["nodes"]]:
        profile["active_node_id"] = profile["nodes"][0]["id"]
    profile["proxy_mode"] = "node"
    profile["subscription_updated_at"] = int(time.time())
    profile["subscription_last_attempt_at"] = profile["subscription_updated_at"]
    profile["subscription_last_result"] = {
        "at": profile["subscription_updated_at"], "ok": True,
        "message": f"{len(new_sub)} 个节点" + (f",跳过 {skipped} 条" if skipped else "")}
    _sync_node_fields(profile)
    save_store(store)
    return len(new_sub), skipped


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


def build_singbox_config(node, local_port, route_mode="global",
                         custom_direct=(), custom_proxy=(),
                         ruleset_paths=None):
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
            hop = p.get("hop-interval") or p.get("hop_interval")
            if hop:
                out["hop_interval"] = hop if str(hop).endswith("s") else f"{hop}s"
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
    if route_mode not in ROUTE_MODES:
        route_mode = "global"
    custom_direct = list(custom_direct or ())
    custom_proxy = list(custom_proxy or ())
    bypass = route_mode == "bypass_cn"
    rule_sets, rs_tags = [], []
    if bypass:
        paths = ruleset_paths
        if paths is None:
            paths = {name: (str(_ruleset_file(name)[0])
                            if _ruleset_file(name)[0] else "")
                     for name in RULESET_URLS}
        for name in RULESET_URLS:
            if paths.get(name):
                rule_sets.append({"type": "local", "tag": name,
                                  "format": "binary", "path": paths[name]})
                rs_tags.append(name)
    rules = []
    if bypass or custom_direct or custom_proxy:
        rules.append({"action": "sniff"})
    # 自定义规则优先级最高:走节点名单先于直连名单与默认规则集
    if custom_proxy:
        rules.append({"domain_suffix": custom_proxy, "outbound": "proxy"})
    if custom_direct:
        rules.append({"domain_suffix": custom_direct, "outbound": "direct"})
    if bypass:
        rules.append({"ip_is_private": True, "outbound": "direct"})
        for tag in rs_tags:
            rules.append({"rule_set": [tag], "outbound": "direct"})
        # 兜底后缀:规则集缺失/未覆盖时国内常见域名仍直连
        rules.append({"domain_suffix": CN_DOMAIN_SUFFIXES,
                      "outbound": "direct"})
    route = {"final": "direct" if route_mode == "direct" else "proxy"}
    if rules:
        route["rules"] = rules
    if rule_sets:
        route["rule_set"] = rule_sets
    config = {
        "log": {"level": "warn"},
        "inbounds": [{"type": "socks", "tag": "in",
                      "listen": "127.0.0.1", "listen_port": local_port}],
        "outbounds": [out, {"type": "direct", "tag": "direct"}],
        "route": route,
    }
    if proto == "wireguard":
        # sing-box 1.13+ WireGuard 是 endpoint 不是 outbound,tag 仍叫 proxy
        peer = {"address": node["server"], "port": node["port"],
                "public_key": p.get("publickey") or p.get("public-key"),
                "allowed_ips": ["0.0.0.0/0", "::/0"]}
        if p.get("presharedkey") or p.get("pre-shared-key"):
            peer["pre_shared_key"] = p.get("presharedkey") or p.get("pre-shared-key")
        if p.get("reserved"):
            try:
                peer["reserved"] = [int(x) for x in p["reserved"].split(",")]
            except ValueError:
                pass
        endpoint = {"type": "wireguard", "tag": "proxy",
                    "address": [a.strip() for a in p["address"].split(",") if a.strip()],
                    "private_key": node["password"], "peers": [peer]}
        if p.get("mtu"):
            try:
                endpoint["mtu"] = int(p["mtu"])
            except ValueError:
                pass
        config["endpoints"] = [endpoint]
        config["outbounds"] = [{"type": "direct", "tag": "direct"}]
    if bypass or custom_direct or custom_proxy:
        # DNS 分流:国内/自定义直连域名用国内 DNS 直连解析(快且不绕节点),
        # 其余经节点用 8.8.8.8 解析(防污染、防真实 IP 泄漏到国内 DNS)
        dns_rules = []
        if custom_proxy:
            dns_rules.append({"domain_suffix": custom_proxy, "server": "remote"})
        if custom_direct:
            dns_rules.append({"domain_suffix": custom_direct, "server": "local"})
        if bypass and "geosite-cn" in rs_tags:
            dns_rules.append({"rule_set": ["geosite-cn"], "server": "local"})
        if bypass:
            dns_rules.append({"domain_suffix": CN_DOMAIN_SUFFIXES,
                              "server": "local"})
        config["dns"] = {
            "servers": [
                # local 不写 detour:默认直连;写 detour=direct 会被
                # sing-box 拒绝启动(detour to an empty direct outbound)
                {"type": "udp", "tag": "local", "server": "223.5.5.5"},
                {"type": "udp", "tag": "remote", "server": "8.8.8.8",
                 "detour": "proxy"},
            ],
            "rules": dns_rules,
            "final": "local" if route_mode == "direct" else "remote",
        }
        # 节点服务器域名本身用国内 DNS 直连解析(不经节点,避免套娃);
        # sing-box 1.12+ 必填,否则核心拒绝启动
        config["route"]["default_domain_resolver"] = "local"
    return config


def build_xray_config(node, local_port, route_mode="global",
                      custom_direct=(), custom_proxy=(), xray_geo=False):
    p, tls = node["params"], _tls_params(node)
    proto = node["protocol"]
    if proto in ("hysteria2", "wireguard"):
        raise ValueError(f"xray 不支持 {proto},请改用 sing-box 核心")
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
    if route_mode not in ROUTE_MODES:
        route_mode = "global"
    custom_direct = list(custom_direct or ())
    custom_proxy = list(custom_proxy or ())
    bypass = route_mode == "bypass_cn"
    # xray 分流:有 geo 文件(geosite.dat/geoip.dat 在核心旁)用 geosite:cn,
    # 否则退化为内置国内域名后缀;自定义规则优先级最高
    rules = []
    if custom_proxy:
        rules.append({"type": "field",
                      "domain": [f"domain:{d}" for d in custom_proxy],
                      "outboundTag": "proxy"})
    if custom_direct:
        rules.append({"type": "field",
                      "domain": [f"domain:{d}" for d in custom_direct],
                      "outboundTag": "direct"})
    if bypass:
        rules.append({"type": "field", "ip": ["geoip:private"],
                      "outboundTag": "direct"})
        if xray_geo:
            rules.append({"type": "field", "domain": ["geosite:cn"],
                          "outboundTag": "direct"})
            rules.append({"type": "field", "ip": ["geoip:cn"],
                          "outboundTag": "direct"})
        rules.append({"type": "field",
                      "domain": [f"domain:{d}" for d in CN_DOMAIN_SUFFIXES],
                      "outboundTag": "direct"})
    final_tag = "direct" if route_mode == "direct" else "proxy"
    rules.append({"type": "field", "network": "tcp,udp",
                  "outboundTag": final_tag})
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": local_port,
                      "protocol": "socks", "settings": {"udp": True}}],
        "outbounds": [outbound, {"tag": "direct", "protocol": "freedom"}],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": rules},
    }
    if bypass or custom_direct or custom_proxy:
        cn_domains = [f"domain:{d}" for d in custom_direct]
        if bypass:
            cn_domains += (["geosite:cn"] if xray_geo else
                           [f"domain:{d}" for d in CN_DOMAIN_SUFFIXES])
        config["dns"] = {"servers": [
            {"address": "223.5.5.5", "domains": cn_domains,
             "skipFallback": True},
            "8.8.8.8"]}
    return config


def build_core_config(core_type, node, local_port, route_mode="global",
                      custom_direct=(), custom_proxy=(), xray_geo=False):
    if core_type == "sing-box":
        return build_singbox_config(node, local_port, route_mode,
                                    custom_direct, custom_proxy)
    if core_type == "xray":
        return build_xray_config(node, local_port, route_mode,
                                 custom_direct, custom_proxy, xray_geo)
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


def start_core(store, profile, node, local_port=None, tag="", wait_timeout=8,
               route_mode=None, use_custom=True):
    """起本地核心进程,返回 (proc, 本地端口, 配置文件, 日志句柄)。
    local_port 指定时复用该端口(运行中切换节点时浏览器代理地址不变)。"""
    core_type, core_path = detect_core(store)
    if not core_path:
        raise RuntimeError(CORE_DOWNLOAD_HINT)
    if not core_type:
        raise RuntimeError("认不出核心类型,请确认填的是 sing-box 或 xray 的可执行文件")
    if not local_port:
        local_port = alloc_debug_port()
    mode = route_mode if route_mode in ROUTE_MODES else route_mode_of(store, profile)
    custom_direct = store.get("custom_direct_domains") or [] if use_custom else []
    custom_proxy = store.get("custom_proxy_domains") or [] if use_custom else []
    xray_geo = (Path(core_path).parent / "geosite.dat").is_file() and \
        (Path(core_path).parent / "geoip.dat").is_file()
    try:
        config = build_core_config(core_type, node, local_port, mode,
                                   custom_direct, custom_proxy, xray_geo)
    except ValueError as e:
        raise RuntimeError(str(e))
    CORES_DIR.mkdir(parents=True, exist_ok=True)
    config_file = CORES_DIR / f"{profile['id']}{tag}.json"
    config_file.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
    _chmod_private(config_file)
    log_file = CORES_DIR / f"{profile['id']}{tag}.log"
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
    deadline = time.time() + wait_timeout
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



def _kill_process_tree(pid, timeout=5):
    """强杀进程树。Windows 上 proc.terminate() 只杀主进程,Chrome 的
    渲染/GPU 子进程会残留占着环境目录;taskkill /T 连子进程一起收。
    POSIX 发 SIGKILL 给进程本身(浏览器/核心都不是会话组长,不能 killpg
    误伤同组进程)。"""
    if not pid:
        return False
    try:
        if sys.platform.startswith("win"):
            kwargs = {"stdout": subprocess.DEVNULL,
                      "stderr": subprocess.DEVNULL, "timeout": timeout}
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            r = subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                               **kwargs)
            return r.returncode == 0
        os.kill(pid, 9)
        return True
    except Exception:
        return False


def _force_kill_proc(proc, timeout=3):
    """强杀一个 Popen 进程(连进程树)并等它退出,文件锁才释放。"""
    if not proc or proc.poll() is not None:
        return
    _kill_process_tree(proc.pid)
    try:
        proc.wait(timeout=timeout)
        return
    except Exception:
        pass
    try:
        proc.kill()
        proc.wait(timeout=timeout)
    except Exception:
        pass


def _norm_win_path(value):
    return str(value or "").replace("/", "\\").rstrip("\\").lower()


def _path_under(path, root):
    path, root = _norm_win_path(path), _norm_win_path(root)
    return bool(root) and (path == root or path.startswith(root + "\\"))


def _orphan_pids(processes, base_dir=None, data_dir=None, own_pid=None):
    """从进程清单里挑出本工具的残留进程(纯函数,便于自检)。

    只认本工具自己的:①本目录下跑的 python/pythonw/sing-box/xray
    (可执行文件在本目录,或命令行带本目录 app.py / data/cores 配置);
    ②命令行 --user-data-dir 指向本工具 data/profiles 的 Chrome/Edge
    环境窗口(含子进程)。用户其他 Python/Chrome 一律不碰,自己除外。
    管理器重启/崩溃后 _running 是空的,旧核心/旧窗口就是靠这一步收。"""
    base = _norm_win_path(base_dir if base_dir is not None else BASE_DIR)
    data = _norm_win_path(data_dir if data_dir is not None else DATA_DIR)
    profiles_root = data + "\\profiles"
    cores_dir = data + "\\cores"
    own = own_pid if own_pid is not None else os.getpid()
    out = []
    for proc in processes or []:
        try:
            pid = int(proc.get("ProcessId") or 0)
        except (TypeError, ValueError):
            continue
        if not pid or pid == own:
            continue
        name = str(proc.get("Name") or "").lower()
        exe = _norm_win_path(proc.get("ExecutablePath"))
        cmd = _norm_win_path(proc.get("CommandLine"))
        hit = False
        if name in ("python.exe", "pythonw.exe", "sing-box.exe", "xray.exe"):
            hit = (_path_under(exe, base)
                   or (base in cmd and "app.py" in cmd)
                   or cores_dir in cmd)
        elif name in ("chrome.exe", "msedge.exe"):
            hit = profiles_root in cmd
        if hit:
            out.append(pid)
    return out


def sweep_orphan_processes(timeout=12):
    """退出时清扫本工具残留进程(旧实例核心/窗口/后端),返回杀掉的
    PID 列表。仅 Windows(残留占文件问题出在 Windows);查不到/失败
    静默返回,不挡退出。stop_windows.bat 保留作最后兜底。"""
    if not sys.platform.startswith("win"):
        return []
    deadline = time.time() + timeout
    try:
        kwargs = {"stdout": subprocess.PIPE, "stderr": subprocess.DEVNULL,
                  "timeout": max(1, deadline - time.time())}
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        r = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-Command",
             "Get-CimInstance Win32_Process | Select-Object ProcessId,"
             "ParentProcessId,Name,ExecutablePath,CommandLine | "
             "ConvertTo-Json -Compress"],
            **kwargs)
        processes = json.loads(r.stdout.decode("utf-8", "replace") or "[]")
        if isinstance(processes, dict):
            processes = [processes]
    except Exception:
        return []
    killed = []
    for pid in _orphan_pids(processes):
        if time.time() > deadline:
            break
        if _kill_process_tree(pid, timeout=max(1, deadline - time.time())):
            killed.append(pid)
    return killed


def _stop_core(entry):
    proc = entry.get("core_proc")
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            _force_kill_proc(proc)
    if entry.get("core_log"):
        try:
            entry["core_log"].close()
        except Exception:
            pass
    if entry.get("core_config"):
        Path(entry["core_config"]).unlink(missing_ok=True)


def restart_running_cores(store, profile_ids=None):
    """分流/自定义规则改了之后,同端口重启运行中环境的核心让新规则生效
    (浏览器窗口不用关,中继不断)。返回 {"restarted": n, "errors": [...]}。"""
    restarted, errors = 0, []
    for profile in store.get("profiles", []):
        if profile_ids is not None and profile["id"] not in profile_ids:
            continue
        entry = _running.get(profile["id"])
        if not entry or entry["proc"].poll() is not None:
            continue
        if not entry.get("core_proc") or proxy_mode_of(profile) != "node":
            continue
        act = active_node(profile)
        if not act:
            continue
        port = entry["core_port"]
        _stop_core(entry)
        entry.update(core_proc=None, core_config=None, core_log=None)
        last_err = None
        for _ in range(3):
            try:
                node = parse_node_link(act["link"])
                proc, _, config_file, log_fh = start_core(
                    store, profile, node, local_port=port)
                entry.update(core_proc=proc, core_config=config_file,
                             core_log=log_fh)
                restarted += 1
                last_err = None
                break
            except (RuntimeError, ValueError) as e:
                last_err = e
                time.sleep(0.4)
        if last_err:
            errors.append(f"{profile.get('name', '')}:{last_err}")
    return {"restarted": restarted, "errors": errors}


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
        # 关窗后别在后台赖着不退,否则卡片状态一直显示运行中
        "--disable-background-mode",
        # 开 Chrome 自带密码导入(密码管理器设置页出现「导入」按钮),
        # 导入全程在浏览器里完成,工具不碰密码文件内容
        "--enable-features=PasswordImport",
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
    urls = profile.get("start_urls") or [profile.get("start_url", "")]
    for url in urls:
        url = str(url or "").strip()
        if url:
            if "://" not in url and not url.startswith("chrome://"):
                url = "https://" + url
            cmd.append(url)
    return cmd


def _cleanup_dead_entry(profile_id, entry, terminate_browser=False):
    """浏览器已关(进程退出,或窗口关了只剩后台进程):收掉中继/核心/
    监听线程,流量落盘,卡片状态回到未运行。只清理一次。"""
    if _running.get(profile_id) is not entry:
        return
    _running.pop(profile_id, None)
    if entry.get("stop_event"):
        entry["stop_event"].set()
    _close_relay(entry)
    try:
        with _lock:
            _store = load_store()
            _prof = next((x for x in _store["profiles"]
                          if x["id"] == profile_id), None)
            if _prof and sync_entry_traffic(_prof, entry):
                save_store(_store)
    except Exception:
        pass
    _stop_core(entry)
    proc = entry.get("proc")
    if terminate_browser and proc and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            _force_kill_proc(proc)


def _cdp_page_count(debug_port, timeout=1.5):
    """CDP /json/list 里 type=page 的目标数;连不上返回 None。"""
    try:
        with urllib.request.urlopen(
                f"http://127.0.0.1:{debug_port}/json/list",
                timeout=timeout) as r:
            targets = json.loads(r.read().decode("utf-8", "replace"))
        return sum(1 for t in targets if t.get("type") == "page")
    except Exception:
        return None


def is_running(profile_id):
    entry = _running.get(profile_id)
    if not entry:
        return False
    if entry["proc"].poll() is not None:
        _cleanup_dead_entry(profile_id, entry)
        return False
    # 进程还活着但窗口可能已被手动关掉(Chrome 后台模式赖着不退):
    # 启动宽限期后定期查 CDP 页面数,连续两次没页面就判定已关窗。
    now = time.time()
    if now - entry.get("started_at", now) > 15 \
            and now - entry.get("cdp_checked_at", 0) > 3:
        entry["cdp_checked_at"] = now
        pages = _cdp_page_count(entry.get("debug_port") or 0)
        if pages == 0:
            entry["cdp_no_page"] = entry.get("cdp_no_page", 0) + 1
            if entry["cdp_no_page"] >= 2:
                _cleanup_dead_entry(profile_id, entry,
                                    terminate_browser=True)
                return False
        elif pages:
            entry["cdp_no_page"] = 0
    return True


def watch_process(profile_id, stop_event):
    """后台盯浏览器进程:手动关窗后及时收核心/中继,不等界面轮询。"""
    while not stop_event.wait(2):
        if profile_id not in _running:
            return
        if not is_running(profile_id):
            return


def launch_profile(store, profile, start_url_override="",
                   start_urls_override=None):
    browser = resolve_browser(store)
    if not browser:
        raise RuntimeError("没探测到 Chrome/Edge,请在设置里手动填浏览器路径")
    if is_running(profile["id"]):
        raise RuntimeError("这个环境已经在运行了")
    (PROFILES_ROOT / profile["id"]).mkdir(parents=True, exist_ok=True)
    # 默认搜索引擎(v0.6.15):启动前写进 profile Preferences,
    # 失败不拦启动
    try:
        apply_search_engine(profile["id"], search_engine_of(store))
    except Exception:
        pass
    entry = {"core_proc": None, "core_port": None, "core_config": None, "core_log": None}
    migrate_profile_nodes(profile)
    mode = proxy_mode_of(profile)
    if mode == "node" and profile.get("auto_switch"):
        # 启动自动选可用节点(当前通就不动;全不通保持当前,不拦启动)
        try:
            auto_pick_node(store, profile)
        except Exception:
            pass
    effective_proxy = profile.get("proxy", "") if mode == "manual" else ""
    act = active_node(profile)
    if mode == "node" and act:
        try:
            node = parse_node_link(act["link"])
        except ValueError as e:
            raise RuntimeError(str(e))
        core_proc, core_port, config_file, log_fh = start_core(store, profile, node)
        relay = SocksRelay(core_port)
        relay.start()
        entry.update(core_proc=core_proc, core_port=core_port,
                     core_config=config_file, core_log=log_fh,
                     relay=relay, traffic_persisted_up=0,
                     traffic_persisted_down=0)
        effective_proxy = f"socks5://127.0.0.1:{relay.port}"
    debug_port = alloc_debug_port()
    launch_view = dict(profile)
    # 启动验 IP(v0.6.10):所有环境每次正常启动只开检测页,不开
    # 起始网址/网站页,确认出口后再手动开;显式打开某网站/密码
    # 导入页/点「验IP」(override)是用户主动操作,不拦截。
    if start_urls_override:
        launch_view["start_url"] = start_urls_override[0]
        launch_view["start_urls"] = list(start_urls_override)
    elif start_url_override:
        launch_view["start_url"] = start_url_override
    else:
        enabled, check_urls = ip_check_settings(store)
        if enabled:
            # 两个检测页两个标签页都打开,不打开起始网址
            launch_view["start_url"] = check_urls[0]
            launch_view["start_urls"] = check_urls
    cmd = build_command(browser, launch_view, debug_port, effective_proxy)
    kwargs = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if sys.platform.startswith("win"):
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    try:
        proc = subprocess.Popen(cmd, **kwargs)
    except OSError as e:
        _close_relay(entry)
        _stop_core(entry)
        raise RuntimeError(f"浏览器启动失败:{e}")
    stop_event = threading.Event()
    entry.update(proc=proc, debug_port=debug_port, stop_event=stop_event,
                 auto_paused=False, started_at=time.time(),
                 cdp_checked_at=0, cdp_no_page=0)
    _running[profile["id"]] = entry
    threading.Thread(target=watch_process,
                     args=(profile["id"], stop_event), daemon=True).start()
    if mode == "node" and profile.get("auto_switch"):
        threading.Thread(target=watch_auto_switch,
                         args=(profile["id"], stop_event), daemon=True).start()
    # 标题前缀 + 颜色色条:常驻监听新标签页自动注入
    threading.Thread(
        target=watch_title_marker,
        args=(profile, debug_port, stop_event,
              lambda: proc.poll() is None),
        daemon=True).start()
    if profile.get("timezone"):
        threading.Thread(target=apply_timezone, args=(profile, debug_port), daemon=True).start()
    return cmd



def open_site(store, profile, site_id="", url=""):
    """打开环境里的某个网站:运行中在该窗口新开标签页(CDP /json/new),
    未运行则启动环境并打开该站。返回 (launched, message)。"""
    migrate_profile_sites(profile)
    site = next((s for s in profile.get("sites", [])
                 if s["id"] == site_id), None)
    target = (site or {}).get("url") or str(url or "").strip()
    if not target:
        raise ValueError("要打开的网站不存在")
    if "://" not in target:
        target = "https://" + target
    if not re.match(r"^https?://", target):
        raise ValueError("网站地址要以 http:// 或 https:// 开头")
    if is_running(profile["id"]):
        entry = _running[profile["id"]]
        req = urllib.request.Request(
            f"http://127.0.0.1:{entry['debug_port']}/json/new?"
            + quote(target, safe=""),
            method="PUT")
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                r.read()
        except Exception as e:
            raise RuntimeError(f"在窗口里打开网站失败:{e}")
        return False, "已在环境窗口打开"
    launch_profile(store, profile, start_url_override=target)
    return True, "已启动环境并打开网站"


def open_ip_check(store, profile):
    """卡片「验IP」:只打开两个 IP 检测页,不开起始网址/Hark。
    运行中在现有窗口新开两个标签页,未运行启动窗口只开检测页。
    手动验不受设置开关影响。返回 (launched, message)。"""
    _enabled, check_urls = ip_check_settings(store)
    if is_running(profile["id"]):
        entry = _running[profile["id"]]
        opened, errors = 0, []
        for target in check_urls:
            req = urllib.request.Request(
                f"http://127.0.0.1:{entry['debug_port']}/json/new?"
                + quote(target, safe=""),
                method="PUT")
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    r.read()
                opened += 1
            except Exception as e:
                errors.append(str(e))
        if not opened:
            raise RuntimeError(f"在窗口里打开 IP 检测页失败:{errors[0]}")
        if errors:
            return False, f"已打开 {opened} 个 IP 检测页,另一个没打开"
        return False, "已在环境窗口打开 IP 检测页"
    launch_profile(store, profile, start_urls_override=check_urls)
    return True, "已启动环境,只打开 IP 检测页"


# ---------------------------------------------------------------- 密码导入
# Chrome 密码库是加密的(Login Data + DPAPI),工具不读不写密码库,
# 也不接收密码明文。导入走 Chrome 自带功能:启动带 PasswordImport
# 开关,打开 chrome://password-manager/settings,用户在浏览器里选
# 导出的 CSV 文件完成导入。工具只负责把页面打开、给分步说明。
PASSWORD_IMPORT_URL = "chrome://password-manager/settings"


def open_password_import(store, profile):
    """打开该环境的 Chrome 密码管理器设置页(导入入口在那里)。
    运行中在窗口新开标签页,未运行启动环境直接打开该页。"""
    if is_running(profile["id"]):
        entry = _running[profile["id"]]
        req = urllib.request.Request(
            f"http://127.0.0.1:{entry['debug_port']}/json/new?"
            + quote(PASSWORD_IMPORT_URL, safe=""),
            method="PUT")
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                r.read()
        except Exception as e:
            raise RuntimeError(f"在窗口里打开密码导入页失败:{e}")
        return False, "已在环境窗口打开密码管理器设置页"
    launch_profile(store, profile, start_url_override=PASSWORD_IMPORT_URL)
    return True, "已启动环境并打开密码管理器设置页"


def merge_password_sites(profile, rows):
    """把密码 CSV 里的网站+账号合并成卡片备注行(可选功能)。
    rows 只含 url/account —— 前端解析 CSV 时只提取 name/url/username
    三列,密码列在浏览器页面里就丢弃,根本不发给后端;后端也只认
    url/account 两个字段,多传的字段一律忽略不落盘。
    生成的行标 source=import,卡片默认折叠不占地方;IP/随机串等
    垃圾行直接过滤。返回 (新增数, 跳过数),导入行上限 100。"""
    migrate_profile_sites(profile)
    existing = {(x["url"].strip().lower(), x["account"].strip().lower())
                for x in profile["sites"]}
    added = skipped = 0
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            skipped += 1
            continue
        url = str(r.get("url", "")).strip()[:300]
        account = str(r.get("account", "")).strip()[:120]
        if (not url or is_junk_site_url(url)
                or (url.lower(), account.lower()) in existing):
            skipped += 1
            continue
        if sum(1 for x in profile["sites"]
               if x.get("source") == "import") >= SITE_IMPORT_LIMIT:
            skipped += 1
            continue
        profile["sites"].append({"id": uuid.uuid4().hex[:10],
                                  "url": url, "account": account,
                                  "source": "import"})
        existing.add((url.lower(), account.lower()))
        added += 1
    migrate_profile_sites(profile)
    return added, skipped

# ---------------------------------------------------------------- 公用密码池(v0.6.2)
# 一份 Chrome 导出的密码 CSV,一次分发到多个环境。安全底线:
# - CSV 内容只经本机接口进后端内存,写一份随机名临时文件供 Chrome
#   文件选择器读取(CDP DOM.setFileInputFiles 必须要磁盘路径),
#   分发完(无论成败)立即覆写删除;绝不进 profiles.json/日志/响应。
# - 导入动作走 CDP 自动化:打开环境密码管理器设置页 -> 拦截文件
#   选择框 -> 喂临时 CSV -> 等页面报结果。页面结构对不上/需要输
#   开机密码/Edge 环境时退半自动:页面已打开,用户自己点「导入
#   密码」选源 CSV(临时副本照样删,不留明文)。
PW_POOL_MAX_BYTES = 5 * 1024 * 1024


def _pw_csv_validate(csv_text):
    """校验是 Chrome 导出的密码 CSV,返回数据行数;不对抛 ValueError。
    只看表头和行数,不解析密码列内容。"""
    if not isinstance(csv_text, str) or not csv_text.strip():
        raise ValueError("没收到 CSV 内容")
    if len(csv_text.encode("utf-8")) > PW_POOL_MAX_BYTES:
        raise ValueError("CSV 太大(超过 5MB),不像密码导出文件")
    lines = [ln for ln in csv_text.splitlines() if ln.strip()]
    if len(lines) < 2:
        raise ValueError("CSV 里没有密码行")
    head = [h.strip().strip('"').lower() for h in lines[0].split(",")]
    if "url" not in head or "username" not in head or "password" not in head:
        raise ValueError("没认出这是 Chrome 导出的密码 CSV(缺 url/username/password 列)")
    return len(lines) - 1


def _shred_file(path):
    """覆写后删除临时明文文件(尽力而为,SSD 上不保证物理擦除)。"""
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as fh:
            fh.write(b"\0" * size)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pass
    try:
        os.unlink(path)
    except OSError:
        pass


class _CdpSession:
    """最小 CDP 会话:发命令等响应,顺带收集事件(文件选择框等)。"""

    def __init__(self, ws_url):
        self.sock = _cdp_connect(ws_url)
        self.sock.settimeout(0.5)
        self._id = 0
        self.events = []
        self._frag = b""

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass

    def _recv_msg(self, deadline):
        while time.time() < deadline:
            try:
                opcode, payload = _ws_recv_frame(self.sock)
            except socket.timeout:
                continue
            if opcode == 0x8:
                raise ConnectionError("CDP 连接关闭")
            if opcode in (0x9, 0xA):  # ping/pong 忽略
                continue
            if opcode == 0x0:  # 分片续帧
                self._frag += payload
                continue
            if self._frag:
                payload, self._frag = self._frag + payload, b""
            try:
                return json.loads(payload.decode("utf-8", "replace"))
            except ValueError:
                continue
        raise TimeoutError("CDP 等响应超时")

    def call(self, method, params=None, timeout=10):
        self._id += 1
        mid = self._id
        _ws_send_text(self.sock, json.dumps(
            {"id": mid, "method": method, "params": params or {}}))
        deadline = time.time() + timeout
        while True:
            msg = self._recv_msg(deadline)
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(
                        f"CDP {method} 出错:{msg['error'].get('message', '')}")
                return msg.get("result") or {}
            if "method" in msg:
                self.events.append(msg)

    def wait_event(self, name, timeout=5):
        deadline = time.time() + timeout
        while True:
            for i, ev in enumerate(self.events):
                if ev.get("method") == name:
                    return self.events.pop(i)
            if time.time() >= deadline:
                return None
            try:
                msg = self._recv_msg(deadline)
            except TimeoutError:
                return None
            if "method" in msg:
                self.events.append(msg)

    def evaluate(self, expression, timeout=10):
        """Runtime.evaluate 取值;页面 JS 出错抛 RuntimeError。"""
        r = self.call("Runtime.evaluate",
                      {"expression": expression, "returnByValue": True},
                      timeout=timeout)
        if r.get("exceptionDetails"):
            raise RuntimeError("页面脚本执行出错")
        return (r.get("result") or {}).get("value")


# 密码管理器是 WebUI + Shadow DOM,普通 querySelector 找不到按钮,
# 要递归穿 shadowRoot。找「导入密码」按钮(避开「导出」),点它;
# 顺带报告页面里有没有现成的文件选择 input。
_PW_SHADOW_WALK = (
    "const walk=(root,out)=>{for(const el of root.querySelectorAll('*')){"
    "out.push(el);if(el.shadowRoot)walk(el.shadowRoot,out)}return out};"
    "const els=walk(document,[]);"
    "const txt=el=>(el.innerText||el.textContent||'').trim();"
)
_PW_PAGE_STATE_JS = (
    "(()=>{" + _PW_SHADOW_WALK +
    "const body=els.map(txt).join(' ').slice(0,4000);"
    "const btn=els.find(el=>/^(导入密码|Import passwords)$/.test(txt(el)))"
    "||els.find(el=>/^(导入|Import)$/.test(txt(el)));"
    "const file=els.find(el=>el.tagName==='INPUT'&&el.type==='file');"
    "return {ready:document.readyState,text:body,"
    "hasBtn:!!btn,hasFile:!!file}})()"
)
_PW_CLICK_IMPORT_JS = (
    "(()=>{" + _PW_SHADOW_WALK +
    "const btn=els.find(el=>/^(导入密码|Import passwords)$/.test(txt(el)))"
    "||els.find(el=>/^(导入|Import)$/.test(txt(el)));"
    "if(!btn)return false;btn.scrollIntoView();btn.click();return true})()"
)
_PW_FILE_INPUT_JS = (
    "(()=>{" + _PW_SHADOW_WALK +
    "return els.find(el=>el.tagName==='INPUT'&&el.type==='file')||null})()"
)
_PW_CLICK_DONE_JS = (
    "(()=>{" + _PW_SHADOW_WALK +
    "const btn=els.find(el=>/^(完成|确定|Done|OK)$/.test(txt(el)));"
    "if(!btn)return false;btn.click();return true})()"
)

_PW_OK_RE = re.compile(
    r"已导入|导入成功|成功导入|imported\s*\d|\d+\s*(个)?密码.*(导入|已保存)"
    r"|passwords?\s+(were\s+)?imported", re.I)
_PW_FAIL_RE = re.compile(
    r"导入失败|无法导入|未能导入|格式不正确|文件.*(无效|损坏)"
    r"|couldn'?t import|failed to import|invalid file", re.I)


def _pw_import_result(text):
    """从页面文字判断导入结果:'ok' / 'fail' / None(还没出结果)。"""
    text = text or ""
    if _PW_OK_RE.search(text):
        return "ok"
    if _PW_FAIL_RE.search(text):
        return "fail"
    return None


def _pw_find_target(debug_port, timeout=30):
    """等密码管理器设置页标签出现,返回其 webSocketDebuggerUrl。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{debug_port}/json/list",
                    timeout=2) as r:
                targets = json.loads(r.read().decode("utf-8", "replace"))
        except Exception:
            time.sleep(0.5)
            continue
        for t in targets:
            if t.get("type") == "page" and t.get("webSocketDebuggerUrl") \
                    and "password-manager" in (t.get("url") or ""):
                return t["webSocketDebuggerUrl"]
        time.sleep(0.5)
    return None


def _cdp_import_passwords(debug_port, csv_path, timeout=60):
    """CDP 自动化把 csv_path 导入该环境的 Chrome 密码管理器。
    返回 (status, message):status = ok / manual(需用户自己选文件)
    / fail。任何一步对不上都退 manual,不硬撑。"""
    ws_url = _pw_find_target(debug_port, timeout=30)
    if not ws_url:
        return "manual", "密码管理器页面没打开,请在窗口里手动导入"
    sess = None
    deadline = time.time() + timeout
    try:
        sess = _CdpSession(ws_url)
        sess.call("Page.enable")
        sess.call("DOM.enable")
        try:
            # 拦截系统文件选择框,点导入后由我们喂文件路径
            sess.call("Page.setInterceptFileChooserDialog",
                      {"enabled": True})
        except Exception:
            pass
        # 等页面渲染出导入按钮
        state = {}
        while time.time() < deadline:
            state = sess.evaluate(_PW_PAGE_STATE_JS) or {}
            if state.get("hasBtn") or state.get("hasFile"):
                break
            time.sleep(0.5)
        if not (state.get("hasBtn") or state.get("hasFile")):
            return "manual", "没找到「导入密码」按钮,请在打开的页面里手动导入"

        fed = False
        # 路线一:页面里已有文件 input,直接喂文件
        if state.get("hasFile"):
            fed = _pw_feed_file_input(sess, csv_path)
        # 路线二:点导入按钮,拦截文件选择框喂文件
        if not fed:
            if not sess.evaluate(_PW_CLICK_IMPORT_JS):
                return "manual", "点「导入密码」没成功,请在打开的页面里手动导入"
            ev = sess.wait_event("Page.fileChooserOpened", timeout=6)
            node_id = ((ev or {}).get("params") or {}).get("backendNodeId")
            if node_id:
                sess.call("DOM.setFileInputFiles",
                          {"files": [str(csv_path)], "backendNodeId": node_id})
                fed = True
            else:
                # 选择框没拦截到,可能动态生成了 file input,再试路线一
                for _ in range(10):
                    if _pw_feed_file_input(sess, csv_path):
                        fed = True
                        break
                    time.sleep(0.5)
        if not fed:
            return "manual", ("文件选择框没接住,请在打开的页面里点"
                              "「导入密码」自己选源 CSV")
        # 等页面报结果
        while time.time() < deadline:
            state = sess.evaluate(_PW_PAGE_STATE_JS) or {}
            verdict = _pw_import_result(state.get("text", ""))
            if verdict == "ok":
                try:
                    sess.evaluate(_PW_CLICK_DONE_JS)
                except Exception:
                    pass
                return "ok", "已自动导入"
            if verdict == "fail":
                return "fail", "Chrome 报告导入失败(文件格式或内容有问题)"
            time.sleep(0.8)
        return "manual", ("文件已选好但没等到结果,请看窗口里 Chrome "
                          "的提示确认是否导入成功")
    except Exception as e:
        return "manual", f"自动导入没走通({e}),请在打开的页面里手动导入"
    finally:
        if sess:
            sess.close()


def _pw_feed_file_input(sess, csv_path):
    """找页面里的 file input 并喂文件;找不到返回 False。"""
    try:
        r = sess.call("Runtime.evaluate",
                      {"expression": _PW_FILE_INPUT_JS,
                       "returnByValue": False})
        object_id = (r.get("result") or {}).get("objectId")
        if not object_id:
            return False
        sess.call("DOM.setFileInputFiles",
                  {"files": [str(csv_path)], "objectId": object_id})
        return True
    except Exception:
        return False


# 分发进度(v0.6.12):分发是逐环境串行长操作,界面轮询这个状态
# 显示「第几个/共几个、正在处理哪个、已完成结果」。只含环境名和
# 状态,绝不含密码/CSV 内容。
_pw_distribute_lock = threading.Lock()
_pw_progress = {"active": False, "done": False, "total": 0, "current": 0,
                "name": "", "phase": "", "results": []}


def pw_distribute_progress():
    """分发进度快照(给界面轮询)。"""
    snap = dict(_pw_progress)
    snap["results"] = [dict(r) for r in _pw_progress["results"]]
    return snap


def _pw_set_progress(**kw):
    _pw_progress.update(kw)


def distribute_password_pool(store, csv_text, profile_ids, sites=None):
    """公用密码池:一份 CSV 分发到勾选的多个环境,逐个自动导入。
    sites 可选:前端已提取的网站+账号(不含密码),顺带生成备注行。
    返回 {rows, results:[{id,name,status,message}]}。

    v0.6.12:严格串行逐个环境——打开窗口 -> 导入 -> 关闭窗口 ->
    再开下一个,不再一口气开一堆窗口(旧版开完不关,后续环境容易
    没导上、窗口还堆着)。原本运行中的环境导入后保持运行不关;
    原本未运行的导入完(成功或失败)自动关闭;退半自动(manual,
    要用户自己在窗口里选文件)的保留窗口不关,否则没法手动导入,
    结果里会说明。单个失败跳过继续,最后汇总。解锁只做一次
    (调用方),动态码实时性不影响逐个导入。"""
    rows = _pw_csv_validate(csv_text)
    ids = [str(x) for x in (profile_ids or [])]
    if not ids:
        raise ValueError("没勾选要分发的环境")
    by_id = {p["id"]: p for p in store["profiles"]}
    targets = [by_id[i] for i in ids if i in by_id]
    if not targets:
        raise ValueError("勾选的环境不存在")
    if not _pw_distribute_lock.acquire(blocking=False):
        raise ValueError("正在分发中,等这一轮分发完再试")
    tmp_dir = DATA_DIR / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    tmp_path = tmp_dir / f"pwpool-{uuid.uuid4().hex}.csv"
    results = []
    _pw_set_progress(active=True, done=False, total=len(targets),
                     current=0, name="", phase="准备中", results=[])
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(csv_text)
        is_edge = "edge" in browser_label(resolve_browser(store)).lower()
        for idx, profile in enumerate(targets, 1):
            item = {"id": profile["id"], "name": profile["name"]}
            was_running = False
            opened_here = False
            _pw_set_progress(current=idx, name=profile["name"],
                             phase="打开环境")
            try:
                was_running = is_running(profile["id"])
                if is_edge:
                    # Edge 密码导入页结构不同,不自动化,开页手动选
                    open_password_import(store, profile)
                    opened_here = not was_running
                    item.update(status="manual",
                                message="Edge 环境:已打开导入页,请自己选源 CSV")
                else:
                    _pw_set_progress(phase="导入密码")
                    if was_running:
                        entry = _running[profile["id"]]
                        req = urllib.request.Request(
                            f"http://127.0.0.1:{entry['debug_port']}"
                            "/json/new?" + quote(PASSWORD_IMPORT_URL, safe=""),
                            method="PUT")
                        with urllib.request.urlopen(req, timeout=5) as r:
                            r.read()
                        debug_port = entry["debug_port"]
                    else:
                        launch_profile(
                            store, profile,
                            start_url_override=PASSWORD_IMPORT_URL)
                        opened_here = True
                        debug_port = _running[profile["id"]]["debug_port"]
                    status, message = _cdp_import_passwords(
                        debug_port, tmp_path)
                    item.update(status=status, message=message)
            except Exception as e:
                item.update(status="fail", message=str(e))
                # 启动后半路失败也算本轮打开的,下面照样关掉不留窗口
                opened_here = opened_here or (
                    not was_running and profile["id"] in _running)
            if sites and item["status"] in ("ok", "manual"):
                with _lock:
                    added, _ = merge_password_sites(profile, sites)
                    if added:
                        save_store(store)
                if added:
                    item["message"] += f";备注新增 {added} 行"
            # 打开下一个之前先关上一个:本轮打开且导入已结束
            # (成功/失败)的自动关闭;原本运行中的保持运行;
            # manual 要用户在窗口里手动选文件,保留窗口。
            if opened_here and item["status"] != "manual":
                _pw_set_progress(phase="关闭环境")
                try:
                    stop_profile(profile["id"])
                    item["message"] += ";窗口已自动关闭"
                except Exception:
                    item["message"] += ";窗口没自动关上,请手动关"
            elif opened_here and item["status"] == "manual":
                item["message"] += ";窗口保留,请在窗口里手动导入后自己关"
            elif was_running:
                item["message"] += ";环境原本运行中,保持运行"
            results.append(item)
            _pw_set_progress(results=[dict(r) for r in results])
    finally:
        _shred_file(tmp_path)
        csv_text = ""  # 内存里的明文引用尽早放掉
        _pw_set_progress(active=False, done=True, phase="分发完成",
                         results=[dict(r) for r in results])
        _pw_distribute_lock.release()
    return {"rows": rows, "results": results}


# ---------------------------------------------------------------- 加密密码池(v0.6.4)
# 主密码 + 2FAS 动态码双重解锁。设计说明(鸡生蛋问题):
# - 池子文件 data/password-vault.json:密码 CSV 和 TOTP 密钥都用
#   主密码派生的密钥加密(PBKDF2-HMAC-SHA256 60 万轮 +
#   ChaCha20-Poly1305 AEAD,RFC 8439;标准库无 AES/ChaCha,
#   这里是按 RFC 实现并用官方测试向量自检过的纯 Python 版)。
# - 解锁顺序:输主密码 -> 解密出 TOTP 密钥(只进内存) -> 验动态码
#   -> 验过才解密密码 CSV 分发。动态码是第二道门:主密码被人
#   偷看/猜到、但对方没拿到池子文件时,经界面/接口用池子还得
#   过动态码;防重放:用过的动态码时间步记在池子文件里,同一
#   个码不能用第二次。诚实边界:池子文件和主密码同时泄露时,
#   对方可离线解密绕过动态码——所以池子文件别外传、主密码别
#   跟别的账号共用。主密码忘了池子作废(只能清空重建)。
# - 失败锁定:连续 5 次解锁失败锁 60 秒(内存计数,重启清零)。
# - 明文只进内存;分发复用 v0.6.2 的临时文件覆写删除流程。
# - 备份导出不含池子文件(见 export_backup),换机要重新建池。
VAULT_KDF_ITERATIONS = 600_000
_vault_fail = {"count": 0, "locked_until": 0.0}


def _vault_path():
    return DATA_DIR / "password-vault.json"


def _chacha20_block(key, counter, nonce):
    consts = b"expand 32-byte k"
    state = list(struct.unpack("<4I", consts)
                 + struct.unpack("<8I", key)
                 + (counter,) + struct.unpack("<3I", nonce))
    work = state[:]

    def qr(a, b, c, d):
        work[a] = (work[a] + work[b]) & 0xFFFFFFFF
        work[d] = ((work[d] ^ work[a]) << 16 | (work[d] ^ work[a]) >> 16) \
            & 0xFFFFFFFF
        work[c] = (work[c] + work[d]) & 0xFFFFFFFF
        work[b] = ((work[b] ^ work[c]) << 12 | (work[b] ^ work[c]) >> 20) \
            & 0xFFFFFFFF
        work[a] = (work[a] + work[b]) & 0xFFFFFFFF
        work[d] = ((work[d] ^ work[a]) << 8 | (work[d] ^ work[a]) >> 24) \
            & 0xFFFFFFFF
        work[c] = (work[c] + work[d]) & 0xFFFFFFFF
        work[b] = ((work[b] ^ work[c]) << 7 | (work[b] ^ work[c]) >> 25) \
            & 0xFFFFFFFF

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<16I", *[((w + s) & 0xFFFFFFFF)
                                 for w, s in zip(work, state)])


def _chacha20_xor(key, nonce, data, counter=1):
    out = bytearray()
    for i in range(0, len(data), 64):
        block = _chacha20_block(key, counter, nonce)
        chunk = data[i:i + 64]
        out += (int.from_bytes(chunk, "little")
                ^ int.from_bytes(block[:len(chunk)], "little")
                ).to_bytes(len(chunk), "little")
        counter += 1
    return bytes(out)


def _poly1305_mac(key32, msg):
    r = int.from_bytes(key32[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key32[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        chunk = msg[i:i + 16]
        acc = ((acc + int.from_bytes(chunk, "little")
                + (1 << (8 * len(chunk)))) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _aead_encrypt(key, plaintext, aad=b""):
    """ChaCha20-Poly1305 AEAD(RFC 8439),返回 (nonce, ciphertext, tag)。"""
    nonce = secrets.token_bytes(12)
    otk = _chacha20_block(key, 0, nonce)[:32]
    ciphertext = _chacha20_xor(key, nonce, plaintext, counter=1)
    mac_data = (aad + b"\0" * ((16 - len(aad) % 16) % 16)
                + ciphertext + b"\0" * ((16 - len(ciphertext) % 16) % 16)
                + struct.pack("<QQ", len(aad), len(ciphertext)))
    return nonce, ciphertext, _poly1305_mac(otk, mac_data)


def _aead_decrypt(key, nonce, ciphertext, tag, aad=b""):
    otk = _chacha20_block(key, 0, nonce)[:32]
    mac_data = (aad + b"\0" * ((16 - len(aad) % 16) % 16)
                + ciphertext + b"\0" * ((16 - len(ciphertext) % 16) % 16)
                + struct.pack("<QQ", len(aad), len(ciphertext)))
    if not secrets.compare_digest(_poly1305_mac(otk, mac_data), tag):
        raise ValueError("解密失败(主密码不对或池子文件损坏)")
    return _chacha20_xor(key, nonce, ciphertext, counter=1)


def _vault_derive(master_password, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", master_password.encode("utf-8"),
                               salt, iterations, dklen=32)


def _totp_code(secret, counter, digits=6):
    msg = struct.pack(">Q", counter)
    digest = hmac.new(secret, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def _totp_verify(secret, code, now=None, last_counter=-1):
    """验动态码(±1 个时间步容错,防重放),通过返回时间步,否则 None。"""
    code = str(code or "").strip().replace(" ", "")
    if not re.fullmatch(r"\d{6}", code):
        return None
    counter = int((time.time() if now is None else now) // 30)
    for cand in (counter - 1, counter, counter + 1):
        if cand > last_counter and secrets.compare_digest(
                _totp_code(secret, cand), code):
            return cand
    return None


def _b64e(data):
    return base64.b64encode(data).decode("ascii")


def _b64d(text):
    return base64.b64decode(str(text).encode("ascii"))


def _vault_load():
    path = _vault_path()
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        assert data["version"] == 1 and data["kdf"]["algo"] == "pbkdf2-sha256"
        return data
    except Exception:
        raise ValueError("密码池文件损坏,无法读取(可清空后重建)")


def _vault_save(data):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = _vault_path()
    tmp = path.with_suffix(".json.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    _chmod_private(path)


def vault_status():
    """池子状态:只回条数/网站账号列表/时间,绝不回密码与密钥。"""
    try:
        data = _vault_load()
    except ValueError as e:
        return {"exists": True, "broken": True, "error": str(e)}
    if not data:
        return {"exists": False}
    meta = data.get("meta") or {}
    return {"exists": True, "rows": meta.get("rows", 0),
            "sites": meta.get("sites") or [],
            "created_at": meta.get("created_at"),
            "updated_at": meta.get("updated_at")}


def vault_new_totp_secret():
    """生成待绑定的动态码密钥(建池/重新绑定时用,验证通过才保存)。"""
    secret = secrets.token_bytes(20)
    b32 = base64.b32encode(secret).decode("ascii").rstrip("=")
    grouped = " ".join(b32[i:i + 4] for i in range(0, len(b32), 4))
    otpauth = ("otpauth://totp/" + quote(APP_NAME + "密码池")
               + "?secret=" + b32 + "&issuer=" + quote(APP_NAME)
               + "&algorithm=SHA1&digits=6&period=30")
    return {"secret": grouped, "otpauth": otpauth}


def _totp_secret_from_b32(text):
    clean = re.sub(r"[^A-Za-z2-7]", "", str(text or "")).upper()
    if len(clean) < 16:
        raise ValueError("动态码密钥不对,请重新生成")
    clean += "=" * ((8 - len(clean) % 8) % 8)
    try:
        return base64.b32decode(clean)
    except Exception:
        raise ValueError("动态码密钥不对,请重新生成")


def _vault_check_master(master_password):
    if not isinstance(master_password, str) or len(master_password) < 8:
        raise ValueError("主密码至少 8 位,别跟其他账号共用")


def _vault_sites_meta(sites):
    out = []
    for row in (sites or [])[:200]:
        if isinstance(row, dict):
            url = str(row.get("url", "")).strip()[:200]
            account = str(row.get("account", "")).strip()[:120]
            if url and not is_junk_site_url(url):
                out.append({"url": url, "account": account})
    return out[:SITE_IMPORT_LIMIT]


def _vault_build(csv_text, master_password, totp_secret, sites, created_at):
    rows = _pw_csv_validate(csv_text)
    salt = secrets.token_bytes(16)
    key = _vault_derive(master_password, salt, VAULT_KDF_ITERATIONS)
    t_nonce, t_ct, t_tag = _aead_encrypt(key, totp_secret, b"xpb-vault-totp")
    p_nonce, p_ct, p_tag = _aead_encrypt(
        key, csv_text.encode("utf-8"), b"xpb-vault-pool")
    now = int(time.time())
    return {
        "version": 1,
        "kdf": {"algo": "pbkdf2-sha256",
                "iterations": VAULT_KDF_ITERATIONS, "salt": _b64e(salt)},
        "totp": {"nonce": _b64e(t_nonce), "ciphertext": _b64e(t_ct),
                 "tag": _b64e(t_tag)},
        "pool": {"nonce": _b64e(p_nonce), "ciphertext": _b64e(p_ct),
                 "tag": _b64e(p_tag)},
        "meta": {"rows": rows, "sites": _vault_sites_meta(sites),
                 "created_at": created_at or now, "updated_at": now},
        "last_totp_counter": -1,
    }


def create_vault(csv_text, master_password, totp_secret_b32, code,
                 sites=None, now=None):
    """首次建池:CSV + 设主密码 + 绑定动态码(验码通过才保存)。"""
    if _vault_load():
        raise ValueError("密码池已经存在,要换内容请用「更新池子」")
    _vault_check_master(master_password)
    secret = _totp_secret_from_b32(totp_secret_b32)
    counter = _totp_verify(secret, code, now=now)
    if counter is None:
        raise ValueError("动态码不对:确认已把密钥加进 2FAS,输当前 6 位码")
    data = _vault_build(csv_text, master_password, secret, sites, None)
    data["last_totp_counter"] = counter  # 绑定用过的码不能再用
    _vault_save(data)
    return vault_status()


def _vault_unlock(master_password, code, now=None):
    """双重解锁:主密码解密 TOTP 密钥 -> 验动态码 -> 解密 CSV。
    返回 (csv_text, meta, totp_secret, vault_data)。失败抛 ValueError
    并计入锁定计数。"""
    if time.time() < _vault_fail["locked_until"]:
        wait = int(_vault_fail["locked_until"] - time.time()) + 1
        raise ValueError(f"解锁失败次数太多,请 {wait} 秒后再试")
    data = _vault_load()
    if not data:
        raise ValueError("还没有密码池,先建池")
    try:
        kdf = data["kdf"]
        key = _vault_derive(str(master_password or ""),
                            _b64d(kdf["salt"]), int(kdf["iterations"]))
        try:
            secret = _aead_decrypt(
                key, _b64d(data["totp"]["nonce"]),
                _b64d(data["totp"]["ciphertext"]),
                _b64d(data["totp"]["tag"]), b"xpb-vault-totp")
        except ValueError:
            raise ValueError("主密码不对")
        counter = _totp_verify(secret, code, now=now,
                               last_counter=data.get("last_totp_counter", -1))
        if counter is None:
            raise ValueError("动态码不对或已用过,请等 2FAS 刷新出新码再输")
        csv_text = _aead_decrypt(
            key, _b64d(data["pool"]["nonce"]),
            _b64d(data["pool"]["ciphertext"]),
            _b64d(data["pool"]["tag"]), b"xpb-vault-pool").decode("utf-8")
    except ValueError:
        _vault_fail["count"] += 1
        if _vault_fail["count"] >= 5:
            _vault_fail["locked_until"] = time.time() + 60
            _vault_fail["count"] = 0
        raise
    _vault_fail["count"] = 0
    data["last_totp_counter"] = counter
    _vault_save(data)  # 防重放计数落盘
    return csv_text, data.get("meta") or {}, secret, data


def distribute_from_vault(store, master_password, code, profile_ids,
                          with_sites=True, now=None):
    """解锁密码池并分发到勾选环境(复用 v0.6.2 分发流程)。"""
    if _pw_distribute_lock.locked():
        raise ValueError("正在分发中,等这一轮分发完再试(动态码还没用)")
    csv_text, meta, _secret, _data = _vault_unlock(
        master_password, code, now=now)
    try:
        return distribute_password_pool(
            store, csv_text, profile_ids,
            sites=meta.get("sites") if with_sites else None)
    finally:
        csv_text = ""


def update_vault(csv_text, master_password, code, sites=None, now=None):
    """更新池子内容(双重验证后换新 CSV,主密码/动态码不变)。"""
    _csv, meta, secret, _data = _vault_unlock(master_password, code, now=now)
    data = _vault_build(csv_text, master_password, secret,
                        sites if sites is not None else meta.get("sites"),
                        meta.get("created_at"))
    data["last_totp_counter"] = _data["last_totp_counter"]
    _vault_save(data)
    return vault_status()


def change_vault_master(old_password, code, new_password, now=None):
    """改主密码(双重验证;动态码绑定不变)。"""
    _vault_check_master(new_password)
    csv_text, meta, secret, data = _vault_unlock(old_password, code, now=now)
    new_data = _vault_build(csv_text, new_password, secret,
                            meta.get("sites"), meta.get("created_at"))
    new_data["last_totp_counter"] = data["last_totp_counter"]
    _vault_save(new_data)
    return vault_status()


def rebind_vault_totp(master_password, old_code, new_secret_b32, new_code,
                      now=None):
    """重新绑定动态码(旧双重验证 + 新码验证,主密码不变)。"""
    csv_text, meta, _secret, data = _vault_unlock(
        master_password, old_code, now=now)
    new_secret = _totp_secret_from_b32(new_secret_b32)
    counter = _totp_verify(new_secret, new_code, now=now)
    if counter is None:
        raise ValueError("新动态码不对:确认已把新密钥加进 2FAS")
    new_data = _vault_build(csv_text, master_password, new_secret,
                            meta.get("sites"), meta.get("created_at"))
    new_data["last_totp_counter"] = counter
    _vault_save(new_data)
    return vault_status()


def clear_vault(master_password, code, now=None):
    """清空池子(双重验证后覆写删除池子文件)。"""
    _vault_unlock(master_password, code, now=now)
    _shred_file(_vault_path())
    return {"exists": False}


# ---------------------------------------------------------------- 节点测速
# 测速目标:generate_204 测通断/延迟,ip-api 查出口 IP+归属(失败降级
# ipify 只查 IP)。都经该节点核心的本地 SOCKS5 入站发出,不泄露节点
# 链接。可经环境变量改目标(自检用)。每一步都有总时长硬超时:
# 以前是每次 recv 单独计时,对方慢吞吞滴数据就能一直拖,界面卡在
# 「测速中…」;现在整段请求到点必断。
TEST_204_HOST = os.environ.get("XPB_TEST_204_HOST", "www.gstatic.com")
TEST_204_PATH = os.environ.get("XPB_TEST_204_PATH", "/generate_204")
TEST_GEO_HOST = os.environ.get("XPB_TEST_GEO_HOST", "ip-api.com")
TEST_GEO_PATH = os.environ.get(
    "XPB_TEST_GEO_PATH",
    "/json/?lang=zh-CN&fields=status,country,regionName,city,query")
TEST_IP_HOST = os.environ.get("XPB_TEST_IP_HOST", "api.ipify.org")
TEST_IP_PATH = os.environ.get("XPB_TEST_IP_PATH", "/?format=json")


def _host_port(spec, default=80):
    if ":" in spec:
        host, _, port = spec.rpartition(":")
        return host, int(port)
    return spec, default


def _socks5_http(socks_port, host_spec, path, timeout=6):
    """经本地 SOCKS5 发一个 HTTP GET,返回 (状态码, body 文本)。
    timeout 是整段请求的总时长上限(连接+握手+读响应),到点抛
    TimeoutError,慢滴数据也拖不住。"""
    host, port = _host_port(host_spec)
    deadline = time.monotonic() + timeout

    def arm(sock):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("测速超时")
        sock.settimeout(left)

    def recv_exact(sock, n):
        data = b""
        while len(data) < n:
            arm(sock)
            chunk = sock.recv(n - len(data))
            if not chunk:
                raise ConnectionError("连接被对方关闭")
            data += chunk
        return data

    try:
        with socket.create_connection(("127.0.0.1", socks_port),
                                      timeout=max(0.1, timeout)) as sock:
            arm(sock)
            sock.sendall(b"\x05\x01\x00")
            if recv_exact(sock, 2) != b"\x05\x00":
                raise ConnectionError("SOCKS5 握手失败")
            host_b = host.encode()
            try:
                addr = socket.inet_aton(host)
                req = b"\x05\x01\x00\x01" + addr
            except OSError:
                req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b
            req += struct.pack(">H", port)
            arm(sock)
            sock.sendall(req)
            head = recv_exact(sock, 4)
            if head[1] != 0:
                raise ConnectionError("经节点连接目标失败")
            atyp = head[3]
            if atyp == 1:
                recv_exact(sock, 4)
            elif atyp == 3:
                recv_exact(sock, recv_exact(sock, 1)[0])
            elif atyp == 4:
                recv_exact(sock, 16)
            recv_exact(sock, 2)
            arm(sock)
            sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {host_spec}\r\n"
                          "User-Agent: XiaojiaProfileBrowser\r\n"
                          "Connection: close\r\n\r\n").encode())
            data = b""
            while len(data) < 65536:
                arm(sock)
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
                # 响应头+Content-Length 齐了就别等对方关连接
                if b"\r\n\r\n" in data:
                    head_b, body_b = data.split(b"\r\n\r\n", 1)
                    m = re.search(rb"content-length:\s*(\d+)",
                                  head_b, re.I)
                    if m and len(body_b) >= int(m.group(1)):
                        break
    except (socket.timeout, TimeoutError):
        raise TimeoutError("测速超时")
    text = data.decode("utf-8", "replace")
    status = 0
    m = re.match(r"HTTP/[\d.]+ (\d+)", text)
    if m:
        status = int(m.group(1))
    body = text.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in text else ""
    return status, body


def test_node(store, profile, node_id="", timeout=10):
    """测一个节点通断/延迟/出口 IP+位置。timeout 是总时长上限(秒),
    含临时起核心;到点必返回,不会卡住界面。运行中测当前节点直接用
    已有核心,否则临时起一个核心测完即关。结果存回节点 last_test。"""
    migrate_profile_nodes(profile)
    deadline = time.monotonic() + timeout

    def left():
        return deadline - time.monotonic()

    if node_id:
        target = next((n for n in profile["nodes"] if n["id"] == node_id), None)
        if not target:
            raise ValueError("要测速的节点不存在")
    else:
        target = active_node(profile)
    if not target:
        raise ValueError("这个环境还没有节点")
    entry = _running.get(profile["id"])
    # 测速测的是节点本身:分流/自定义规则会让测速流量直连测出假结果,
    # 运行中核心不是纯全局模式时不用它,临时起全局核心测
    pure_global = (route_mode_of(store, profile) == "global"
                   and not (store.get("custom_direct_domains") or []))
    use_existing = bool(pure_global and entry and entry["proc"].poll() is None
                        and entry.get("core_proc")
                        and entry["core_proc"].poll() is None
                        and active_node(profile)
                        and active_node(profile)["id"] == target["id"])
    result = {"ok": False, "latency_ms": None, "exit_ip": "",
              "location": "", "error": "", "at": int(time.time())}
    temp_entry = None
    try:
        if use_existing:
            socks_port = entry["core_port"]
        else:
            node = parse_node_link(target["link"])
            proc, socks_port, config_file, log_fh = start_core(
                store, profile, node, tag=f"-test-{target['id']}",
                wait_timeout=max(1.0, min(5.0, left() - 2)),
                route_mode="global", use_custom=False)
            temp_entry = {"core_proc": proc, "core_config": config_file,
                          "core_log": log_fh}
        if left() <= 0.5:
            raise TimeoutError("测速超时")
        start = time.time()
        # 通断步最多占总预算 60%,给查出口留时间
        status, _ = _socks5_http(socks_port, TEST_204_HOST, TEST_204_PATH,
                                 timeout=max(0.5, min(6.0, left() * 0.6)))
        result["latency_ms"] = int((time.time() - start) * 1000)
        if status not in (200, 204):
            raise ConnectionError(f"测速端点返回 {status}")
        result["ok"] = True
        # 出口 IP + 位置:先 ip-api 一次拿全,失败降级 ipify 只拿 IP;
        # 查不到不影响通断结论,卡片只显示已有部分
        if left() > 0.5:
            try:
                _, body = _socks5_http(socks_port, TEST_GEO_HOST,
                                       TEST_GEO_PATH,
                                       timeout=max(0.5, min(4.0, left())))
                m = re.search(r"\{.*\}", body, re.S)
                geo = json.loads(m.group(0)) if m else {}
                if geo.get("status") == "success":
                    result["exit_ip"] = str(geo.get("query") or "")
                    parts = []
                    for key in ("country", "regionName", "city"):
                        val = str(geo.get(key) or "").strip()
                        if val and val not in parts:
                            parts.append(val)
                    result["location"] = " · ".join(parts[:2]) \
                        if len(parts) > 1 else (parts[0] if parts else "")
                    if len(parts) > 2:
                        result["location"] = " · ".join(
                            [parts[0], parts[-1]])
            except Exception:
                pass
        if not result["exit_ip"] and left() > 0.5:
            try:
                _, body = _socks5_http(socks_port, TEST_IP_HOST,
                                       TEST_IP_PATH,
                                       timeout=max(0.5, min(3.0, left())))
                m = re.search(r"\d{1,3}(?:\.\d{1,3}){3}", body)
                if m:
                    result["exit_ip"] = m.group(0)
            except Exception:
                pass
    except TimeoutError:
        result["error"] = "测速超时(节点可能不通)"
    except Exception as e:
        result["error"] = str(e)[:120] or e.__class__.__name__
    finally:
        if temp_entry:
            _stop_core(temp_entry)
    target["last_test"] = result
    try:
        save_store(store)
    except Exception:
        pass  # 落盘失败不挡测速结果返回
    return result


def switch_node(store, profile, node_id, reason="", manual=True, force=False):
    """切换环境当前节点(手动/自动共用)。未运行:下次启动生效。运行中
    且核心在跑:同一本地端口重启核心换上游,浏览器窗口不用关,新连接
    走新节点。新节点核心起不来则回滚旧节点并报错。返回 (live, message)。
    手动切换且开了自动切换:本次运行暂停自动(重启环境后恢复),
    免得刚手动选好就被健康检查切走。"""
    migrate_profile_nodes(profile)
    target = next((n for n in profile["nodes"] if n["id"] == node_id), None)
    if not target:
        raise ValueError("要切换的节点不存在")
    old = active_node(profile)
    entry = _running.get(profile["id"])
    running = bool(entry and entry["proc"].poll() is None)

    def record():
        profile["last_switch"] = {
            "at": int(time.time()),
            "from_name": (old.get("name") or old.get("protocol")) if old else "",
            "to_name": target.get("name") or target.get("protocol"),
            "reason": reason or ("手动切换" if manual else "自动切换")}
        if manual and running and profile.get("auto_switch"):
            entry["auto_paused"] = True

    if not running or not entry.get("core_proc"):
        profile["active_node_id"] = target["id"]
        profile["proxy_mode"] = "node"
        record()
        _sync_node_fields(profile)
        save_store(store)
        if running:
            return False, "已切换,重启这个环境窗口后生效(当前窗口启动时没走节点)"
        return False, f"已切换到「{target.get('name') or target.get('protocol')}」,下次启动生效"
    if old and old["id"] == target["id"] and not force:
        if manual and profile.get("auto_switch"):
            entry["auto_paused"] = True
        return True, "已经是这个节点了"
    port = entry["core_port"]
    _stop_core(entry)  # 中继不断开,流量计数继续累加
    entry.update(core_proc=None, core_config=None, core_log=None)
    last_err = None
    for attempt in range(3):
        try:
            node = parse_node_link(target["link"])
            proc, _, config_file, log_fh = start_core(
                store, profile, node, local_port=port)
            entry.update(core_proc=proc, core_config=config_file, core_log=log_fh)
            profile["active_node_id"] = target["id"]
            profile["proxy_mode"] = "node"
            record()
            _sync_node_fields(profile)
            save_store(store)
            return True, f"已切换到「{target.get('name') or target.get('protocol')}」,新连接走新节点"
        except (RuntimeError, ValueError) as e:
            last_err = e
            time.sleep(0.4)
    # 回滚:旧节点同端口重新起核心,当前节点不变
    if old:
        try:
            node = parse_node_link(old["link"])
            proc, _, config_file, log_fh = start_core(
                store, profile, node, local_port=port)
            entry.update(core_proc=proc, core_config=config_file, core_log=log_fh)
        except (RuntimeError, ValueError):
            pass
    raise RuntimeError(f"切换失败,已保持原节点:{last_err}")


def _node_order_from_active(profile):
    """从当前节点开始的轮转顺序(当前 -> 后面的 -> 前面的)。"""
    nodes = profile.get("nodes") or []
    act = active_node(profile)
    if not act:
        return list(nodes)
    idx = next((i for i, n in enumerate(nodes) if n["id"] == act["id"]), 0)
    return nodes[idx:] + nodes[:idx]


def auto_pick_node(store, profile, reason_prefix="启动自动选节点"):
    """自动切换·启动时:从当前节点开始逐个测速,选第一个可用的;
    当前可用就不动。全部不可用则保持当前(不拦启动)。返回选中的节点。"""
    migrate_profile_nodes(profile)
    if proxy_mode_of(profile) != "node" or len(profile["nodes"]) < 2:
        return active_node(profile)
    for node in _node_order_from_active(profile):
        try:
            result = test_node(store, profile, node["id"], timeout=5)
        except (RuntimeError, ValueError):
            continue
        if result.get("ok"):
            if node["id"] != active_node(profile)["id"]:
                switch_node(store, profile, node["id"], manual=False,
                            reason=f"{reason_prefix}:原节点不通,切到可用节点")
            return node
    return active_node(profile)


def health_check_once(store, profile):
    """自动切换·运行中健康检查一轮:当前节点测速失败才逐个测后面的,
    切到第一个可用的(同端口换核心,不用关窗口)。手动选定后本次运行
    暂停自动(auto_paused)。返回是否切换。"""
    migrate_profile_nodes(profile)
    entry = _running.get(profile["id"])
    if not entry or entry["proc"].poll() is not None:
        return False
    if not profile.get("auto_switch") or entry.get("auto_paused"):
        return False
    if proxy_mode_of(profile) != "node" or len(profile["nodes"]) < 2:
        return False
    act = active_node(profile)
    core_dead = not entry.get("core_proc") or entry["core_proc"].poll() is not None
    if not core_dead:
        try:
            result = test_node(store, profile, act["id"], timeout=5)
        except (RuntimeError, ValueError):
            result = {"ok": False}
        if result.get("ok"):
            return False
    for node in _node_order_from_active(profile)[1:]:
        try:
            result = test_node(store, profile, node["id"], timeout=5)
        except (RuntimeError, ValueError):
            continue
        if not result.get("ok"):
            continue
        try:
            switch_node(store, profile, node["id"], manual=False,
                        reason="自动切换:当前节点测速失败,切到可用节点")
            return True
        except (RuntimeError, ValueError):
            continue
    if core_dead:
        # 都没测通但核心已死:同节点强制重启核心,至少恢复原状
        try:
            switch_node(store, profile, act["id"], manual=False, force=True,
                        reason="自动切换:核心进程已退出,重启核心")
        except (RuntimeError, ValueError):
            pass
    return False


def watch_auto_switch(profile_id, stop_event):
    """运行中定时健康检查线程:间隔取环境设置(分钟,默认 5)。
    每轮重新读配置,改间隔/关自动切换下轮生效。"""
    while not stop_event.wait(10):
        try:
            with _lock:
                store = load_store()
            profile = next((p for p in store["profiles"]
                            if p["id"] == profile_id), None)
            if not profile or not is_running(profile_id):
                return
            interval = max(1, int(profile.get("auto_interval_min") or 5)) * 60
            # 测试可经环境变量缩短间隔(秒)
            interval = int(os.environ.get("XPB_AUTO_INTERVAL_SEC") or interval)
            if stop_event.wait(interval):
                return
            with _lock:
                store = load_store()
            profile = next((p for p in store["profiles"]
                            if p["id"] == profile_id), None)
            if profile:
                health_check_once(store, profile)
        except Exception:
            pass  # 健康检查失败不拖垮管理器,下轮再试


def stop_profile(profile_id):
    entry = _running.pop(profile_id, None)
    if not entry:
        return False
    try:
        # 拿锁限时:退出时别的长操作占着锁也不能把关闭拖住
        if _lock.acquire(timeout=2):
            try:
                _store = load_store()
                _prof = next((x for x in _store["profiles"]
                              if x["id"] == profile_id), None)
                if _prof and sync_entry_traffic(_prof, entry):
                    save_store(_store)
            finally:
                _lock.release()
    except Exception:
        pass  # 流量落盘失败不挡关闭
    if entry.get("stop_event"):
        entry["stop_event"].set()
    _close_relay(entry)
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
            proc.wait(timeout=4)
            _stop_core(entry)
            return True
    except Exception:
        pass
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            # terminate 只杀主进程,Chrome 子进程会残留占环境目录:杀树
            _force_kill_proc(proc)
    _stop_core(entry)
    return True


def shutdown_all(exit_process=True):
    """彻底退出:并行关所有环境窗口+核心+中继,清扫残留进程,再关
    后端本身。关管理页/黑窗口不算退出(后台进程还占文件,覆盖不了
    新版),必须走这里或 stop_windows.bat。

    v0.6.9 修退出不彻底:旧版串行逐个关(每环境最长十几秒,环境多
    就拖很久,界面还先报「已退出」),且只关登记在册的进程——管理
    器重启/崩溃后旧核心、旧窗口不在册,继续占 sing-box.exe/环境
    目录,只能再跑 stop_windows.bat。现在并行关+总时限,关完按本
    目录/data 路径清扫残留(同 bat 的过滤口径,不误杀其他程序),
    最后 os._exit 兜底,确保热键/订阅等后台线程不留残。"""
    global _shutdown_started
    if _shutdown_started:
        return
    _shutdown_started = True
    # 1) 并行关登记在册的环境,总时限 15 秒,不串行拖
    threads = []
    for pid in list(_running):
        t = threading.Thread(
            target=lambda p=pid: _quiet_stop(p), daemon=True)
        t.start()
        threads.append(t)
    deadline = time.time() + 15
    for t in threads:
        t.join(timeout=max(0, deadline - time.time()))
    # 2) 清扫不在册的残留:旧实例核心/窗口/后端(按路径过滤)
    try:
        killed = sweep_orphan_processes()
        if killed:
            print(f"已清扫残留进程 {len(killed)} 个(PID {killed})")
    except Exception:
        pass
    # 3) 关后端 HTTP 服务(限时,不让它拖住退出),释放端口
    if _server is not None:
        def _close_server():
            try:
                _server.shutdown()
            except Exception:
                pass
            try:
                _server.server_close()
            except Exception:
                pass
        t = threading.Thread(target=_close_server, daemon=True)
        t.start()
        t.join(timeout=3)
    print("已彻底退出(环境窗口、节点核心与后端已全部关闭)")
    try:
        sys.stdout.flush()
    except Exception:
        pass
    if exit_process:
        os._exit(0)


def _quiet_stop(profile_id):
    try:
        stop_profile(profile_id)
    except Exception:
        pass

def probe_existing_instance(port=None):
    """探测端口上是不是已在跑的本工具旧实例。是则返回其版本号
    (探不到版本返回空串),不是返回 None。防双开:新版启动时旧版还
    占着端口,浏览器打开的还是旧界面,用户以为没更新。"""
    port = PORT if port is None else port
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.5) as sock:
            sock.sendall(f"GET / HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
            chunks = []
            while sum(len(c) for c in chunks) < 262144:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
            body = b"".join(chunks).decode("utf-8", "ignore")
    except OSError:
        return None
    if APP_NAME not in body:
        return None
    m = re.search(r"v(\d+\.\d+\.\d+)", body)
    return m.group(1) if m else ""


# ---------------------------------------------------------------- 复制/分组/备份
_CACHE_DIRS = {"Cache", "Code Cache", "GPUCache", "DawnCache", "ShaderCache",
               "GrShaderCache", "blob_storage", "Service Worker"}


def _ignore_cache(dirpath, names):
    return [n for n in names if n in _CACHE_DIRS]


def clone_profile(store, profile, copy_data=False):
    """克隆环境:配置复制、节点列表复制(新节点 id)、名称加「副本」后缀;
    copy_data 时连登录态目录一起复制(跳过缓存目录)。"""
    import copy as _copy
    migrate_profile_nodes(profile)
    new = _copy.deepcopy(profile)
    new["id"] = uuid.uuid4().hex[:12]
    new["created_at"] = int(time.time())
    base = profile.get("name", "未命名环境")
    names = {p.get("name") for p in store["profiles"]}
    candidate, i = f"{base} 副本", 2
    while candidate in names:
        candidate = f"{base} 副本{i}"
        i += 1
    new["name"] = candidate[:60]
    id_map = {}
    for n in new.get("nodes", []):
        old_id = n["id"]
        n["id"] = uuid.uuid4().hex[:10]
        n.pop("last_test", None)
        id_map[old_id] = n["id"]
    if new.get("active_node_id") in id_map:
        new["active_node_id"] = id_map[new["active_node_id"]]
    new["hotkey"] = ""  # 快捷键唯一,不随复制带走
    new["first_open_done"] = False  # 旧版首开标记,兼容保留
    new["fingerprint_seed"] = uuid.uuid4().hex  # 副本是另一个环境,指纹要不同
    new["traffic_total_up"] = 0
    new["traffic_total_down"] = 0
    _sync_node_fields(new)
    dest = PROFILES_ROOT / new["id"]
    if copy_data:
        src = PROFILES_ROOT / profile["id"]
        if src.is_dir():
            shutil.copytree(src, dest, ignore=_ignore_cache)
        else:
            dest.mkdir(parents=True, exist_ok=True)
    else:
        dest.mkdir(parents=True, exist_ok=True)
    store["profiles"].append(new)
    save_store(store)
    return new


def group_action(store, group, action):
    """一键启动/关闭某组全部环境。返回每环境结果,单个失败不中断。"""
    results = []
    for p in list(store["profiles"]):
        if (p.get("group") or "") != group:
            continue
        try:
            if action == "launch":
                if is_running(p["id"]):
                    results.append({"id": p["id"], "name": p["name"],
                                    "ok": True, "skipped": "已在运行"})
                else:
                    launch_profile(store, p)
                    results.append({"id": p["id"], "name": p["name"], "ok": True})
            else:
                stopped = stop_profile(p["id"])
                results.append({"id": p["id"], "name": p["name"],
                                "ok": True, "stopped": stopped})
        except (RuntimeError, ValueError) as e:
            results.append({"id": p["id"], "name": p["name"],
                            "ok": False, "error": str(e)})
    return results


def export_backup(store):
    """导出备份 zip 到临时文件:profiles.json(含节点链接密钥!)+ 各环境
    登录态目录(跳过缓存)。返回 (临时文件路径, 跳过文件数)。"""
    import tempfile
    fd, tmp_name = tempfile.mkstemp(prefix="xpb-backup-", suffix=".zip")
    os.close(fd)
    skipped = 0
    with zipfile.ZipFile(tmp_name, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("profiles.json",
                    json.dumps(store, ensure_ascii=False, indent=2))
        zf.writestr("BACKUP-README.txt",
                    "小葭多账号隔离浏览器备份。profiles.json 含节点链接密钥,"
                    "请妥善保管,不要发给别人。\n"
                    "注意:加密密码池(password-vault.json)不在备份里,"
                    "换机后需重新建池。\n")
        for p in store["profiles"]:
            root = PROFILES_ROOT / p["id"]
            if not root.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in _CACHE_DIRS]
                for fn in filenames:
                    full = Path(dirpath) / fn
                    arc = f"profiles/{p['id']}/" + str(
                        full.relative_to(root)).replace(os.sep, "/")
                    try:
                        zf.write(full, arc)
                    except OSError:
                        skipped += 1  # 被浏览器锁定等,跳过
    return tmp_name, skipped


def import_backup(store, zip_path):
    """导入备份 zip:校验路径防穿越,只认 profiles.json 与 profiles/<id>/。
    id 冲突的环境换新 id 导入(不覆盖现有),名称加「(导入)」。
    导入前备份当前 profiles.json。返回导入环境数。"""
    with zipfile.ZipFile(zip_path) as zf:
        infos = zf.infolist()
        names = []
        for info in infos:
            name = info.filename.replace("\\", "/")
            if name.endswith("/"):
                continue
            parts = name.split("/")
            if (name.startswith("/") or ".." in parts or ":" in parts[0]
                    or not (name in ("profiles.json", "BACKUP-README.txt")
                            or (len(parts) >= 3 and parts[0] == "profiles"
                                and re.fullmatch(r"[\w-]+", parts[1])))):
                raise ValueError(f"备份包里有不安全或不认识的路径:{name[:80]}")
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError("备份包里有符号链接,拒绝导入")
            names.append(name)
        if "profiles.json" not in names:
            raise ValueError("备份包里没有 profiles.json,不是本工具的备份")
        try:
            data = json.loads(zf.read("profiles.json").decode("utf-8"))
            incoming = data["profiles"]
            assert isinstance(incoming, list)
        except Exception:
            raise ValueError("备份包 profiles.json 损坏")
        # 先全部校验节点链接,坏的整包拒绝,避免导一半
        for p in incoming:
            if not isinstance(p, dict) or not re.fullmatch(
                    r"[\w-]+", str(p.get("id", ""))):
                raise ValueError("备份包里有环境 id 不合法")
            migrate_profile_nodes(p)
            for n in p.get("nodes", []):
                parse_node_link(n["link"])
        if PROFILES_FILE.exists():
            backup = PROFILES_FILE.with_name(
                f"profiles.json.pre-import-{int(time.time())}.bak")
            shutil.copyfile(PROFILES_FILE, backup)
            _chmod_private(backup)
        existing_ids = {p["id"] for p in store["profiles"]}
        id_map = {}
        for p in incoming:
            old_id = p["id"]
            if old_id in existing_ids:
                p["id"] = uuid.uuid4().hex[:12]
                p["name"] = (str(p.get("name", "未命名环境")) + "(导入)")[:60]
            existing_ids.add(p["id"])
            id_map[old_id] = p["id"]
            store["profiles"].append(p)
        PROFILES_ROOT.mkdir(parents=True, exist_ok=True)
        for info in infos:
            name = info.filename.replace("\\", "/")
            if name.endswith("/") or not name.startswith("profiles/"):
                continue
            parts = name.split("/")
            new_id = id_map.get(parts[1])
            if not new_id:
                continue
            dest = (PROFILES_ROOT / new_id).joinpath(*parts[2:])
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src_f, open(dest, "wb") as out_f:
                shutil.copyfileobj(src_f, out_f)
        save_store(store)
        return len(incoming)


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



# ---------------------------------------------------------------- 指纹伪装(v0.6.0)
# CDP 注入应用层微扰:Canvas/WebGL/Audio/屏幕/硬件/字体枚举。
# 每环境固定种子派生参数,同环境每次启动一致、不同环境不同。
# 边界(如实):只是 JS 层伪装,TLS/JA3、HTTP2、真实硬件与行为特征
# 仍是本机 Chrome 的,高强度风控仍可能关联;关掉开关即完全不用。
_FP_SCREENS = [(1920, 1080), (2560, 1440), (1366, 768), (1536, 864),
               (1440, 900), (1680, 1050), (1280, 720), (1600, 900)]
_FP_WEBGL = [
    ("Google Inc. (Intel)",
     "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)",
     "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)",
     "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)",
     "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)",
     "ANGLE (AMD, AMD Radeon RX 580 Series Direct3D11 vs_5_0 ps_5_0, D3D11)"),
]
_FP_FONTS = ["Arial", "Verdana", "Tahoma", "Georgia", "Times New Roman",
             "Courier New", "Microsoft YaHei", "SimSun", "SimHei",
             "PingFang SC", "Helvetica", "Calibri", "Cambria", "Consolas",
             "Segoe UI", "Impact", "Comic Sans MS", "Trebuchet MS"]


def fingerprint_params(profile):
    """由环境种子确定性派生指纹参数(同种子同结果)。"""
    import random as _random
    seed = str(profile.get("fingerprint_seed") or profile.get("id") or "xpb")
    rng = _random.Random(int(hashlib.sha256(seed.encode()).hexdigest()[:16], 16))
    width, height = rng.choice(_FP_SCREENS)
    vendor, renderer = rng.choice(_FP_WEBGL)
    return {
        "seed": rng.randrange(1, 2 ** 31),
        "width": width, "height": height,
        "availWidth": width, "availHeight": height - rng.choice([40, 48]),
        "colorDepth": 24, "pixelDepth": 24,
        "devicePixelRatio": rng.choice([1, 1, 1.25, 1.5]),
        "hardwareConcurrency": rng.choice([4, 6, 8, 8, 12, 16]),
        "deviceMemory": rng.choice([4, 8, 8]),
        "platform": "Win32", "maxTouchPoints": 0,
        "webglVendor": vendor, "webglRenderer": renderer,
        "fonts": [f for f in _FP_FONTS if rng.random() < 0.75],
    }


def fingerprint_script(profile):
    """生成指纹注入脚本(所有 frame 都注入,含 iframe)。
    每项独立 try,单项失败不影响页面;微扰幅度极小且种子确定,
    同一环境多次读取结果一致,不破坏页面功能。"""
    params = fingerprint_params(profile)
    return (
        "(()=>{if(window.__xpbFp)return;window.__xpbFp=1;"
        f"const F={json.dumps(params)};"
        "const def=(o,k,v)=>{try{Object.defineProperty(o,k,"
        "{get:()=>v,configurable:true})}catch(e){}};"
        # navigator / screen 基本属性
        "try{def(Navigator.prototype,'hardwareConcurrency',F.hardwareConcurrency);"
        "def(Navigator.prototype,'deviceMemory',F.deviceMemory);"
        "def(Navigator.prototype,'platform',F.platform);"
        "def(Navigator.prototype,'maxTouchPoints',F.maxTouchPoints);"
        "def(Navigator.prototype,'webdriver',false);}catch(e){}"
        "try{def(Screen.prototype,'width',F.width);"
        "def(Screen.prototype,'height',F.height);"
        "def(Screen.prototype,'availWidth',F.availWidth);"
        "def(Screen.prototype,'availHeight',F.availHeight);"
        "def(Screen.prototype,'colorDepth',F.colorDepth);"
        "def(Screen.prototype,'pixelDepth',F.pixelDepth);"
        "def(window,'devicePixelRatio',F.devicePixelRatio);}catch(e){}"
        # 确定性伪随机(同种子同序列)
        "let _s=F.seed>>>0;const rnd=()=>{_s=(_s*1664525+1013904223)>>>0;"
        "return _s/4294967296};"
        # Canvas:导出/读取时稀疏像素 R 通道 ±1,原画布恢复原样
        "try{const tweak=(data)=>{const d=data.data;"
        "for(let i=0;i<d.length;i+=401){d[i]=Math.max(0,Math.min(255,"
        "d[i]+(rnd()<0.5?-1:1)))}return data};"
        "const origGet=CanvasRenderingContext2D.prototype.getImageData;"
        "CanvasRenderingContext2D.prototype.getImageData=function(...a){"
        "return tweak(origGet.apply(this,a))};"
        "const exportWithNoise=(canvas,fn)=>{try{const ctx=canvas.getContext('2d');"
        "if(!ctx||!canvas.width||!canvas.height)return fn();"
        "const orig=origGet.call(ctx,0,0,canvas.width,canvas.height);"
        "const copy=new ImageData(new Uint8ClampedArray(orig.data),"
        "orig.width,orig.height);ctx.putImageData(tweak(copy),0,0);"
        "const out=fn();ctx.putImageData(orig,0,0);return out}"
        "catch(e){return fn()}};"
        "const origURL=HTMLCanvasElement.prototype.toDataURL;"
        "HTMLCanvasElement.prototype.toDataURL=function(...a){"
        "return exportWithNoise(this,()=>origURL.apply(this,a))};"
        "const origBlob=HTMLCanvasElement.prototype.toBlob;"
        "HTMLCanvasElement.prototype.toBlob=function(...a){"
        "return exportWithNoise(this,()=>origBlob.apply(this,a))};}catch(e){}"
        # WebGL 厂商/渲染器
        "try{const patchGL=(proto)=>{if(!proto)return;"
        "const orig=proto.getParameter;"
        "proto.getParameter=function(p){"
        "if(p===37445)return F.webglVendor;"
        "if(p===37446)return F.webglRenderer;"
        "return orig.call(this,p)}};"
        "patchGL(window.WebGLRenderingContext&&WebGLRenderingContext.prototype);"
        "patchGL(window.WebGL2RenderingContext&&WebGL2RenderingContext.prototype);"
        "}catch(e){}"
        # AudioContext:频谱/采样稀疏微扰
        "try{const an=window.AnalyserNode&&AnalyserNode.prototype;"
        "if(an){const of=an.getFloatFrequencyData;"
        "an.getFloatFrequencyData=function(a){of.call(this,a);"
        "for(let i=0;i<a.length;i+=17)a[i]+=(rnd()-0.5)*0.0001};"
        "const ob=an.getByteFrequencyData;"
        "an.getByteFrequencyData=function(a){ob.call(this,a);"
        "for(let i=0;i<a.length;i+=17)a[i]=Math.max(0,Math.min(255,"
        "a[i]+(rnd()<0.5?-1:1)))}}"
        "const ab=window.AudioBuffer&&AudioBuffer.prototype;"
        "if(ab){const og=ab.getChannelData;"
        "ab.getChannelData=function(ch){const d=og.call(this,ch);"
        "for(let i=0;i<d.length;i+=997)d[i]+=(rnd()-0.5)*0.000001;return d}}"
        "}catch(e){}"
        # 字体枚举干扰:document.fonts.check 对常见字体按种子子集回答
        "try{if(document.fonts&&document.fonts.check){"
        "const origCheck=document.fonts.check.bind(document.fonts);"
        "document.fonts.check=(font,text)=>{try{"
        r"const fam=String(font).replace(/^[0-9.]+(px|pt|em|rem)\s+/,'')"
        ".replace(/['\"]/g,'').trim();"
        "const known=" + json.dumps(_FP_FONTS) + ";"
        "if(known.includes(fam))return F.fonts.includes(fam);"
        "return origCheck(font,text)}catch(e){return origCheck(font,text)}}}"
        "}catch(e){}"
        "})()"
    )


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
    if profile.get("fingerprint_enabled", True):
        script = fingerprint_script(profile) + ";" + script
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



# ---------------------------------------------------------------- 流量统计(v0.5.0)
# Chrome 与节点核心之间加一层本地 SOCKS5 中继计数(只听 127.0.0.1):
# 浏览器 -> 中继(计数) -> 核心(sing-box/xray 都行) -> 节点。
# 实测 sing-box 1.14.9 的 Clash API /connections 累计恒为 0(连接不被
# 跟踪),所以不用它。手填代理/直连不经中继,界面显示「—」。
# 本次运行流量 = 中继计数(切换节点核心同端口重启,中继不断、计数续);
# 累计总流量存 profiles.json,界面轮询与关闭环境时增量落盘,管理器
# 异常退出最多丢最近几秒的量。重启管理器不清零累计,本次运行重新计。

def _recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("连接关闭")
        data += chunk
    return data


def _socks_addr(sock, atyp):
    """读 SOCKS 地址段,返回原始字节(不含 atyp)。"""
    if atyp == 1:
        return _recv_exact(sock, 4)
    if atyp == 3:
        ln = _recv_exact(sock, 1)
        return ln + _recv_exact(sock, ln[0])
    if atyp == 4:
        return _recv_exact(sock, 16)
    raise ConnectionError("SOCKS 地址类型不支持")


class SocksRelay:
    """本地 SOCKS5 中继:转发到节点核心的 SOCKS 入站并统计上下行字节。
    支持 CONNECT 与 UDP ASSOCIATE;只听 127.0.0.1。"""

    def __init__(self, target_port):
        self.target_port = target_port
        self.up = 0
        self.down = 0
        self._lock = threading.Lock()
        self._sockets = set()
        self._closed = False
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(128)
        self.port = self.server.getsockname()[1]

    def start(self):
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def counters(self):
        with self._lock:
            return self.up, self.down

    def _add(self, up=0, down=0):
        with self._lock:
            self.up += up
            self.down += down

    def _track(self, sock):
        with self._lock:
            self._sockets.add(sock)
        return sock

    def _untrack(self, sock):
        with self._lock:
            self._sockets.discard(sock)

    def close(self):
        self._closed = True
        try:
            self.server.close()
        except OSError:
            pass
        with self._lock:
            socks = list(self._sockets)
        for sock in socks:
            try:
                sock.close()
            except OSError:
                pass

    def _accept_loop(self):
        while not self._closed:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(client,),
                             daemon=True).start()

    def _upstream(self):
        up = socket.create_connection(("127.0.0.1", self.target_port),
                                      timeout=10)
        up.settimeout(None)
        self._track(up)
        up.sendall(b"\x05\x01\x00")
        if _recv_exact(up, 2) != b"\x05\x00":
            raise ConnectionError("核心 SOCKS 握手失败")
        return up

    def _handle(self, client):
        self._track(client)
        upstream = None
        try:
            client.settimeout(30)
            head = _recv_exact(client, 2)
            if head[0] != 5:
                return
            _recv_exact(client, head[1])  # methods
            client.sendall(b"\x05\x00")
            req = _recv_exact(client, 4)
            cmd, atyp = req[1], req[3]
            addr = _socks_addr(client, atyp)
            port_b = _recv_exact(client, 2)
            client.settimeout(None)
            if cmd == 1:  # CONNECT
                upstream = self._upstream()
                upstream.sendall(b"\x05\x01\x00" + bytes([atyp]) + addr + port_b)
                reply = _recv_exact(upstream, 4)
                bind = _socks_addr(upstream, reply[3]) + _recv_exact(upstream, 2)
                client.sendall(reply + bind)
                if reply[1] != 0:
                    return
                self._pump_both(client, upstream)
            elif cmd == 3:  # UDP ASSOCIATE
                self._udp_associate(client)
            else:
                client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
        except (OSError, ConnectionError):
            pass
        finally:
            self._untrack(client)
            try:
                client.close()
            except OSError:
                pass
            if upstream is not None:
                self._untrack(upstream)
                try:
                    upstream.close()
                except OSError:
                    pass

    def _pump(self, src, dst, is_up):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                if is_up:
                    self._add(up=len(data))
                else:
                    self._add(down=len(data))
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _pump_both(self, client, upstream):
        t = threading.Thread(target=self._pump, args=(client, upstream, True),
                             daemon=True)
        t.start()
        self._pump(upstream, client, False)
        try:
            client.shutdown(socket.SHUT_RD)
        except OSError:
            pass
        t.join(timeout=3)

    def _udp_associate(self, client):
        upstream = self._upstream()
        try:
            upstream.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
            reply = _recv_exact(upstream, 4)
            if reply[1] != 0:
                client.sendall(reply + b"\x00\x00\x00\x00\x00\x00"
                               if reply[3] == 1 else reply)
                return
            bind_addr = _socks_addr(upstream, reply[3])
            bind_port = struct.unpack(">H", _recv_exact(upstream, 2))[0]
            if reply[3] == 1:
                core_udp = (socket.inet_ntoa(bind_addr), bind_port)
            elif reply[3] == 3:
                core_udp = (bind_addr[1:].decode(), bind_port)
            else:
                core_udp = ("127.0.0.1", bind_port)
            if core_udp[0] in ("0.0.0.0", ""):
                core_udp = ("127.0.0.1", bind_port)
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind(("127.0.0.1", 0))
            self._track(udp)
            local_port = udp.getsockname()[1]
            client.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01"
                           + struct.pack(">H", local_port))
            state = {"client_addr": None, "done": False}

            def forward():
                udp.settimeout(1)
                while not state["done"] and not self._closed:
                    try:
                        data, addr = udp.recvfrom(65535)
                    except socket.timeout:
                        continue
                    except OSError:
                        return
                    if addr == core_udp:
                        if state["client_addr"]:
                            self._add(down=len(data))
                            try:
                                udp.sendto(data, state["client_addr"])
                            except OSError:
                                pass
                    else:
                        state["client_addr"] = addr
                        self._add(up=len(data))
                        try:
                            udp.sendto(data, core_udp)
                        except OSError:
                            pass
            threading.Thread(target=forward, daemon=True).start()
            # TCP 控制连接断开即结束 UDP 关联
            try:
                while client.recv(4096):
                    pass
            except OSError:
                pass
            state["done"] = True
            self._untrack(udp)
            udp.close()
        finally:
            self._untrack(upstream)
            try:
                upstream.close()
            except OSError:
                pass


def _close_relay(entry):
    relay = entry.pop("relay", None) if entry else None
    if relay:
        # 先把最终计数留在 entry,关后 session_traffic 还能读
        entry["relay_final"] = relay.counters()
        relay.close()


def session_traffic(entry):
    """本次运行 (上行, 下行);无中继(直连/手填代理)返回 None。"""
    if not entry:
        return None
    relay = entry.get("relay")
    if relay:
        return relay.counters()
    if entry.get("relay_final"):
        return entry["relay_final"]
    return None


def sync_entry_traffic(profile, entry):
    """把本次运行新增量增量加进累计总流量,返回是否改动(调用方落盘)。"""
    sess = session_traffic(entry)
    if sess is None:
        return False
    dup = sess[0] - entry.get("traffic_persisted_up", 0)
    ddown = sess[1] - entry.get("traffic_persisted_down", 0)
    if dup <= 0 and ddown <= 0:
        return False
    profile["traffic_total_up"] = int(profile.get("traffic_total_up") or 0) + max(dup, 0)
    profile["traffic_total_down"] = int(profile.get("traffic_total_down") or 0) + max(ddown, 0)
    entry["traffic_persisted_up"] = sess[0]
    entry["traffic_persisted_down"] = sess[1]
    return True


def profile_traffic(profile, entry):
    sess = session_traffic(entry) if entry else None
    total_up = int(profile.get("traffic_total_up") or 0)
    total_down = int(profile.get("traffic_total_down") or 0)
    if sess:  # 累计显示含本次尚未落盘的增量
        total_up += max(sess[0] - entry.get("traffic_persisted_up", 0), 0)
        total_down += max(sess[1] - entry.get("traffic_persisted_down", 0), 0)
    return {"available": sess is not None,
            "session_up": sess[0] if sess else 0,
            "session_down": sess[1] if sess else 0,
            "total_up": total_up, "total_down": total_down}


def format_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024


# ---------------------------------------------------------------- 清理缓存(v0.6.1)
# 只清网页临时缓存,绝不清 Cookie / Login Data(密码) / Local Storage /
# IndexedDB / Session Storage / 书签 / 扩展数据——那些是登录态。
# 环境未运行:直接删缓存目录;运行中:走 CDP Network.clearBrowserCache
# 让浏览器自己清 HTTP 缓存,不碰它正打开的文件,不会崩、不掉登录。
_CACHE_DIR_NAMES = {
    "Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache",
    "DawnWebGPUCache", "GraphiteDawnCache", "ShaderCache", "GrShaderCache",
    "Media Cache", "Application Cache", "blob_storage",
}
_CACHE_ROOT_NAMES = _CACHE_DIR_NAMES | {
    "component_crx_cache", "extensions_crx_cache",
}
# Service Worker 目录里只清这两处缓存,注册信息(Database)不动
_SW_CACHE_NAMES = {"CacheStorage", "ScriptCache"}

_disk_cache = {}       # profile_id -> (统计时间, {total, cache})
_disk_computing = set()


def _dir_size(path):
    total = 0
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs
                   if not os.path.islink(os.path.join(root, d))]
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total


def cache_paths(profile):
    """该环境里可清的缓存目录清单(只认固定名单,不碰登录态目录)。"""
    root = PROFILES_ROOT / profile["id"]
    if not root.is_dir():
        return []
    found = []
    for name in _CACHE_ROOT_NAMES:
        p = root / name
        if p.is_dir() and not p.is_symlink():
            found.append(p)
    for child in sorted(root.iterdir()):
        if not child.is_dir() or child.is_symlink():
            continue
        if child.name in _CACHE_ROOT_NAMES:
            continue  # 上面已收,别把缓存目录当 profile 再往里找
        for name in _CACHE_DIR_NAMES:
            p = child / name
            if p.is_dir() and not p.is_symlink():
                found.append(p)
        sw = child / "Service Worker"
        if sw.is_dir():
            for name in _SW_CACHE_NAMES:
                p = sw / name
                if p.is_dir() and not p.is_symlink():
                    found.append(p)
    return found


def profile_disk_usage(profile):
    """环境目录总占用 + 其中缓存占用(字节),同步统计并更新缓存。"""
    root = PROFILES_ROOT / profile["id"]
    total = _dir_size(root) if root.is_dir() else 0
    cache = sum(_dir_size(p) for p in cache_paths(profile))
    usage = {"total": total, "cache": cache}
    _disk_cache[profile["id"]] = (time.time(), usage)
    return usage


def profile_disk_usage_cached(profile, max_age=60):
    """给卡片轮询用:返回上次统计(没有就 None),过期了后台重算,
    不让 5 秒一次的列表轮询被几百 MB 缓存的遍历堵住。"""
    pid = profile["id"]
    hit = _disk_cache.get(pid)
    if hit and time.time() - hit[0] < max_age:
        return hit[1]
    if pid not in _disk_computing:
        _disk_computing.add(pid)

        def worker():
            try:
                profile_disk_usage(profile)
            except Exception:
                pass
            finally:
                _disk_computing.discard(pid)

        threading.Thread(target=worker, daemon=True).start()
    return hit[1] if hit else None


def _cdp_call(ws_url, method, timeout=10):
    sock = _cdp_connect(ws_url)
    try:
        sock.settimeout(timeout)
        _ws_send_text(sock, json.dumps({"id": 1, "method": method}))
        while True:
            opcode, payload = _ws_recv_frame(sock)
            if opcode == 0x8:
                raise ConnectionError("CDP 连接被关闭")
            if opcode != 0x1:
                continue
            msg = json.loads(payload.decode("utf-8", "replace"))
            if msg.get("id") != 1:
                continue
            if msg.get("error"):
                raise RuntimeError(
                    f"{method} 失败:{msg['error'].get('message', '')}")
            return msg.get("result") or {}
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _cdp_clear_browser_cache(debug_port):
    """运行中清 HTTP 缓存:对任意一个页面 target 发
    Network.clearBrowserCache(缓存是整个环境的,不分标签页)。"""
    with urllib.request.urlopen(
            f"http://127.0.0.1:{debug_port}/json/list", timeout=3) as r:
        targets = json.loads(r.read())
    page = next((t for t in targets if t.get("type") == "page"
                 and t.get("webSocketDebuggerUrl")), None)
    if not page:
        raise RuntimeError("没找到可清理的页面")
    _cdp_call(page["webSocketDebuggerUrl"], "Network.clearBrowserCache")


def clear_profile_cache(store, profile):
    """清一个环境的缓存,返回释放量等结果。登录态一律不动。"""
    running = is_running(profile["id"])
    before = profile_disk_usage(profile)
    skipped = 0
    if running:
        entry = _running.get(profile["id"]) or {}
        try:
            _cdp_clear_browser_cache(entry.get("debug_port"))
        except Exception as e:
            raise RuntimeError(
                f"运行中清理失败({e});先关掉这个环境窗口再清更彻底")
        method = "cdp"
        note = ("已让浏览器清理 HTTP 缓存;代码/GPU 等缓存要关掉窗口后"
                "再清一次才彻底")
    else:
        root = (PROFILES_ROOT / profile["id"]).resolve()
        for path in cache_paths(profile):
            # 双保险:只删环境目录里面、名单上的缓存目录
            if root not in path.resolve().parents:
                continue
            def _on_error(fn, p, exc):
                nonlocal skipped
                skipped += 1
            shutil.rmtree(path, ignore_errors=False, onerror=_on_error)
        method = "files"
        note = ""
    after = profile_disk_usage(profile)
    return {"ok": True, "method": method, "running": running,
            "before_total": before["total"], "before_cache": before["cache"],
            "after_total": after["total"], "after_cache": after["cache"],
            "freed": max(0, before["cache"] - after["cache"]),
            "skipped": skipped, "note": note}


def clear_all_cache(store):
    """清理全部环境缓存,单个失败不中断,返回汇总。"""
    results, freed = [], 0
    for p in list(store["profiles"]):
        try:
            r = clear_profile_cache(store, p)
            freed += r["freed"]
            results.append({"id": p["id"], "name": p.get("name", ""),
                            "ok": True, "freed": r["freed"],
                            "running": r["running"], "note": r["note"]})
        except (RuntimeError, ValueError) as e:
            results.append({"id": p["id"], "name": p.get("name", ""),
                            "ok": False, "error": str(e)})
    return {"ok": True, "freed": freed, "results": results}


def cache_info_all(store):
    items, total, cache = [], 0, 0
    for p in list(store["profiles"]):
        usage = profile_disk_usage(p)
        total += usage["total"]
        cache += usage["cache"]
        items.append({"id": p["id"], "name": p.get("name", ""),
                      "running": is_running(p["id"]), **usage})
    return {"ok": True, "total": total, "cache": cache, "items": items}



# ---------------------------------------------------------------- 登录账号总结(v0.6.18)
LOGIN_SERVICES = [
    ("Hark", ("hark.com",), ("__Secure-next-auth.session-token", "next-auth.session-token")),
    ("Google", ("google.com",), ("SID", "__Secure-1PSID")),
    ("GitHub", ("github.com",), ("user_session",)),
    ("抖音", ("douyin.com",), ("sessionid", "sessionid_ss")),
    ("快手", ("kuaishou.com",), ("userId", "kuaishou.server.web_st")),
    ("视频号/微信", ("channels.weixin.qq.com", "mp.weixin.qq.com"), ("sessionid", "slave_sid", "data_ticket")),
    ("Outlook/Hotmail", ("live.com", "outlook.com", "microsoftonline.com"), ("ESTSAUTH", "MSPAuth")),
    ("Cloudflare", ("cloudflare.com",), ("cf_clearance", "CF_Access_Token", "vses2")),
    ("Bilibili", ("bilibili.com",), ("SESSDATA",)),
    ("小红书", ("xiaohongshu.com",), ("web_session",)),
    ("X/Twitter", ("x.com", "twitter.com"), ("auth_token",)),
    ("Discord", ("discord.com",), ("__dcfduid",)),
    ("YouTube", ("youtube.com",), ("SID", "__Secure-1PSID")),
    ("飞书/Lark", ("feishu.cn", "larksuite.com"), ("session", "sl_session")),
]

def login_summary():
    """扫每个环境 Cookies 库(只读 host+name,不读值),判断常见服务登录态。"""
    import sqlite3
    import tempfile
    store = load_store()
    rows = []
    for prof in store["profiles"]:
        cookies = {}
        for rel in ("Default/Network/Cookies", "Default/Cookies"):
            db = PROFILES_ROOT / prof["id"] / rel
            if not db.exists():
                continue
            tmp = None
            try:
                fd, tmp = tempfile.mkstemp(suffix=".db")
                os.close(fd)
                shutil.copyfile(db, tmp)
                con = sqlite3.connect(f"file:{tmp}?mode=ro", uri=True)
                for host, name in con.execute("SELECT host_key, name FROM cookies"):
                    cookies.setdefault(host.lstrip("."), set()).add(name)
                con.close()
            except Exception:
                pass
            finally:
                if tmp:
                    try: os.unlink(tmp)
                    except OSError: pass
            break
        logged = []
        for label, domains, names in LOGIN_SERVICES:
            for host, cname in cookies.items():
                if any(host == d or host.endswith("." + d) for d in domains) and cname & set(names):
                    logged.append(label)
                    break
        rows.append({"id": prof["id"], "name": prof.get("name", ""),
                     "group": prof.get("group", ""), "account": prof.get("account", ""),
                     "running": is_running(prof["id"]), "logged_in": logged,
                     "sites": [{"url": x.get("url", ""), "account": x.get("account", ""),
                                "source": x.get("source", "manual")}
                               for x in prof.get("sites", [])]})
    return rows

# ---------------------------------------------------------------- 定时刷新订阅(v0.5.0)

def subscription_refresh_due(profile, now=None):
    """设了自动刷新间隔、有订阅地址、距上次尝试已到间隔才到期。
    按上次尝试时间算(失败也等满间隔再试,不打扰、不 hammer 服务商)。"""
    hours = int(profile.get("subscription_auto_hours") or 0)
    if hours <= 0 or not str(profile.get("subscription_url", "")).strip():
        return False
    now = int(now or time.time())
    last = max(int(profile.get("subscription_last_attempt_at") or 0),
               int(profile.get("subscription_updated_at") or 0))
    return now - last >= hours * 3600


def refresh_subscription_recorded(store, profile, fetch_fn=None):
    """刷新并记录结果(成功/失败都记时间与原因,界面可见)。失败抛原异常。
    运行中且当前节点链接被订阅更新换掉时,同端口重启核心立即生效。"""
    old_act = active_node(profile)
    old_link = old_act["link"] if old_act else ""
    try:
        count, skipped = refresh_subscription(store, profile, fetch_fn)
    except Exception as e:
        profile["subscription_last_attempt_at"] = int(time.time())
        profile["subscription_last_result"] = {
            "at": profile["subscription_last_attempt_at"], "ok": False,
            "message": str(e)[:160]}
        try:
            save_store(store)
        except Exception:
            pass
        raise
    act = active_node(profile)
    entry = _running.get(profile["id"])
    if (act and old_link and act["link"] != old_link and entry
            and entry["proc"].poll() is None and entry.get("core_proc")):
        try:
            switch_node(store, profile, act["id"], manual=False, force=True,
                        reason="订阅自动刷新:当前节点已更新")
        except Exception:
            pass
    return count, skipped


def _restart_core_rollback(store, profile, entry, old_link):
    """同端口重启核心换新节点;新节点起不来回滚旧链接。返回错误或 None。"""
    port = entry["core_port"]
    _stop_core(entry)
    entry.update(core_proc=None, core_config=None, core_log=None)
    act = active_node(profile)
    last_err = None
    for _ in range(3):
        try:
            node = parse_node_link(act["link"])
            proc, _, config_file, log_fh = start_core(
                store, profile, node, local_port=port)
            entry.update(core_proc=proc, core_config=config_file,
                         core_log=log_fh)
            return None
        except (RuntimeError, ValueError) as e:
            last_err = e
            time.sleep(0.4)
    if old_link and old_link != act["link"]:
        try:
            node = parse_node_link(old_link)
            proc, _, config_file, log_fh = start_core(
                store, profile, node, local_port=port)
            entry.update(core_proc=proc, core_config=config_file,
                         core_log=log_fh)
        except (RuntimeError, ValueError):
            pass
    return last_err


def apply_bulk_nodes(store, profile_ids, mode, text, fetch_fn=None):
    """一键设置所有环境节点(v0.6.6):粘贴节点链接(可多行)或一条订阅
    地址,批量应用到勾选环境。mode=replace 替换现有节点(订阅模式下
    清掉手动节点、只留订阅节点;链接模式清掉旧订阅地址),
    mode=append 追加为备用节点(订阅模式保留手动节点、当前节点不变)。
    订阅只拉取一次、解析校验通过才动任何环境;逐环境应用,单个失败
    不影响其他。运行中且核心在跑的环境同端口重启核心立即生效(窗口
    不用关,新核心起不来回滚旧节点);运行中没走核心的重启窗口生效。
    节点链接/订阅 token 不进结果回显。返回 {results, ...}。"""
    mode = str(mode or "").strip().lower()
    if mode not in ("replace", "append"):
        raise ValueError("应用方式只能是替换或追加")
    if not isinstance(profile_ids, (list, tuple)) or not profile_ids:
        raise ValueError("至少勾选一个环境")
    ids = []
    for pid in profile_ids:
        pid = str(pid)
        if pid not in ids:
            ids.append(pid)
    lines = [ln.strip() for ln in str(text or "").splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    if not lines:
        raise ValueError("先粘贴节点链接或订阅地址")
    is_sub = len(lines) == 1 and bool(re.match(r"^https?://", lines[0]))
    links, bad_lines, sub_url, sub_text = [], [], "", ""
    if is_sub:
        sub_url = lines[0]
        sub_text = (fetch_fn or fetch_subscription)(sub_url)
        sub_links, _skipped = parse_subscription_text(sub_text)
        if not sub_links:
            raise RuntimeError("订阅里没解析到可用节点"
                               "(只支持 vless/trojan/ss/hysteria2 链接、"
                               "base64 列表或 Clash YAML)")
    else:
        if any(re.match(r"^https?://", ln) for ln in lines):
            raise ValueError("订阅地址请单独粘贴一条,不要和节点链接混在一起")
        seen = set()
        for i, ln in enumerate(lines, 1):
            if ln in seen:
                continue
            seen.add(ln)
            try:
                parse_node_link(ln)
                links.append(ln)
            except ValueError:
                bad_lines.append(i)
        if not links:
            raise ValueError("没认出节点链接,请粘贴 vless:// / trojan:// / "
                             "ss:// / hysteria2:// 分享链接,或一条订阅地址")
    by_id = {p["id"]: p for p in store.get("profiles", [])}
    results = []
    for pid in ids:
        profile = by_id.get(pid)
        if not profile:
            results.append({"id": pid, "name": pid, "ok": False,
                            "live": False, "message": "环境不存在"})
            continue
        migrate_profile_nodes(profile)
        entry = _running.get(pid)
        running = bool(entry and entry["proc"].poll() is None)
        had_core = bool(running and entry.get("core_proc"))
        old_act = active_node(profile)
        old_link = old_act["link"] if old_act else ""
        snapshot = json.loads(json.dumps(profile))
        try:
            if is_sub:
                if mode == "replace":
                    profile["nodes"] = []
                    profile["active_node_id"] = ""
                    # 旧字段也要清,否则 migrate 会把旧 node_link 加回来
                    profile["node_link"] = ""
                    profile["node_name"] = ""
                    profile["node_protocol"] = ""
                profile["subscription_url"] = sub_url
                count, skipped = refresh_subscription(
                    store, profile, fetch_fn=lambda _u: sub_text)
                detail = f"订阅 {count} 个节点" + (
                    f",跳过 {skipped} 条" if skipped else "")
            else:
                entries = [_node_entry(ln) for ln in links]
                if mode == "replace":
                    profile["nodes"] = entries
                    profile["active_node_id"] = entries[0]["id"]
                    profile["subscription_url"] = ""
                    profile["subscription_updated_at"] = 0
                    detail = f"已替换为 {len(entries)} 个节点"
                else:
                    have = {n["link"] for n in profile["nodes"]}
                    added = [e for e in entries if e["link"] not in have]
                    profile["nodes"].extend(added)
                    if not active_node(profile):
                        profile["active_node_id"] = profile["nodes"][0]["id"]
                    detail = (f"追加 {len(added)} 个备用节点"
                              + (f",{len(entries) - len(added)} 个已存在跳过"
                                 if len(added) < len(entries) else ""))
                profile["proxy_mode"] = "node"
                _sync_node_fields(profile)
                save_store(store)
            act = active_node(profile)
            profile["last_switch"] = {
                "at": int(time.time()),
                "from_name": (old_act.get("name") or
                              old_act.get("protocol")) if old_act else "",
                "to_name": (act.get("name") or act.get("protocol")) if act else "",
                "reason": "一键设置节点"}
            if running and profile.get("auto_switch"):
                entry["auto_paused"] = True  # 手动设置后本次运行不自动切走
            save_store(store)
            live, note = False, ""
            if had_core and act and act["link"] != old_link:
                err = _restart_core_rollback(store, profile, entry, old_link)
                if err:
                    raise RuntimeError(f"节点已保存,但核心重启失败"
                                       f"(已回滚旧节点):{err}")
                live, note = True, ",运行中已生效,新连接走新节点"
            elif had_core:
                live, note = True, ",当前节点未变,运行中继续用"
            elif running:
                note = ",重启这个环境窗口后生效(当前窗口启动时没走节点)"
            else:
                note = ",下次启动生效"
            results.append({
                "id": pid, "name": profile.get("name", ""), "ok": True,
                "live": live,
                "message": detail + note,
                "node_count": len(profile["nodes"]),
                "active_name": (act.get("name") or
                                act.get("protocol")) if act else ""})
        except Exception as e:
            # 单个环境失败:恢复应用前配置,不影响其他环境
            profile.clear()
            profile.update(snapshot)
            try:
                save_store(store)
            except Exception:
                pass
            results.append({"id": pid, "name": profile.get("name", ""),
                            "ok": False, "live": False,
                            "message": str(e)[:200]})
    return {"mode": mode, "kind": "subscription" if is_sub else "links",
            "bad_lines": bad_lines, "results": results}


def run_due_subscription_refreshes(fetch_fn=None, now=None):
    """扫一遍到期环境逐个刷新,返回 [(环境名, 成功, 信息)]。失败静默记录。"""
    with _lock:
        store = load_store()
    results = []
    for profile in list(store["profiles"]):
        if not subscription_refresh_due(profile, now):
            continue
        try:
            count, _ = refresh_subscription_recorded(store, profile, fetch_fn)
            results.append((profile.get("name", ""), True, f"{count} 个节点"))
        except Exception as e:
            results.append((profile.get("name", ""), False, str(e)[:120]))
    return results


def watch_subscription_refresh(stop_event=None):
    """后台线程:每分钟扫到期订阅(间隔可经环境变量缩短,自检用)。"""
    interval = int(os.environ.get("XPB_SUB_CHECK_SEC") or 60)
    while True:
        if stop_event and stop_event.wait(interval):
            return
        if not stop_event:
            time.sleep(interval)
        try:
            run_due_subscription_refreshes()
        except Exception:
            pass


# ---------------------------------------------------------------- 窗口平铺/聚焦(v0.5.0)
# 窗口按进程归属匹配(browser 主进程 PID / user-data-dir 扫描),
# 标题标记 [环境名] 只作兜底(标记只注入普通网页,内部页没有)。
# Windows 用 Win32 API;Linux 有 wmctrl 时尽力;macOS 暂不支持(注明)。

def tile_rects(n, work):
    """n 个窗口在工作区 (x,y,w,h) 里的网格矩形列表(纯函数,方便自检)。"""
    if n <= 0:
        return []
    x, y, w, h = work
    cols = math.ceil(math.sqrt(n))
    rows = math.ceil(n / cols)
    rects = []
    for i in range(n):
        r, c = divmod(i, cols)
        # 最后一行不满时拉宽均分,别留大片空白
        in_row = cols if r < rows - 1 else n - cols * (rows - 1)
        cw = w // in_row
        ch = h // rows
        rects.append((x + c * cw, y + r * ch,
                      w - c * cw if c == in_row - 1 else cw,
                      h - r * ch if r == rows - 1 else ch))
    return rects


def _win_list_windows():
    """[{hwnd,title,pid,cls}] 可见顶层窗口;非 Windows 返回 []。

    pid 是窗口所属进程(Chrome 窗口属于 browser 主进程),cls 是窗口
    类名(Chrome/Edge 主窗口 Chrome_WidgetWin_1)。窗口匹配优先靠
    pid 归属,标题标记只作兜底——标记只注入普通网页,新标签页/
    chrome:// 内部页/没打开网页时标题里根本没有标记。
    """
    if not sys.platform.startswith("win"):
        return []
    user32 = ctypes.windll.user32
    out = []
    WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p,
                                     ctypes.c_void_p)

    def cb(hwnd, _):
        if user32.IsWindowVisible(hwnd):
            length = user32.GetWindowTextLengthW(hwnd)
            title = ""
            if length:
                buf = ctypes.create_unicode_buffer(length + 1)
                user32.GetWindowTextW(hwnd, buf, length + 1)
                title = buf.value
            pid = ctypes.c_ulong(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            cls_buf = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, cls_buf, 256)
            out.append({"hwnd": hwnd, "title": title,
                        "pid": int(pid.value), "cls": cls_buf.value})
        return True
    user32.EnumWindows(WNDENUMPROC(cb), 0)
    return out


def _win_work_area():
    class RECT(ctypes.Structure):
        _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long),
                    ("right", ctypes.c_long), ("bottom", ctypes.c_long)]
    rect = RECT()
    # SPI_GETWORKAREA=0x0030:桌面去掉任务栏的工作区
    if ctypes.windll.user32.SystemParametersInfoW(0x0030, 0,
                                                  ctypes.byref(rect), 0):
        return (rect.left, rect.top, rect.right - rect.left,
                rect.bottom - rect.top)
    return (0, 0, 1920, 1040)


def _win_process_tree_pids(root_pid):
    """root_pid 及其全部子孙进程 PID 集合(Toolhelp32 快照)。"""
    if not sys.platform.startswith("win") or not root_pid:
        return set()
    kernel32 = ctypes.windll.kernel32

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", ctypes.c_ulong),
                    ("cntUsage", ctypes.c_ulong),
                    ("th32ProcessID", ctypes.c_ulong),
                    ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
                    ("th32ModuleID", ctypes.c_ulong),
                    ("cntThreads", ctypes.c_ulong),
                    ("th32ParentProcessID", ctypes.c_ulong),
                    ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", ctypes.c_ulong),
                    ("szExeFile", ctypes.c_wchar * 260)]
    snap = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
    if snap in (0, -1):
        return {int(root_pid)}
    children = {}
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            children.setdefault(int(entry.th32ParentProcessID),
                                []).append(int(entry.th32ProcessID))
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    out, stack = set(), [int(root_pid)]
    while stack:
        pid = stack.pop()
        if pid not in out:
            out.add(pid)
            stack.extend(children.get(pid, []))
    return out


_scan_cache = {"at": 0.0, "map": {}}


def _scan_profile_main_pids():
    """扫系统进程,按命令行 --user-data-dir 认领各环境 browser 主进程。

    管理器重启/覆盖升级后 _running 是空的,旧窗口靠这一步认回来;
    只认主进程(命令行不带 --type=),子进程不算。结果缓存 3 秒,
    一次切换里多个环境共用一次扫描。
    """
    now = time.time()
    if now - _scan_cache["at"] < 3:
        return _scan_cache["map"]
    result = {}
    if sys.platform.startswith("win"):
        try:
            kwargs = {"stdout": subprocess.PIPE,
                      "stderr": subprocess.DEVNULL, "timeout": 8}
            kwargs["creationflags"] = getattr(subprocess,
                                              "CREATE_NO_WINDOW", 0)
            r = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                 "-Command",
                 "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'"
                 " OR Name='msedge.exe'\" | Select-Object ProcessId,"
                 "CommandLine | ConvertTo-Json -Compress"], **kwargs)
            procs = json.loads(r.stdout.decode("utf-8", "replace") or "[]")
            if isinstance(procs, dict):
                procs = [procs]
            root = _norm_win_path(PROFILES_ROOT)
            for proc in procs:
                cmd = _norm_win_path(proc.get("CommandLine"))
                if "--type=" in cmd:
                    continue
                m = re.search(r"--user-data-dir=\"?([^\" ]+)", cmd)
                if not m:
                    continue
                udd = m.group(1).rstrip("\\")
                if _path_under(udd, root) and udd != root:
                    profile_id = udd[len(root) + 1:].split("\\")[0]
                    try:
                        result.setdefault(profile_id, set()).add(
                            int(proc.get("ProcessId") or 0))
                    except (TypeError, ValueError):
                        pass
        except Exception:
            result = {}
    _scan_cache.update(at=now, map=result)
    return result


def _profile_browser_pids(profile):
    """环境 browser 主进程 PID 集合:启动记录的进程树 ∪ 按
    user-data-dir 扫描认领(覆盖管理器重启后旧窗口还在的情况)。"""
    pids = set()
    entry = _running.get(profile.get("id"))
    if entry and entry.get("proc") is not None:
        try:
            if entry["proc"].poll() is None:
                pids |= _win_process_tree_pids(entry["proc"].pid)
        except Exception:
            pass
    scanned = _scan_profile_main_pids()
    pids |= scanned.get(profile.get("id"), set())
    pids |= scanned.get(str(profile.get("id") or "").lower(), set())
    return {p for p in pids if p}


def _match_profile_windows(profile, windows, pids=None):
    """从窗口清单里挑属于该环境的窗口 hwnd 列表(Z 序,靠前在前)。

    优先进程归属:窗口 pid 在环境进程集合里且是浏览器主窗口类;
    一个都匹配不到时才用标题标记 [环境名] 兜底。纯函数便于自检:
    windows 是 [{hwnd,title,pid,cls}],pids 可显式传入打桩。
    """
    if pids is None:
        pids = _profile_browser_pids(profile)
    by_pid = [w["hwnd"] for w in windows
              if w.get("pid") in pids
              and w.get("cls") in ("Chrome_WidgetWin_1", "")]
    if by_pid:
        return by_pid
    marker = f"[{profile.get('name', '')}]"
    return [w["hwnd"] for w in windows if marker in (w.get("title") or "")]


def _find_profile_windows(profile, windows=None):
    """该环境全部窗口 hwnd(Windows)或窗口 id 列表(Linux wmctrl)。"""
    if sys.platform.startswith("win"):
        return _match_profile_windows(
            profile, windows if windows is not None else _win_list_windows())
    marker = f"[{profile.get('name', '')}]"
    if shutil.which("wmctrl"):
        try:
            out = subprocess.run(["wmctrl", "-l"], capture_output=True,
                                 text=True, timeout=3).stdout
            found = []
            for line in out.splitlines():
                parts = line.split(None, 3)
                if len(parts) == 4 and marker in parts[3]:
                    found.append(parts[0])
            return found
        except Exception:
            pass
    return []


def _find_profile_window(profile, windows=None):
    """该环境最靠前的窗口,没有返回 None。"""
    found = _find_profile_windows(profile, windows)
    return found[0] if found else None


def tile_windows(store):
    """一键平铺运行中的环境窗口。返回 {tiled:[名], missed:[名], message}。"""
    running = [p for p in store["profiles"] if is_running(p["id"])]
    if not running:
        return {"tiled": [], "missed": [], "message": "没有运行中的环境窗口"}
    if sys.platform == "darwin":
        raise RuntimeError("macOS 暂不支持窗口平铺,请手动拖放排列")
    windows = _win_list_windows() if sys.platform.startswith("win") else None
    found, missed = [], []
    for p in running:
        hwnd = _find_profile_window(p, windows)
        (found if hwnd else missed).append((p, hwnd) if hwnd else p)
    if not found:
        raise RuntimeError("没找到环境窗口(进程和标题标记都没匹配上,"
                           "确认环境窗口还开着再平铺)")
    if sys.platform.startswith("win"):
        user32 = ctypes.windll.user32
        rects = tile_rects(len(found), _win_work_area())
        for (p, hwnd), (x, y, w, h) in zip(found, rects):
            user32.ShowWindow(hwnd, 9)  # SW_RESTORE:最小化的先还原
            user32.MoveWindow(hwnd, x, y, w, h, True)
    elif shutil.which("wmctrl"):
        work = (0, 0, 1920, 1040)
        if shutil.which("xdotool"):
            try:
                geo = subprocess.run(["xdotool", "getdisplaygeometry"],
                                     capture_output=True, text=True,
                                     timeout=3).stdout.split()
                work = (0, 0, int(geo[0]), int(geo[1]) - 40)
            except Exception:
                pass
        rects = tile_rects(len(found), work)
        for (p, wid), (x, y, w, h) in zip(found, rects):
            subprocess.run(["wmctrl", "-i", "-r", wid, "-e",
                            f"0,{x},{y},{w},{h}"], timeout=3)
    else:
        raise RuntimeError("当前系统不支持窗口平铺(Linux 需装 wmctrl)")
    return {"tiled": [p["name"] for p, _ in found],
            "missed": [p["name"] for p in missed],
            "message": f"已平铺 {len(found)} 个窗口" +
                       (f",{len(missed)} 个没找到窗口" if missed else "")}


def _minimize_window(hwnd):
    """最小化一个环境窗口,返回是否真的最小化了(查 IsIconic,
    ShowWindow 返回值是之前的状态,不能当成功标志)。"""
    if sys.platform.startswith("win"):
        user32 = ctypes.windll.user32
        user32.ShowWindow(hwnd, 6)  # SW_MINIMIZE
        return bool(user32.IsIconic(hwnd))
    if shutil.which("wmctrl"):
        subprocess.run(["wmctrl", "-i", "-r", str(hwnd),
                        "-b", "add,hidden"], timeout=3)
        return True
    return False


def _win_force_foreground(hwnd):
    """把窗口真拉到前台,成功返回 True。

    后端进程不是前台进程,裸 SetForegroundWindow 会被系统拒绝
    (只闪任务栏)——先 AttachThreadInput 借前台线程的输入队列,
    再 SetForegroundWindow/BringWindowToTop;还不行用最小化→还原
    兜底。最后以 GetForegroundWindow 核对,不假报成功。
    """
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    if user32.IsIconic(hwnd):
        user32.ShowWindow(hwnd, 9)  # SW_RESTORE
    else:
        user32.ShowWindow(hwnd, 5)  # SW_SHOW
    fg = user32.GetForegroundWindow()
    if fg == hwnd:
        return True
    cur_tid = kernel32.GetCurrentThreadId()
    fg_tid = user32.GetWindowThreadProcessId(fg, None) if fg else 0
    attached = False
    try:
        if fg_tid and fg_tid != cur_tid:
            attached = bool(user32.AttachThreadInput(cur_tid, fg_tid, True))
        user32.BringWindowToTop(hwnd)
        user32.SetForegroundWindow(hwnd)
    finally:
        if attached:
            user32.AttachThreadInput(cur_tid, fg_tid, False)
    if user32.GetForegroundWindow() == hwnd:
        return True
    # 兜底:最小化再还原,系统会把还原的窗口给前台
    user32.ShowWindow(hwnd, 6)  # SW_MINIMIZE
    user32.ShowWindow(hwnd, 9)  # SW_RESTORE
    user32.SetForegroundWindow(hwnd)
    return user32.GetForegroundWindow() == hwnd


def focus_profile_window(profile, windows=None):
    """把环境窗口带到前台。成功返回 True,找不到/拉不动返回 False。"""
    hwnd = _find_profile_window(profile, windows)
    if not hwnd:
        return False
    if sys.platform.startswith("win"):
        return _win_force_foreground(hwnd)
    if shutil.which("wmctrl"):
        subprocess.run(["wmctrl", "-i", "-a", str(hwnd)], timeout=3)
        return True
    return False


def switch_profile_window(store, profile):
    """一键切换:目标环境窗口拉到前台,其他环境窗口全部最小化。

    窗口按进程归属匹配(标题标记兜底),管理器重启后旧窗口也能
    认回来——目标有旧窗口就直接切,不重复启动。未运行才启动,
    后台等窗口出现后再聚焦+最小化其他。结果如实回报:没找到
    窗口就明说没切过去,不假装成功。macOS 优雅降级只提示。
    返回 {focused, minimized:[名], missed:[名], launched, message}。
    """
    windows = _win_list_windows() if sys.platform.startswith("win") else None
    target_windows = _find_profile_windows(profile, windows)
    others = []
    for p in store["profiles"]:
        if p["id"] == profile["id"]:
            continue
        hwnds = _find_profile_windows(p, windows)
        if hwnds or is_running(p["id"]):
            others.append((p, hwnds))
    if not target_windows and not is_running(profile["id"]):
        launch_profile(store, profile)
        other_ids = [(p, [h for h in hwnds]) for p, hwnds in others]

        def _later():
            for _ in range(30):
                time.sleep(0.5)
                if focus_profile_window(profile):
                    break
            for p, _hwnds in other_ids:
                for hwnd in _find_profile_windows(p):
                    _minimize_window(hwnd)
            focus_profile_window(profile)
        threading.Thread(target=_later, daemon=True).start()
        return {"focused": False, "launched": True, "minimized": [],
                "missed": [],
                "message": f"已启动「{profile['name']}」,窗口出现后自动"
                           "切过去并最小化其他窗口"}
    minimized, missed = [], []
    for p, hwnds in others:
        if hwnds and all(_minimize_window(h) for h in hwnds):
            minimized.append(p["name"])
        elif hwnds:
            missed.append(p["name"])
        else:
            missed.append(p["name"])
    focused = focus_profile_window(profile, windows)
    if sys.platform == "darwin":
        msg = f"「{profile['name']}」已在运行(macOS 不支持窗口调度,请手动切换)"
    elif focused:
        msg = f"已切到「{profile['name']}」"
        if minimized:
            msg += f",最小化了 {len(minimized)} 个其他窗口"
        if missed:
            msg += f";{'、'.join(missed)} 的窗口没找到,没最小化"
    elif not target_windows:
        msg = (f"没找到「{profile['name']}」的窗口(进程和标题都没匹配上),"
               "没切过去;确认窗口还开着,或关掉环境重新启动再试")
    else:
        msg = f"找到「{profile['name']}」的窗口但没能拉到前台,请手动点一下任务栏"
    return {"focused": focused, "launched": False,
            "minimized": minimized, "missed": missed, "message": msg}


# ---------------------------------------------------------------- 快捷键(v0.5.0)
# 管理界面内 Ctrl+Alt+1~9 始终可用;Windows 另注册系统级热键
# (RegisterHotKey),浏览器在前台时也能按。热键冲突(被别的软件占)
# 注册失败静默跳过,不影响管理界面内快捷键。

def dedupe_hotkey(store, profile):
    """同一数字只绑一个环境:新绑的生效,旧的自动解绑。返回被解绑的环境名。"""
    hk = str(profile.get("hotkey", "") or "")
    cleared = []
    if hk:
        for other in store["profiles"]:
            if other["id"] != profile["id"] and str(other.get("hotkey", "")) == hk:
                other["hotkey"] = ""
                cleared.append(other.get("name", ""))
    return cleared


def hotkey_action(profile_id):
    """快捷键动作:未运行则启动,运行中则聚焦窗口。返回提示文字。"""
    with _lock:
        store = load_store()
    profile = next((p for p in store["profiles"] if p["id"] == profile_id), None)
    if not profile:
        return "环境不存在"
    if is_running(profile_id):
        return (f"已切到「{profile['name']}」" if focus_profile_window(profile)
                else f"「{profile['name']}」已在运行")
    launch_profile(store, profile)
    return f"已启动「{profile['name']}」"


def watch_global_hotkeys(stop_event=None):
    """Windows 系统级热键线程:每 5 秒对齐注册表(改绑/解绑自动跟随),
    消息循环里收到 WM_HOTKEY 就执行对应环境动作。非 Windows 直接返回。"""
    if not sys.platform.startswith("win"):
        return
    user32 = ctypes.windll.user32
    MOD_CONTROL, MOD_ALT, MOD_NOREPEAT = 0x0002, 0x0001, 0x4000
    WM_HOTKEY = 0x0312

    class MSG(ctypes.Structure):
        _fields_ = [("hwnd", ctypes.c_void_p), ("message", ctypes.c_uint),
                    ("wParam", ctypes.c_size_t), ("lParam", ctypes.c_ssize_t),
                    ("time", ctypes.c_ulong),
                    ("pt_x", ctypes.c_long), ("pt_y", ctypes.c_long)]
    registered = {}  # hotkey_id -> (digit, profile_id)
    signature = None
    last_sync = 0.0
    msg = MSG()
    while not (stop_event and stop_event.is_set()):
        try:
            if time.time() - last_sync > 5:
                last_sync = time.time()
                with _lock:
                    store = load_store()
                wanted = {p["hotkey"]: p["id"] for p in store["profiles"]
                          if str(p.get("hotkey", "")) in "123456789"
                          and p.get("hotkey")}
                sig = tuple(sorted(wanted.items()))
                if sig != signature:
                    signature = sig
                    for hid in list(registered):
                        user32.UnregisterHotKey(None, hid)
                    registered = {}
                    for digit, pid in wanted.items():
                        hid = int(digit)
                        # VK 数字键码 = ASCII '1'..'9'
                        if user32.RegisterHotKey(
                                None, hid,
                                MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                                ord(digit)):
                            registered[hid] = (digit, pid)
            if user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
                if msg.message == WM_HOTKEY and msg.wParam in registered:
                    pid = registered[msg.wParam][1]
                    threading.Thread(target=lambda: _hotkey_quiet(pid),
                                     daemon=True).start()
            else:
                time.sleep(0.05)
        except Exception:
            time.sleep(1)


def _hotkey_quiet(profile_id):
    try:
        hotkey_action(profile_id)
    except Exception:
        pass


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
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ValueError("请求格式不对,请刷新页面重试")
        if n < 0 or n > 64 * 1024 * 1024:
            raise ValueError("请求内容太大,请刷新页面重试")
        if not n:
            return {}
        try:
            data = json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            raise ValueError("请求内容损坏,请刷新页面重试")
        if not isinstance(data, dict):
            raise ValueError("请求格式不对,请刷新页面重试")
        return data

    def _handle_safely(self, fn):
        """所有接口统一兜底:任何异常都回 JSON 中文错误,绝不断连接。
        以前 PUT 只接 ValueError、GET/DELETE 不接,保存时写文件
        失败(OSError)等异常直接把连接掐了,界面只显示英文
        Failed to fetch(v0.6.7 修)。"""
        try:
            fn()
        except (ValueError, RuntimeError) as e:
            self._send_json_safe({"error": str(e) or "操作失败,请重试"}, 400)
        except (BrokenPipeError, ConnectionResetError):
            pass  # 浏览器先断开了,没人可回
        except Exception:
            traceback.print_exc()
            self._send_json_safe(
                {"error": "后台出错了,请刷新页面重试;还不行点右上角"
                          "「退出」彻底关掉工具再重新打开"}, 500)

    def _send_json_safe(self, obj, code=200):
        try:
            self._send_json(obj, code)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def do_GET(self):
        self._handle_safely(self._do_GET)

    def _do_GET(self):
        path = urlparse(self.path).path
        if not self._guard(api=path.startswith("/api/")):
            return
        if path == "/" or path == "/index.html":
            body = (INDEX_HTML.replace("__XPB_TOKEN__", API_TOKEN)
                    .replace("__XPB_VERSION__", VERSION).encode("utf-8"))
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/profiles":
            with _lock:
                store = load_store()
                changed = False
                for p in store["profiles"]:
                    entry = _running.get(p["id"])
                    if entry and is_running(p["id"]):
                        changed = sync_entry_traffic(p, entry) or changed
                if changed:
                    save_store(store)
            profiles = [public_profile(p, running=is_running(p["id"]), store=store)
                        for p in store["profiles"]]
            core_type, core_path = detect_core(store)
            self._send_json({"profiles": profiles,
                             "browser_path": store.get("browser_path", ""),
                             "browser_label": browser_label(
                                 resolve_browser(store)),
                             "core_path": store.get("core_path", ""),
                             "core": {"found": bool(core_path), "type": core_type,
                                      "path": core_path},
                             "route_mode": route_mode_of(store),
                             "group_order": sanitize_group_order(
                                 store.get("group_order") or []),
                             "first_open_ip_check":
                                 ip_check_settings(store)[0],
                             "ip_check_url": store.get(
                                 "ip_check_url", DEFAULT_IP_CHECK_URL),
                             "ip_check_url2": migrate_ip_check_url2(
                                 store.get("ip_check_url2",
                                           DEFAULT_IP_CHECK_URL2)),
                             "default_search_engine":
                                 search_engine_of(store),
                             "custom_direct_domains":
                                 store.get("custom_direct_domains") or [],
                             "custom_proxy_domains":
                                 store.get("custom_proxy_domains") or [],
                             "rulesets": rulesets_status(),
                             "ruleset_updating": _ruleset_updating,
                             "ruleset_last": _ruleset_last,
                             "vault": vault_status(),
                             "detected": [{"name": n, "path": p} for n, p in detect_browsers()]})
        elif path == "/api/login-summary":
            self._send_json({"rows": login_summary()})
        elif path == "/api/notes":
            with _lock:
                store = load_store()
            notes = store.get("notes")
            self._send_json({"ok": True,
                             "notes": notes if isinstance(notes, str) else "",
                             "style": sanitize_notes_style(
                                 store.get("notes_style"))})
        elif path == "/api/core/download":
            self._send_json(dict(_core_download))
        elif path == "/api/backup/export":
            with _lock:
                store = load_store()
            tmp_name, skipped = export_backup(store)
            try:
                size = os.path.getsize(tmp_name)
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header(
                    "Content-Disposition",
                    f'attachment; filename="xiaojia-profile-backup-'
                    f'{time.strftime("%Y%m%d-%H%M%S")}.zip"')
                self.send_header("Content-Length", str(size))
                self.send_header("X-XPB-Skipped", str(skipped))
                self.end_headers()
                with open(tmp_name, "rb") as fh:
                    shutil.copyfileobj(fh, self.wfile)
            finally:
                os.unlink(tmp_name)
        elif path == "/api/password-pool/progress":
            self._send_json({"ok": True, **pw_distribute_progress()})
        elif path == "/api/health":
            self._send_json({"ok": True, "app": APP_NAME, "version": VERSION})
        else:
            self._send_json({"error": "not found"}, 404)

    def _import_backup(self):
        import tempfile
        n = int(self.headers.get("Content-Length") or 0)
        if not n or n > 4 * 1024 ** 3:
            return self._send_json({"error": "备份文件大小不正常"}, 400)
        fd, tmp_name = tempfile.mkstemp(prefix="xpb-import-", suffix=".zip")
        try:
            remaining = n
            with os.fdopen(fd, "wb") as fh:
                while remaining > 0:
                    chunk = self.rfile.read(min(1024 * 1024, remaining))
                    if not chunk:
                        break
                    fh.write(chunk)
                    remaining -= len(chunk)
            with _lock:
                store = load_store()
                count = import_backup(store, tmp_name)
            self._send_json({"ok": True, "imported": count})
        except (ValueError, zipfile.BadZipFile) as e:
            self._send_json({"error": str(e) or "备份包损坏"}, 400)
        finally:
            os.unlink(tmp_name)

    def do_POST(self):
        self._handle_safely(self._do_POST)

    def _do_POST(self):
        if not self._guard(api=True):
            return
        path = urlparse(self.path).path
        if path == "/api/backup/import":
            return self._import_backup()
        if path == "/api/shutdown":
            # 先回话再关:关所有环境+核心+后端,进程退出不占文件
            self._send_json({"ok": True, "message": "正在彻底退出"})
            threading.Timer(0.3, shutdown_all).start()
            return
        body = self._read_json()
        try:
            if path == "/api/profiles":
                with _lock:
                    store = load_store()
                    p = sanitize_profile(body)
                    assign_color(store, p)
                    store["profiles"].append(p)
                    cleared = dedupe_hotkey(store, p)
                    save_store(store)
                (PROFILES_ROOT / p["id"]).mkdir(parents=True, exist_ok=True)
                self._send_json({"ok": True, "profile": public_profile(p),
                                 "hotkey_cleared": cleared})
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
            elif path == "/api/password-pool/distribute":
                # 公用密码池:CSV 只进内存+临时文件,分发完覆写删除,
                # 不落盘不回显(见 distribute_password_pool)
                with _lock:
                    store = load_store()
                result = distribute_password_pool(
                    store, body.get("csv_text", ""),
                    body.get("profile_ids"), body.get("sites"))
                self._send_json({"ok": True, **result})
            elif path.startswith("/api/password-vault/"):
                # 加密密码池:主密码+动态码双重解锁,密码明文只进内存
                action = path.rsplit("/", 1)[-1]
                if action == "totp-secret":
                    self._send_json({"ok": True, **vault_new_totp_secret()})
                elif action == "create":
                    self._send_json({"ok": True, "vault": create_vault(
                        body.get("csv_text", ""),
                        body.get("master_password", ""),
                        body.get("totp_secret", ""), body.get("code", ""),
                        body.get("sites"))})
                elif action == "distribute":
                    with _lock:
                        store = load_store()
                    result = distribute_from_vault(
                        store, body.get("master_password", ""),
                        body.get("code", ""), body.get("profile_ids"),
                        with_sites=body.get("with_sites", True))
                    self._send_json({"ok": True, **result})
                elif action == "update":
                    self._send_json({"ok": True, "vault": update_vault(
                        body.get("csv_text", ""),
                        body.get("master_password", ""),
                        body.get("code", ""), body.get("sites"))})
                elif action == "change-master":
                    self._send_json({"ok": True, "vault": change_vault_master(
                        body.get("master_password", ""),
                        body.get("code", ""),
                        body.get("new_master_password", ""))})
                elif action == "rebind-totp":
                    self._send_json({"ok": True, "vault": rebind_vault_totp(
                        body.get("master_password", ""),
                        body.get("code", ""),
                        body.get("totp_secret", ""),
                        body.get("new_code", ""))})
                elif action == "clear":
                    self._send_json({"ok": True, "vault": clear_vault(
                        body.get("master_password", ""),
                        body.get("code", ""))})
                else:
                    return self._send_json({"error": "not found"}, 404)
            elif path == "/api/nodes/bulk-apply":
                # 一键设置所有环境节点:链接/订阅批量应用,结果不回显密钥
                with _lock:
                    store = load_store()
                result = apply_bulk_nodes(
                    store, body.get("profile_ids"), body.get("mode"),
                    body.get("text", ""))
                self._send_json({"ok": True, **result})
            elif path == "/api/profiles/order":
                order = sanitize_profile_order(body.get("order"))
                with _lock:
                    store = load_store()
                    by_id = {p["id"]: p for p in store["profiles"]}
                    ranked = [by_id[pid] for pid in order if pid in by_id]
                    rest = [p for p in store["profiles"]
                            if p["id"] not in set(order)]
                    store["profiles"] = ranked + rest
                    save_store(store)
                self._send_json({"ok": True,
                                 "order": [p["id"]
                                           for p in store["profiles"]]})
            elif path == "/api/groups/order":
                with _lock:
                    store = load_store()
                    store["group_order"] = sanitize_group_order(
                        body.get("order"))
                    save_store(store)
                self._send_json({"ok": True,
                                 "group_order": store["group_order"]})
            elif path == "/api/notes":
                # 内容和字体设置可分开存:只传 style 时不动笔记正文
                if "notes" in body:
                    notes = body.get("notes")
                    if not isinstance(notes, str):
                        raise ValueError("记事本内容格式不对")
                    if len(notes) > 200000:
                        raise ValueError("记事本内容太长了(上限 20 万字)")
                else:
                    notes = None
                with _lock:
                    store = load_store()
                    if notes is not None:
                        store["notes"] = notes
                    if "style" in body:
                        store["notes_style"] = sanitize_notes_style(
                            body.get("style"))
                    save_store(store)
                self._send_json({"ok": True,
                                 "style": sanitize_notes_style(
                                     store.get("notes_style"))})
            elif path == "/api/groups/action":
                action = str(body.get("action", ""))
                if action not in ("launch", "stop"):
                    raise ValueError("action 只能是 launch 或 stop")
                with _lock:
                    store = load_store()
                results = group_action(store, str(body.get("group", "")), action)
                self._send_json({"ok": True, "results": results})
            elif path == "/api/windows/tile":
                with _lock:
                    store = load_store()
                self._send_json({"ok": True, **tile_windows(store)})
            elif path == "/api/cache/info-all":
                with _lock:
                    store = load_store()
                self._send_json(cache_info_all(store))
            elif path == "/api/cache/clear-all":
                with _lock:
                    store = load_store()
                self._send_json(clear_all_cache(store))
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
            elif path == "/api/settings/install-shortcut":
                created = install_shortcut()
                self._send_json({"ok": True, "created": created,
                                 "message": "已加到开始菜单和桌面,打开开始菜单搜「小葭」就能启动"})
            elif path == "/api/rulesets/update":
                result = download_rulesets()
                restarted = {"restarted": 0, "errors": []}
                if result["ok"]:
                    with _lock:
                        store = load_store()
                    restarted = restart_running_cores(store)
                self._send_json({"ok": result["ok"], **result, **restarted})
            elif path == "/api/settings":
                route_changed = False
                with _lock:
                    store = load_store()
                    if "browser_path" in body:
                        bp = str(body.get("browser_path", "")).strip()
                        store["browser_path"] = resolve_shortcut(bp) if bp else ""
                    if "core_path" in body:
                        store["core_path"] = str(body.get("core_path", "")).strip()
                    if "route_mode" in body:
                        rm = str(body.get("route_mode", "")).strip().lower()
                        if rm not in ROUTE_MODES:
                            raise ValueError("分流模式不对")
                        route_changed = route_changed or rm != route_mode_of(store)
                        store["route_mode"] = rm
                    if "custom_direct_domains" in body:
                        vals = sanitize_domains(
                            body.get("custom_direct_domains"), "自定义直连域名")
                        route_changed = route_changed or \
                            vals != (store.get("custom_direct_domains") or [])
                        store["custom_direct_domains"] = vals
                    if "custom_proxy_domains" in body:
                        vals = sanitize_domains(
                            body.get("custom_proxy_domains"), "自定义走节点域名")
                        route_changed = route_changed or \
                            vals != (store.get("custom_proxy_domains") or [])
                        store["custom_proxy_domains"] = vals
                    if "first_open_ip_check" in body:
                        store["first_open_ip_check"] = bool(
                            body.get("first_open_ip_check"))
                    if "ip_check_url" in body:
                        store["ip_check_url"] = sanitize_ip_check_url(
                            body.get("ip_check_url"), allow_empty=True)
                    if "ip_check_url2" in body:
                        store["ip_check_url2"] = sanitize_ip_check_url(
                            body.get("ip_check_url2"), allow_empty=True)
                    if "default_search_engine" in body:
                        se = str(body.get(
                            "default_search_engine", "")).strip().lower()
                        if se not in SEARCH_ENGINES:
                            raise ValueError("默认搜索引擎不对")
                        store["default_search_engine"] = se
                    save_store(store)
                restarted = {"restarted": 0, "errors": []}
                if route_changed:
                    # 运行中环境同端口重启核心,新分流立即生效不用关窗口
                    restarted = restart_running_cores(store)
                    maybe_update_rulesets_async(store)
                self._send_json({"ok": True, "route_changed": route_changed,
                                 **restarted})
            else:
                m = re.match(r"^/api/profiles/([\w-]+)/(launch|stop|switch-node|test-node|clone|refresh-subscription|focus|switch|open-site|check-ip|open-password-import|import-password-sites|cache-info|clear-cache)$", path)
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
                elif action == "open-site":
                    launched, message = open_site(
                        store, profile, str(body.get("site_id", "")),
                        str(body.get("url", "")))
                    self._send_json({"ok": True, "launched": launched,
                                     "message": message})
                elif action == "check-ip":
                    launched, message = open_ip_check(store, profile)
                    self._send_json({"ok": True, "launched": launched,
                                     "message": message})
                elif action == "open-password-import":
                    launched, message = open_password_import(store, profile)
                    self._send_json({"ok": True, "launched": launched,
                                     "message": message})
                elif action == "import-password-sites":
                    # 只收 url/account;前端已丢弃密码列,这里再兜底只取两字段
                    rows = body.get("sites")
                    if not isinstance(rows, list):
                        raise ValueError("sites 要是列表")
                    with _lock:
                        added, skipped = merge_password_sites(profile, rows)
                        save_store(store)
                    self._send_json({"ok": True, "added": added,
                                     "skipped": skipped,
                                     "profile": public_profile(
                                         profile, running=is_running(pid))})
                elif action == "switch":
                    self._send_json({"ok": True,
                                     **switch_profile_window(store, profile)})
                elif action == "focus":
                    self._send_json({"ok": True,
                                     "focused": focus_profile_window(profile)})
                elif action == "switch-node":
                    live, message = switch_node(
                        store, profile, str(body.get("node_id", "")))
                    self._send_json({"ok": True, "live": live, "message": message,
                                     "profile": public_profile(
                                         profile, running=is_running(pid))})
                elif action == "test-node":
                    result = test_node(store, profile,
                                       str(body.get("node_id", "")))
                    self._send_json({"ok": True, "result": result,
                                     "profile": public_profile(
                                         profile, running=is_running(pid))})
                elif action == "refresh-subscription":
                    # 可顺带传新订阅地址(先保存再刷新);地址含 token 不回显
                    new_url = str(body.get("subscription_url", "")).strip()
                    if new_url:
                        if not re.match(r"^https?://", new_url):
                            raise ValueError("订阅地址要以 http:// 或 https:// 开头")
                        with _lock:
                            profile["subscription_url"] = new_url
                            save_store(store)
                    count, skipped = refresh_subscription_recorded(store, profile)
                    self._send_json({"ok": True, "count": count,
                                     "skipped": skipped,
                                     "profile": public_profile(
                                         profile, running=is_running(pid))})
                elif action == "clone":
                    with _lock:
                        new = clone_profile(
                            store, profile,
                            copy_data=bool(body.get("copy_data")))
                    self._send_json({"ok": True,
                                     "profile": public_profile(new)})
                elif action == "cache-info":
                    usage = profile_disk_usage(profile)
                    self._send_json({"ok": True, "running": is_running(pid),
                                     **usage})
                elif action == "clear-cache":
                    result = clear_profile_cache(store, profile)
                    self._send_json({**result,
                                     "profile": public_profile(
                                         profile, running=is_running(pid),
                                         store=store)})
                else:
                    self._send_json({"ok": True, "stopped": stop_profile(pid)})
        except (RuntimeError, ValueError) as e:
            self._send_json({"error": str(e)}, 400)

    def do_PUT(self):
        self._handle_safely(self._do_PUT)

    def _do_PUT(self):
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
                        old_route = route_mode_of(store, p)
                        store["profiles"][i] = sanitize_profile(body, existing=p)
                        cleared = dedupe_hotkey(store, store["profiles"][i])
                        save_store(store)
                        updated = store["profiles"][i]
                        restarted = {"restarted": 0, "errors": []}
                        if route_mode_of(store, updated) != old_route:
                            restarted = restart_running_cores(
                                store, {updated["id"]})
                            maybe_update_rulesets_async(store)
                        return self._send_json(
                            {"ok": True, "hotkey_cleared": cleared,
                             **restarted,
                             "profile": public_profile(
                                 updated, running=is_running(updated["id"]),
                                 store=store)})
        except ValueError as e:
            return self._send_json({"error": str(e)}, 400)
        self._send_json({"error": "环境不存在"}, 404)

    def do_DELETE(self):
        self._handle_safely(self._do_DELETE)

    def _do_DELETE(self):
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
<title>小葭多账号隔离浏览器 v__XPB_VERSION__</title>
<style>
:root{--blue:#2563eb;--deep:#1d4ed8;--purple:#6c5ce7;--ink:#14142b;--muted:#6b7280;--line:#e5e7eb}
*{box-sizing:border-box;margin:0}body{font-family:"Microsoft YaHei","PingFang SC",system-ui,sans-serif;color:var(--ink);background:#f5f7ff;min-height:100vh}
.hero{background:linear-gradient(120deg,var(--blue),var(--purple));color:#fff;padding:44px 24px 64px;position:relative;overflow:hidden}
.hero::after{content:"";position:absolute;inset:0;background:radial-gradient(600px 300px at 85% -50px,rgba(255,255,255,.25),transparent),radial-gradient(500px 260px at 5% 120%,rgba(255,255,255,.18),transparent)}
.hero div{max-width:1080px;margin:auto;position:relative;z-index:1}
.hero h1{font-size:32px;letter-spacing:1px}.hero p{opacity:.9;margin-top:10px;font-size:15px}
.wrap{max-width:1320px;margin:-36px auto 60px;padding:0 24px;position:relative;z-index:2}
.layout{display:flex;gap:16px;align-items:flex-start;margin-top:16px}
.side{flex:none;width:238px;position:sticky;top:16px;background:rgba(255,255,255,.9);backdrop-filter:blur(12px);border:1px solid var(--line);border-radius:18px;padding:12px;box-shadow:0 12px 32px rgba(37,99,235,.10)}
.side h3{font-size:13px;color:var(--muted);margin:2px 6px 8px;letter-spacing:1px}
.sideitem{display:flex;align-items:center;gap:5px;width:100%;text-align:left;background:none;padding:9px 8px;border-radius:11px;font-size:14px;color:var(--ink)}
.sideitem:hover{background:#eef2ff}.sideitem.cur{background:linear-gradient(120deg,var(--blue),var(--purple));color:#fff;font-weight:600}
.sideitem .gname{flex:1;min-width:0;white-space:normal;overflow-wrap:anywhere;line-height:1.35}
.sideitem .cnt{font-size:12px;opacity:.75;flex:none}.sideitem .run{width:8px;height:8px;border-radius:50%;background:#22c55e;flex:none}
.sideitem[draggable=true]{cursor:grab}.sideitem.dragging{opacity:.45}.sideitem.dragover{outline:2px dashed var(--blue);outline-offset:-2px}
.sideitem .mv{flex:none;font-size:10px;line-height:1;padding:3px 1px;border-radius:5px;opacity:.55}
.sideitem .mv:hover{opacity:1;background:rgba(127,127,127,.22)}
.side .sorttip{font-size:11px;color:var(--muted);margin:8px 6px 0;line-height:1.5}
.maincol{flex:1;min-width:0}.maincol .grid{margin-top:0}.maincol .grouphead:first-child{margin-top:2px}
.foldbtn{padding:7px 12px!important}
@media (max-width:860px){.layout{flex-direction:column}.side{width:100%;position:static;display:flex;flex-wrap:wrap;gap:6px}.side h3{width:100%}.sideitem{width:auto}}
.bar{background:rgba(255,255,255,.85);backdrop-filter:blur(12px);border:1px solid var(--line);border-radius:20px;padding:14px 18px;display:flex;gap:10px;align-items:center;box-shadow:0 12px 32px rgba(37,99,235,.12);flex-wrap:wrap}
.bar .grow{flex:1}.bar button{white-space:nowrap;padding:9px 15px}
#browserInfo{max-width:340px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.search{padding:9px 14px;border:1.5px solid var(--line);border-radius:12px;font:inherit;min-width:190px}.search:focus{outline:none;border-color:var(--blue);box-shadow:0 0 0 4px rgba(37,99,235,.13)}
.copybtn{padding:2px 10px;border-radius:999px;background:#eef2ff;color:var(--deep);font-size:12px;margin-left:6px;white-space:nowrap;flex:none}.hint{color:var(--muted);font-size:13px;line-height:1.6}
button{border:0;cursor:pointer;font:inherit;border-radius:12px;padding:10px 18px;transition:.18s}
button:disabled{opacity:.55;cursor:not-allowed;transform:none!important}
button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:2px solid var(--blue);outline-offset:2px}
*{scrollbar-width:thin;scrollbar-color:#c7d2fe transparent}
::-webkit-scrollbar{width:8px;height:8px}::-webkit-scrollbar-thumb{background:#c7d2fe;border-radius:99px}::-webkit-scrollbar-track{background:transparent}
.btn{background:linear-gradient(120deg,var(--blue),var(--purple));color:#fff;font-weight:600;box-shadow:0 6px 16px rgba(37,99,235,.35)}
.btn:hover{transform:translateY(-1px);box-shadow:0 10px 22px rgba(37,99,235,.4)}
.btn-ghost{background:#fff;border:1px solid var(--line);color:var(--ink)}
.btn-ghost:hover{border-color:var(--blue);color:var(--blue)}
.btn-exit{background:#fff;border:1px solid #fecaca;color:#dc2626;font-weight:600}
.btn-exit:hover{background:#fef2f2;border-color:#dc2626}
.btn-exit-top{position:absolute;top:18px;right:22px;z-index:3;background:rgba(255,255,255,.16);border:1.5px solid rgba(255,255,255,.75);color:#fff;font-weight:700;font-size:15px;padding:10px 26px;border-radius:999px;backdrop-filter:blur(6px)}
.btn-exit-top:hover{background:#dc2626;border-color:#dc2626}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(320px,100%),1fr));gap:14px;margin-top:16px}
.card{background:#fff;border:1px solid var(--line);border-radius:16px;padding:14px 16px 12px;box-shadow:0 4px 16px rgba(20,20,43,.05);transition:.18s;position:relative}
.card::before{content:"";position:absolute;top:0;left:0;right:0;height:5px;background:var(--c,var(--blue))}
.card:hover{transform:translateY(-3px);box-shadow:0 14px 30px rgba(37,99,235,.15)}
.card.dragging{opacity:.45}.card.dragover{outline:2px dashed var(--blue);outline-offset:-2px}
.card .draghandle{flex:none;cursor:grab;color:#94a3b8;font-size:14px;line-height:1;padding:3px 1px;user-select:none}
.card .draghandle:hover{color:var(--blue)}
.card .mv{flex:none;font-size:10px;line-height:1;padding:3px 1px;border-radius:5px;opacity:.55;cursor:pointer;user-select:none}
.card .mv:hover{opacity:1;background:rgba(127,127,127,.22)}
.swatches{display:flex;gap:10px;margin-top:8px;flex-wrap:wrap}
.swatches label{margin:0;cursor:pointer}
.swatches input{position:absolute;opacity:0;width:0}
.swatches .sw{display:block;width:30px;height:30px;border-radius:50%;border:3px solid transparent;transition:.15s}
.swatches label:has(input:checked) .sw{border-color:#fff;box-shadow:0 0 0 2.5px var(--ink);transform:scale(1.12)}
.card h3{font-size:16px;display:flex;align-items:center;gap:8px;min-width:0}
.card h3 .pname{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.avatar{width:30px;height:30px;border-radius:9px;background:linear-gradient(120deg,#dbeafe,#ede9fe);display:grid;place-items:center;color:var(--blue);flex:none}
.meta{color:var(--muted);font-size:12.5px;margin-top:7px;line-height:1.6;overflow-wrap:anywhere}
.meta .tag{margin-bottom:4px}
.sites{margin-top:7px;max-height:132px;overflow-y:auto;display:flex;flex-direction:column;gap:3px}
.importtoggle{align-self:flex-start;background:none;border:0;padding:2px 4px;font-size:12px;color:var(--muted);cursor:pointer}
.importtoggle:hover{color:var(--blue);text-decoration:underline}
.srctag{flex:none;font-size:11px;color:var(--muted);background:#f1f5f9;border-radius:6px;padding:2px 7px;align-self:center}
.siterow-form .srcbtn{flex:none;padding:6px 10px;background:#fff;border:1px solid var(--line);color:var(--muted);border-radius:10px;font-size:12.5px;white-space:nowrap}
.siterow{display:flex;align-items:center;gap:6px;font-size:13px;line-height:1.35;background:#f8faff;border:1px solid #e8edff;border-radius:8px;padding:3px 8px}
.siterow .site{color:var(--deep);font-weight:600;cursor:pointer;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:46%}
.siterow .site:hover{text-decoration:underline}
.siterow .acct{color:var(--ink);flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.siterow .acct.none{color:var(--muted);font-size:12px}
.morewrap{position:relative}
.moremenu{position:absolute;right:0;bottom:calc(100% + 6px);background:#fff;border:1px solid var(--line);border-radius:12px;box-shadow:0 14px 34px rgba(20,20,43,.18);padding:6px;z-index:20;min-width:150px;display:none}
.moremenu.open{display:block}
.moremenu button{display:block;width:100%;text-align:left;background:none;padding:8px 12px;border-radius:8px;font-size:14px;white-space:nowrap}
.moremenu button:hover{background:#eef2ff}
.moremenu button.danger{color:#dc2626}
.siterow-form{display:flex;gap:8px;margin-top:8px}.siterow-form input{flex:1;min-width:0}
#siteRows{max-height:240px;overflow-y:auto;padding-right:2px}
.siterow-form .del{flex:none;padding:6px 12px;background:#fff;border:1px solid var(--line);color:#dc2626;border-radius:10px}
.tag{display:inline-block;padding:2px 10px;border-radius:999px;background:#eef2ff;color:var(--deep);font-size:12px;margin-right:6px}
.dot{width:9px;height:9px;border-radius:50%;background:#cbd5e1;display:inline-block;flex:none}
.dot.on{background:#22c55e;box-shadow:0 0 0 4px rgba(34,197,94,.18)}
.actions{display:flex;gap:8px;margin-top:10px;flex-wrap:nowrap}
.actions button{padding:7px 14px;border-radius:10px;white-space:nowrap;font-size:14px;line-height:1.2}
.actions .btn{flex:1}
.grouphead{display:flex;align-items:center;gap:10px;margin:26px 0 4px;flex-wrap:wrap}
.grouphead h2{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:60%}
.grouphead button{white-space:nowrap}
.grouphead h2{font-size:19px}.grouphead .hint{flex:1}
.grouphead button{padding:7px 14px}
.nodesel{width:100%;margin-top:9px;padding:7px 10px;border:1.5px solid var(--line);border-radius:12px;font:inherit;background:#f8faff;color:var(--ink)}
.nodesel:focus{outline:none;border-color:var(--blue)}
.nodelist{margin-top:8px;display:flex;flex-direction:column;gap:8px;max-height:230px;overflow-y:auto;padding-right:2px}
.noderow{display:flex;align-items:center;gap:10px;padding:10px 12px;border:1.5px solid var(--line);border-radius:12px;font-size:14px}
.noderow.cur{border-color:var(--blue);background:#eef2ff}
.noderow input{width:auto}.noderow .grow{flex:1;overflow-wrap:anywhere;min-width:0}
.noderow button{flex:none}
.noderow button{padding:5px 12px;border-radius:9px;background:#fff;border:1px solid var(--line);color:#dc2626}
.noderow button:hover{border-color:#dc2626}
.empty{text-align:center;color:var(--muted);padding:70px 0;background:#fff;border:1px dashed var(--line);border-radius:20px;margin-top:20px}
dialog{border:0;border-radius:20px;padding:0;margin:auto;width:min(560px,94vw);max-height:92dvh;box-shadow:0 24px 60px rgba(20,20,43,.3);overflow:hidden}
dialog[open]{display:flex;flex-direction:column}
dialog.wide{width:min(800px,94vw)}
dialog.mid{width:min(640px,94vw)}
dialog::backdrop{background:rgba(20,20,43,.45);backdrop-filter:blur(2px)}
.form{padding:0 28px 24px;overflow-y:auto;overscroll-behavior:contain}
.dlg-head{position:sticky;top:0;z-index:3;background:#fff;padding:20px 0 10px;cursor:move;user-select:none;touch-action:none;border-bottom:1px solid #eef1f8}
.dlg-head h2{font-size:20px;margin-bottom:4px;padding-right:40px}
.dlg-x{position:absolute;top:16px;right:0;width:34px;height:34px;padding:0;border-radius:50%;background:#f1f5f9;color:var(--muted);font-size:17px;line-height:1}
.dlg-x:hover{background:#fee2e2;color:#dc2626}
.form label{display:block;font-size:13px;color:var(--muted);margin:14px 0 6px}
.form input,.form textarea,.form select{width:100%;padding:10px 13px;border:1.5px solid var(--line);border-radius:12px;font:inherit;background:#fff;color:var(--ink)}
.form select:focus{outline:none;border-color:var(--blue);box-shadow:0 0 0 4px rgba(37,99,235,.15)}
.sect{font-size:14px;font-weight:700;margin:22px 0 2px;padding-top:16px;border-top:1px solid #eef1f8;color:var(--ink)}
.sect:first-of-type{border-top:0;padding-top:4px}
.checkrow{display:flex!important;align-items:center;gap:8px;font-size:14px!important;color:var(--ink)!important;cursor:pointer}
.checkrow input{width:auto!important;flex:none}
.inline-row{display:flex;gap:8px}.inline-row input{flex:1;min-width:0}.inline-row button{flex:none;white-space:nowrap}
.form textarea{resize:vertical;min-height:76px;word-break:break-all}
#notesText,#notesTextView{line-height:1.7;font-size:15px}
#notesText{min-height:46dvh}
.notesStatus{font-size:12.5px;color:var(--muted)}
.notes-tools{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:10px 0}
.notes-tools .tlabel{font-size:13px;color:var(--muted)}
.notes-tools select{width:auto!important;padding:6px 10px!important;border-radius:10px!important}
.notes-tools input[type=color]{width:38px!important;height:34px;padding:2px!important;border-radius:10px!important;cursor:pointer}
.swatch-dot{width:24px;height:24px;border-radius:50%;border:2px solid #fff;box-shadow:0 0 0 1.5px var(--line);padding:0;cursor:pointer;flex:none}
.swatch-dot:hover{box-shadow:0 0 0 2px var(--blue)}
#notesView{background:#fff;border:1px solid var(--line);border-radius:20px;padding:20px 24px 24px;margin-top:14px}
#notesView h2{font-size:20px}
#notesTextView{width:100%;min-height:62dvh;padding:14px 16px;border:1.5px solid var(--line);border-radius:14px;font:inherit;resize:vertical;word-break:break-all;background:#fff}
#notesTextView:focus{outline:none;border-color:var(--blue);box-shadow:0 0 0 4px rgba(37,99,235,.15)}
.viewtabs{display:flex;gap:6px}
.viewtabs button{padding:8px 16px;border-radius:999px;background:#fff;border:1.5px solid var(--line);color:var(--muted);font-size:14px;white-space:nowrap}
.viewtabs button.on{background:var(--blue);border-color:var(--blue);color:#fff;font-weight:700}
.form input:focus,.form textarea:focus{outline:none;border-color:var(--blue);box-shadow:0 0 0 4px rgba(37,99,235,.15)}
.modes{display:flex;gap:8px;margin-top:6px}
.modes label{flex:1;margin:0;padding:10px;border:1.5px solid var(--line);border-radius:12px;text-align:center;cursor:pointer;font-size:14px;color:var(--ink)}
.modes input{width:auto;margin-right:6px}
.modes label:has(input:checked){border-color:var(--blue);background:#eef2ff;color:var(--deep);font-weight:600}
.form .row{display:grid;grid-template-columns:1fr 1fr;gap:0 14px}
.form .foot{display:flex;gap:10px;margin-top:24px;position:sticky;bottom:-24px;background:#fff;padding:14px 0 2px;border-top:1px solid #eef1f8;z-index:3}
.form .foot .btn{flex:1}.form .foot button{padding:11px 20px}
#toast{position:fixed;bottom:28px;left:50%;transform:translateX(-50%) translateY(80px);background:var(--ink);color:#fff;padding:12px 22px;border-radius:999px;transition:.25s;z-index:9999;font-size:14px;max-width:92vw;text-align:center;box-shadow:0 12px 30px rgba(20,20,43,.35);pointer-events:none}
#toast.show{transform:translateX(-50%)}
footer{text-align:center;color:var(--muted);font-size:13px;padding:0 24px 40px;line-height:2}
@media (max-width:680px){
.hero{padding:30px 18px 52px}.hero h1{font-size:24px}.wrap{padding:0 12px}
.bar{padding:12px}.bar .grow{display:none}#browserInfo{max-width:100%;flex:1 1 100%}
.search{flex:1 1 100%;min-width:0}.bar button{flex:1 1 auto}
.form{padding:0 18px 18px}.form .row{grid-template-columns:1fr}
.form .foot{bottom:-18px}.modes label{padding:9px 4px;font-size:13px}
.actions button{padding:7px 10px;font-size:13.5px}
.siterow-form{flex-wrap:wrap}.siterow-form input{flex:1 1 42%}
}
.sumtab{width:100%;border-collapse:collapse;font-size:13.5px}.sumtab th,.sumtab td{text-align:left;padding:7px 10px;border-bottom:1px solid #e5e7eb;vertical-align:top}.chip{display:inline-block;background:#eef2ff;color:#3730a3;border-radius:999px;padding:1px 9px;margin:1px 0;font-size:12.5px}

/* v0.7.0-beta 管理台视觉升级(试用版);beta2 窗口调度改进程匹配 */
body{background:linear-gradient(180deg,#eef2ff 0,#f5f7ff 320px,#f8faff 100%)}
.hero{padding:34px 24px 58px}
.hero h1{font-size:30px;display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.verchip{font-size:13px;background:rgba(255,255,255,.22);border:1px solid rgba(255,255,255,.55);padding:3px 12px;border-radius:999px;font-weight:600;letter-spacing:.5px}
.hero .stats{display:flex;gap:12px;margin:20px 0 0;flex-wrap:wrap;max-width:640px}
.stat{flex:1;background:rgba(255,255,255,.16);border:1px solid rgba(255,255,255,.35);backdrop-filter:blur(8px);border-radius:16px;padding:10px 18px;min-width:118px}
.stat b{font-size:24px;display:block;line-height:1.15}
.stat span{font-size:12.5px;opacity:.92}
.bar{border-radius:22px;padding:16px 20px}
.search{flex:1 1 260px;max-width:420px;padding:11px 16px 11px 38px;border-radius:999px;background:#fff url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='16' height='16' viewBox='0 0 24 24' fill='none' stroke='%236b7280' stroke-width='2.4' stroke-linecap='round'%3E%3Ccircle cx='11' cy='11' r='7'/%3E%3Cpath d='m20 20-3.5-3.5'/%3E%3C/svg%3E") no-repeat 14px center;font-size:15px}
.side{width:252px;border-radius:20px;padding:14px}
.side h3{margin-top:14px}.side h3:first-child{margin-top:2px}
.sideitem{padding:10px 10px;border-radius:12px}
.quickitem{display:flex;align-items:center;gap:8px;width:100%;text-align:left;background:#f0fdf4;border:1px solid #bbf7d0;padding:9px 10px;border-radius:12px;font-size:14px;color:var(--ink);margin-bottom:6px}
.quickitem:hover{background:#dcfce7;border-color:#22c55e}
.quickitem .gname{flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.quickitem .sw{font-size:12px;color:#15803d;font-weight:700;flex:none}
.card{border-radius:20px;padding:18px 18px 14px;overflow:hidden}
.card::before{height:6px;border-radius:20px 20px 0 0}
.card.running{border-color:#86efac;box-shadow:0 10px 28px rgba(34,197,94,.16)}
.card.running:hover{box-shadow:0 16px 36px rgba(34,197,94,.22)}
.avatar{width:38px;height:38px;border-radius:12px;font-weight:800;font-size:16px}
.card h3{font-size:17px}
.statuspill{flex:none;font-size:12px;font-weight:700;padding:3px 11px;border-radius:999px;background:#f1f5f9;color:#64748b}
.statuspill.on{background:#dcfce7;color:#15803d}
.statuspill.on::before{content:"";display:inline-block;width:7px;height:7px;border-radius:50%;background:#22c55e;margin-right:6px;box-shadow:0 0 0 3px rgba(34,197,94,.25);vertical-align:1px}
.actions .btn-switch{background:linear-gradient(120deg,#16a34a,#22c55e);color:#fff;font-weight:700;flex:1;box-shadow:0 6px 16px rgba(34,197,94,.35)}
.actions .btn-switch:hover{transform:translateY(-1px)}
.grouphead h2{font-size:20px}
.grouphead{margin:30px 0 6px}
.focusmode{display:flex;align-items:center;gap:7px;font-size:13.5px;color:var(--ink);cursor:pointer;background:#eef2ff;border:1px solid #c7d2fe;padding:8px 14px;border-radius:999px;white-space:nowrap}
.focusmode input{accent-color:var(--blue);width:16px;height:16px;cursor:pointer}

/* v0.7.0-beta2 账号看板可视化:统计条+域名区块+状态点+点行切换 */
.board-stats{display:flex;gap:10px;margin:12px 0 4px;flex-wrap:wrap}
.board-stat{flex:1;min-width:104px;background:#f5f7ff;border:1px solid #e0e7ff;border-radius:14px;padding:8px 14px}
.board-stat b{font-size:20px;display:block;line-height:1.2;color:var(--deep)}
.board-stat span{font-size:12px;color:var(--muted)}
.board-stat.warn{background:#fff7ed;border-color:#fed7aa}
.board-stat.warn b{color:#c2410c}
.board-sec{border:1px solid #e5e7eb;border-radius:14px;margin:10px 0;overflow:hidden;background:#fff}
.board-sec-head{display:flex;align-items:center;gap:8px;background:#f8faff;padding:8px 12px;border-bottom:1px solid #eef1f8}
.board-sec-head .dom{font-weight:700;font-size:14px;color:var(--deep)}
.board-sec-head .cnt{font-size:12px;color:var(--muted)}
.board-sec-head .dupbadge{margin-left:auto}
.dupbadge{font-size:12px;font-weight:700;color:#b91c1c;background:#fef2f2;border:1px solid #fecaca;padding:1px 9px;border-radius:999px;white-space:nowrap}
.acct-line{display:flex;align-items:center;gap:8px;padding:6px 12px;font-size:13.5px;border-bottom:1px solid #f3f4f6;cursor:pointer}
.acct-line:last-child{border-bottom:none}
.acct-line:hover{background:#eef2ff}
.acct-line .dot{width:8px;height:8px;border-radius:50%;background:#cbd5e1;flex:none}
.acct-line .dot.on{background:#22c55e;box-shadow:0 0 0 3px rgba(34,197,94,.22)}
.acct-line .acct{font-weight:600;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.acct-line.dup{background:#fffafa}
.acct-line.dup .acct{color:#b91c1c}
.acct-line .env{color:var(--muted);font-size:12.5px;white-space:nowrap}
.acct-line .go{margin-left:auto;font-size:12px;color:#15803d;font-weight:700;opacity:0;white-space:nowrap}
.acct-line:hover .go{opacity:1}
.board-env-head{display:flex;align-items:center;gap:8px;background:#f8faff;padding:8px 12px;border-bottom:1px solid #eef1f8;cursor:pointer}
.board-env-head:hover{background:#eef2ff}
.board-env-head .envname{font-weight:700;font-size:14px}
.board-cookie{padding:6px 12px;font-size:12.5px;color:var(--muted);border-top:1px dashed #eef1f8}
</style></head><body>
<header class="hero"><button class="btn-exit-top" onclick="shutdownApp()" title="彻底退出:关所有环境窗口、节点核心和管理器">退出</button><div><h1>小葭多账号隔离浏览器 <span class="verchip">v__XPB_VERSION__ · 新版试用</span></h1>
<p>每个环境一个独立 Chrome 配置目录,账号互不串味 · 数据只在本机 · 密码池主密码+动态码加密 · 不联网上报</p>
<div class="stats">
<div class="stat"><b id="statTotal">–</b><span>环境总数</span></div>
<div class="stat"><b id="statRunning">–</b><span>运行中</span></div>
<div class="stat"><b id="statGroups">–</b><span>分组</span></div>
<div class="stat"><b id="statAccounts">–</b><span>已记账号</span></div>
</div></div></header>
<main class="wrap">
<div class="bar"><span class="hint" id="browserInfo">正在探测浏览器…</span><span class="grow"></span>
<input class="search" id="searchBox" placeholder="搜索环境(名称/分组/账号/备注)" oninput="renderProfiles()">
<label class="focusmode" title="开:启动/切换账号时,其他环境窗口自动最小化,桌面只留当前窗口"><input type="checkbox" id="focusMode" onchange="setFocusMode(this.checked)">专注模式</label>
<button class="btn-ghost" onclick="showLoginSummary(this)">账号看板</button>
<button class="btn-ghost" onclick="tileWindows(this)">窗口平铺</button>
<button class="btn-ghost" onclick="openSettings()">设置</button>
<button class="btn-ghost" onclick="dlgImport.showModal()">批量导入节点</button>
<button class="btn-ghost" onclick="openBulkNodes()">一键设置节点</button>
<button class="btn-ghost" onclick="exportBackup()">导出备份</button>
<button class="btn-ghost" onclick="document.getElementById('importFile').click()">导入备份</button>
<button class="btn-ghost" onclick="clearAllCache(this)">清理全部缓存</button>
<button class="btn-ghost" onclick="openPwPool()">公用密码池</button>
<span class="viewtabs"><button id="tabEnv" class="on" onclick="showEnvView()">环境</button><button id="tabNotes" onclick="showNotesView()">📝 记事本</button></span>
<input type="file" id="importFile" accept=".zip" style="display:none" onchange="importBackup(this)">
<button class="btn" onclick="openForm()">＋ 新建环境</button>
</div>
<div class="layout" id="envLayout"><aside class="side" id="sidebar"></aside><div class="maincol"><div id="groups"></div></div></div>
<section id="notesView" style="display:none">
<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap"><h2>📝 记事本</h2><span class="hint">随手记,自动保存到本机 data 目录,重启不丢</span><span style="flex:1"></span>
<button type="button" class="btn-ghost" onclick="openNotes()">弹窗打开(可拖动)</button>
<button type="button" class="btn-ghost" onclick="showEnvView()">← 回环境列表</button></div>
<div class="notes-tools"><span class="tlabel">字号</span>
<select class="notesSizeSel" onchange="setNotesSize(this.value)">
<option value="13">小 13</option><option value="15">中 15</option><option value="17">大 17</option><option value="20">特大 20</option><option value="24">超大 24</option></select>
<span class="tlabel">颜色</span>
<button type="button" class="swatch-dot" style="background:#1c2430" title="墨黑" onclick="setNotesColor('#1c2430')"></button>
<button type="button" class="swatch-dot" style="background:#2563eb" title="蓝色" onclick="setNotesColor('#2563eb')"></button>
<button type="button" class="swatch-dot" style="background:#dc2626" title="红色" onclick="setNotesColor('#dc2626')"></button>
<button type="button" class="swatch-dot" style="background:#16a34a" title="绿色" onclick="setNotesColor('#16a34a')"></button>
<button type="button" class="swatch-dot" style="background:#9333ea" title="紫色" onclick="setNotesColor('#9333ea')"></button>
<button type="button" class="swatch-dot" style="background:#d97706" title="橙色" onclick="setNotesColor('#d97706')"></button>
<input type="color" class="notesColorInput" value="#1c2430" title="自选颜色" oninput="setNotesColor(this.value)">
<span class="notesStatus"></span></div>
<textarea id="notesTextView" placeholder="在这里记点什么…" oninput="notesChanged('view')"></textarea>
</section>
<div class="empty" id="empty" style="display:none">还没有环境,点「新建环境」创建第一个吧</div>
</main>
<footer>IP 隔离靠自备代理或节点(每环境各绑各的) · 同内核共享 TLS 指纹,防关联效果有限,重要账号请谨慎<br>本地运行 127.0.0.1 · 配置、节点链接与登录态都在本机 data/ 目录,不联网上报<br>小葭多账号隔离浏览器 v__XPB_VERSION__ · 升级覆盖前先点工具栏「退出」(或双击 stop_windows.bat),关页面不算退出</footer>

<dialog id="dlg" class="wide"><form class="form" method="dialog" onsubmit="return saveProfile(event)">
<div class="dlg-head"><h2 id="formTitle">新建环境</h2><p class="hint">名称必填,其余按需填 · 拖标题栏可移动弹窗,双击回居中</p><button type="button" class="dlg-x" title="关闭" onclick="dlg.close()">✕</button></div>
<div class="sect">基本</div>
<input type="hidden" id="f_id">
<div class="row"><div><label>环境名称 *</label><input id="f_name" required placeholder="如:Hark 账号 01"></div>
<div><label>分组(可空,同组可一键全开全关)</label>
<input id="f_group" list="groupList" placeholder="如:Hark 账号组"><datalist id="groupList"></datalist></div></div>
<div class="sect">网站 + 账号</div>
<label>一个网站一行,对应账号备注;只记账号,不存密码——密码靠浏览器自带保存</label>
<div id="siteRows"></div>
<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px">
<button type="button" class="btn-ghost" style="padding:7px 14px" onclick="addSiteRow()">＋ 添加网站</button>
<button type="button" class="btn-ghost" style="padding:7px 14px" onclick="foldRestSites()" title="除第一个外,其余行都标成导入行,卡片上折叠不显示">一键收起其余行</button>
<button type="button" class="btn-ghost" style="padding:7px 14px;color:#dc2626" onclick="clearImportedSites()">清空导入行</button>
</div>
<p class="hint">手动添加的行卡片上常显;密码导入生成的行标「导入」,卡片默认折叠成「导入账号 N 个」。第一个手动网站是启动时默认打开的;卡片上点网站名可打开,点复制可复制账号。</p>
<div class="row"><div><label>快捷键(启动/聚焦;界面内可用,Windows 系统级也可用)</label>
<select id="f_hotkey">
<option value="">不绑</option>
<option value="1">Ctrl+Alt+1</option><option value="2">Ctrl+Alt+2</option>
<option value="3">Ctrl+Alt+3</option><option value="4">Ctrl+Alt+4</option>
<option value="5">Ctrl+Alt+5</option><option value="6">Ctrl+Alt+6</option>
<option value="7">Ctrl+Alt+7</option><option value="8">Ctrl+Alt+8</option>
<option value="9">Ctrl+Alt+9</option></select></div>
<div><label>标记颜色(卡片色条 + 标题圆点 + 页面色条同色)</label>
<div class="swatches" id="f_colors"></div></div></div>
<div class="sect">出口</div>
<label>出口方式</label>
<div class="modes">
<label><input type="radio" name="proxy_mode" value="none" onchange="toggleMode()">直连</label>
<label><input type="radio" name="proxy_mode" value="manual" onchange="toggleMode()">手填代理</label>
<label><input type="radio" name="proxy_mode" value="node" onchange="toggleMode()">节点链接</label>
</div>
<label>分流模式(节点模式时生效;全局在「设置」里统一改)</label>
<select id="f_route_mode">
<option value="">跟随全局设置</option>
<option value="global">全部走节点</option>
<option value="bypass_cn">国内直连 · 国外走节点</option>
<option value="direct">全部直连</option></select>
<div id="box_proxy"><label>代理(HTTP / SOCKS5)</label><input id="f_proxy" placeholder="如:socks5://127.0.0.1:1080 或 http://127.0.0.1:7890"></div>
<div id="box_node"><label>订阅地址(可选,填了可一键拉全部节点;含 token 不回显,留空=不改)</label>
<div class="inline-row"><input id="f_subscription_url" placeholder="粘贴订阅链接 https://…">
<button type="button" class="btn-ghost" id="btnRefreshSub" onclick="refreshSubForm()">刷新订阅</button></div>
<p class="hint" id="subHint"></p>
<label class="checkrow"><input type="checkbox" id="f_clear_subscription">清除已保存的订阅地址(已拉的节点保留)</label>
<label>订阅定时自动刷新(后台自动拉,失败不打扰,卡片显示上次结果)</label>
<select id="f_subscription_auto_hours">
<option value="0">关(只手动刷新)</option><option value="6">每 6 小时</option>
<option value="12">每 12 小时</option><option value="24">每 24 小时</option></select>
<label>已保存的节点(点选为当前使用,可存多个备用;订阅节点刷新时整表更新,手动添加的保留)</label>
<div class="nodelist" id="nodeList"></div>
<label>添加节点链接(vless / trojan / ss / hysteria2,一行一个可粘多条)</label>
<textarea id="f_node_link" placeholder="粘贴 vless://… 之类的分享链接,一行一个;启动时自动起本地核心转换"></textarea>
<p class="hint" id="nodeHint"></p>
<label class="checkrow"><input type="checkbox" id="f_auto_switch">自动切换:启动时选可用节点,运行中当前节点失效自动切下一个</label>
<label>自动检查间隔(分钟,1-120)</label>
<input id="f_auto_interval_min" type="number" min="1" max="120" value="5" style="max-width:160px">
<p class="hint">手动切换后本次运行暂停自动切换,重启环境后恢复。</p></div>
<div class="sect">高级(可空)</div>
<label class="checkrow"><input type="checkbox" id="f_fingerprint" checked>指纹伪装(Canvas/WebGL/Audio/屏幕等微扰,每环境固定种子,同环境每次一致)</label>
<div class="row"><div><label>语言</label><input id="f_lang" placeholder="如:en-US / zh-CN"></div>
<div><label>时区</label><input id="f_timezone" placeholder="如:America/New_York"></div></div>
<div id="f_vault_row" style="display:none"><label class="checkrow"><input type="checkbox" id="f_vault_import">保存后从加密密码池导入全部密码(要输主密码+动态码)</label></div>
<div class="row"><div><label>User-Agent(空=默认)</label><input id="f_user_agent" placeholder="留空用浏览器默认 UA"></div>
<div><label>备注</label><input id="f_note" placeholder="给自己看的备注"></div></div>
<div class="foot"><button type="button" class="btn-ghost" onclick="dlg.close()">取消</button>
<button class="btn">保存</button></div></form></dialog>

<dialog id="dlgSettings" class="mid"><form class="form" method="dialog" onsubmit="return saveSettings(event)">
<div class="dlg-head"><h2>设置</h2><p class="hint" id="detectedInfo"></p><button type="button" class="dlg-x" title="关闭" onclick="dlgSettings.close()">✕</button></div>
<label>浏览器(留空=自动探测,推荐 Chrome)</label>
<div class="inline-row"><input id="s_browser_path" placeholder="点右边「选择…」选 Chrome/Edge 的 exe 或桌面快捷方式">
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
<div class="sect">分流(像 Throne 一样统一设置,所有节点环境共用)</div>
<label>全局路由模式</label>
<div class="modes">
<label><input type="radio" name="s_route_mode" value="global">全部走节点</label>
<label><input type="radio" name="s_route_mode" value="bypass_cn">国内直连 · 国外走节点</label>
<label><input type="radio" name="s_route_mode" value="direct">全部直连</label>
</div>
<p class="hint">国内直连用 sing-box 官方 geosite-cn/geoip-cn 规则集判断(包内带离线版,开启后自动联网更新,失败用缓存)。每个环境也能在编辑里单独覆盖。切换后运行中的环境自动重启核心生效,不用关窗口。</p>
<p class="hint" id="rulesetInfo"></p>
<button type="button" class="btn-ghost" id="btnRuleset" onclick="updateRulesets()">立即更新分流规则集</button>
<label>自定义直连域名(一行一个,优先级高于默认规则)</label>
<textarea id="s_custom_direct" placeholder="如:example.cn&#10;mycompany.com"></textarea>
<label>自定义走节点域名(一行一个,优先级最高)</label>
<textarea id="s_custom_proxy" placeholder="如:google.com&#10;youtube.com"></textarea>
<div class="sect">启动验 IP</div>
<label class="checkrow"><input type="checkbox" id="s_first_open_ip_check" checked>所有环境每次启动只开 IP 检测页(先核对出口 IP,不打开起始网址/Hark 等要用的网页,确认后再手动开)</label>
<label>IP 检测页地址 1</label>
<input id="s_ip_check_url" placeholder="https://ip.sb">
<label>IP 检测页地址 2</label>
<input id="s_ip_check_url2" placeholder="https://ipinfo.io/json">
<p class="hint">每次启动两个检测页两个标签页都打开,互相印证出口 IP;某个地址留空则只开另一个。新旧环境都一样。手动点开某个网站、密码导入页不拦截;卡片「验IP」随时手动验,运行中在窗口新开两个标签。</p>
<div class="sect">默认搜索引擎</div>
<label>地址栏搜索用哪个(所有环境统一)</label>
<select id="s_search_engine">
<option value="bing">Bing</option>
<option value="google">Google</option>
<option value="none">不干预(浏览器默认)</option>
</select>
<p class="hint">保存后,每个环境下次启动时自动生效;正在运行的环境不用关,下次打开就是新的。</p>
<div class="sect">快捷方式</div>
<button type="button" class="btn-ghost" onclick="installShortcut()">加到开始菜单和桌面</button>
<p class="hint">点一下把「小葭多账号隔离浏览器」加到开始菜单和桌面,以后不用打开文件夹点 start。也可以双击包里的 install_shortcut.bat。</p>
<div class="foot"><button type="button" class="btn-ghost" onclick="dlgSettings.close()">取消</button>
<button class="btn">保存</button></div></form></dialog>

<dialog id="dlgImport" class="mid"><form class="form" method="dialog" onsubmit="return importLinks(event)">
<div class="dlg-head"><h2>批量导入节点</h2><p class="hint">一行一个分享链接(vless / trojan / ss / hysteria2),链接备注名当环境名</p><button type="button" class="dlg-x" title="关闭" onclick="dlgImport.close()">✕</button></div>
<label>节点链接(可多行)</label><textarea id="i_links" style="min-height:140px" placeholder="vless://…#美国节点&#10;trojan://…#日本节点"></textarea>
<label>起始网址(可选,全部环境共用)</label><input id="i_start_url" placeholder="如:hark.com">
<div class="foot"><button type="button" class="btn-ghost" onclick="dlgImport.close()">取消</button>
<button class="btn">导入</button></div></form></dialog>
<dialog id="dlgBulkNodes" class="mid"><form class="form" method="dialog">
<div class="dlg-head"><h2>一键设置节点</h2><p class="hint">把同一批节点/订阅一次应用到多个环境</p><button type="button" class="dlg-x" title="关闭" onclick="closeBulkNodes()">✕</button></div>
<label>节点链接或订阅地址</label>
<textarea id="bn_text" style="min-height:110px" placeholder="粘贴 vless://… 分享链接(可多行,每行一个)&#10;或粘贴一条订阅地址 https://…(自动拉全部节点)"></textarea>
<p class="hint">粘一条 https:// 开头的是订阅地址,会拉取全部节点;粘节点链接可多行。链接含密钥,只存本机,应用完输入框自动清空。</p>
<label>应用方式</label>
<div class="modes">
<label><input type="radio" name="bn_mode" value="replace" checked>替换现有节点</label>
<label><input type="radio" name="bn_mode" value="append">追加为备用节点</label>
</div>
<p class="hint">替换:勾选环境的旧节点清掉,换成这批(订阅则只留订阅节点,旧订阅地址换成新的);追加:现有节点和当前使用不变,这批作备用(订阅保留手动节点)。运行中的环境应用后立即生效,不用关窗口。</p>
<label>应用到这些环境(默认全选,可按分组勾)</label>
<div class="nodelist" id="bnEnvs"></div>
<div id="bnResults"></div>
<div class="foot"><button type="button" class="btn-ghost" onclick="closeBulkNodes()">关闭</button>
<button type="button" class="btn" id="btnBulkNodes" onclick="bulkNodesApply(this)">一键应用</button></div></form></dialog>
<dialog id="dlgPw" class="mid"><form class="form" method="dialog">
<div class="dlg-head"><h2>导入 Chrome 密码</h2><p class="hint" id="pwEnvName"></p><button type="button" class="dlg-x" title="关闭" onclick="dlgPw.close()">✕</button></div>
<p class="hint" style="line-height:1.9">
<b>第 1 步 · 导出:</b>在日常 Chrome 打开「设置 → 自动填充和密码 → Google 密码管理器 → 设置」,点「导出密码」,保存成 CSV 文件(会要求输开机密码)。<br>
<b>第 2 步 · 导入:</b>点下面按钮打开这个环境的密码管理器设置页,在页面里点「导入密码」,选刚导出的 CSV 文件。<br>
<b>第 3 步 · 删文件:</b>导入完<b style="color:#dc2626">立刻删除导出的 CSV</b>——它是明文,谁拿到谁就有全部密码,回收站里也清掉。</p>
<p class="hint">本工具不读取、不存储你的密码:导入全程在 Chrome 里完成。Edge 环境同理,在打开的页面里找导入入口。</p>
<button type="button" class="btn" onclick="openPwPage()">打开这个环境的密码导入页</button>
<div class="sect">可选:顺便生成网站+账号备注</div>
<p class="hint">选同一个 CSV,工具只取网站和账号两列生成卡片备注行,<b>密码列在页面里就丢弃,不发送、不保存</b>。IP/随机串等垃圾行会自动过滤,导入行卡片默认折叠。</p>
<button type="button" class="btn-ghost" onclick="document.getElementById('pwCsvFile').click()">选择 CSV 生成备注</button>
<input type="file" id="pwCsvFile" accept=".csv,text/csv" style="display:none" onchange="pwCsvSites(this)">
<div class="foot"><button type="button" class="btn-ghost" onclick="dlgPw.close()">关闭</button></div></form></dialog>
<dialog id="dlgPwPool" class="mid"><form class="form" method="dialog">
<div class="dlg-head"><h2>公用密码池</h2><p class="hint">加密保存一份,主密码+动态码双重解锁分发;也可一次性分发不保存</p><button type="button" class="dlg-x" title="关闭" onclick="closePwPool()">✕</button></div>
<div class="sect">加密密码池(主密码 + 2FAS 动态码)</div>
<div id="vaultBox"></div>
<div class="sect">一次性分发(不保存)</div>
<p class="hint" style="line-height:1.9">
<b>第 1 步 · 导出:</b>在日常 Chrome「设置 → 自动填充和密码 → Google 密码管理器 → 设置」点「导出密码」,保存 CSV(会要求输开机密码)。<br>
<b>第 2 步 · 选文件:</b>点下面选刚导出的 CSV,勾选要分发的环境,点「开始分发」。工具逐个打开环境自动导入,导入完自动关窗口再开下一个(原本开着的环境不关);个别环境没自动走通会保留窗口,自己点「导入密码」选源 CSV 即可。<br>
<b>第 3 步 · 删文件:</b>分发完<b style="color:#dc2626">立刻删除源 CSV</b>——明文,谁拿到谁就有全部密码,回收站也清掉。</p>
<p class="hint">安全:CSV 只在本页面内存里读,分发时经本机接口写一份临时文件喂给 Chrome,分发完立即覆写删除;不存进配置、不回显。Edge 环境退半自动(开页自己选文件)。</p>
<button type="button" class="btn-ghost" onclick="document.getElementById('pwPoolFile').click()">选择导出的 CSV</button>
<input type="file" id="pwPoolFile" accept=".csv,text/csv" style="display:none" onchange="pwPoolPick(this)">
<p class="hint" id="pwPoolInfo">还没选文件</p>
<label>分发到这些环境(默认全选)</label>
<div class="nodelist" id="pwPoolEnvs"></div>
<label class="checkrow"><input type="checkbox" id="pwPoolSites" checked>顺便给每个环境生成网站+账号备注行(只取网站和账号,不含密码)</label>
<div id="pwPoolResults"></div>
<div class="foot"><button type="button" class="btn-ghost" onclick="closePwPool()">关闭</button>
<button type="button" class="btn" id="btnPwPoolGo" onclick="pwPoolDistribute(this)" disabled>开始分发</button></div></form></dialog>
<dialog id="dlgVaultUnlock" class="mid"><form class="form" method="dialog">
<div class="dlg-head"><h2>解锁密码池导入</h2><p class="hint" id="vaultUnlockHint"></p><button type="button" class="dlg-x" title="关闭" onclick="dlgVaultUnlock.close()">✕</button></div>
<label>主密码</label><input type="password" id="vu_master" autocomplete="current-password">
<label>2FAS 动态码(6 位)</label><input id="vu_code" inputmode="numeric" maxlength="6" placeholder="打开 2FAS 看当前码">
<label class="checkrow"><input type="checkbox" id="vu_sites" checked>顺便生成网站+账号备注行</label>
<p class="hint">主密码和动态码都对才解锁;同一个动态码只能用一次,输错多次会锁定 60 秒。解锁一次后逐个环境打开导入、导入完自动关窗口再开下一个,不用每个环境再输码。</p>
<div id="vuProgress"></div>
<div class="foot"><button type="button" class="btn-ghost" onclick="dlgVaultUnlock.close()">取消</button>
<button type="button" class="btn" id="btnVaultUnlock" onclick="vaultUnlockGo(this)">解锁并导入</button></div></form></dialog>
<dialog id="dlgNotes" class="mid"><form class="form" method="dialog">
<div class="dlg-head"><h2>📝 记事本</h2><p class="hint">随手记,自动保存到本机 data 目录,重启不丢 · 拖标题栏可移动弹窗</p><button type="button" class="dlg-x" title="关闭" onclick="closeNotes()">✕</button></div>
<label>笔记</label>
<div class="notes-tools"><span class="tlabel">字号</span>
<select class="notesSizeSel" onchange="setNotesSize(this.value)">
<option value="13">小 13</option><option value="15">中 15</option><option value="17">大 17</option><option value="20">特大 20</option><option value="24">超大 24</option></select>
<span class="tlabel">颜色</span>
<button type="button" class="swatch-dot" style="background:#1c2430" title="墨黑" onclick="setNotesColor('#1c2430')"></button>
<button type="button" class="swatch-dot" style="background:#2563eb" title="蓝色" onclick="setNotesColor('#2563eb')"></button>
<button type="button" class="swatch-dot" style="background:#dc2626" title="红色" onclick="setNotesColor('#dc2626')"></button>
<button type="button" class="swatch-dot" style="background:#16a34a" title="绿色" onclick="setNotesColor('#16a34a')"></button>
<button type="button" class="swatch-dot" style="background:#9333ea" title="紫色" onclick="setNotesColor('#9333ea')"></button>
<button type="button" class="swatch-dot" style="background:#d97706" title="橙色" onclick="setNotesColor('#d97706')"></button>
<input type="color" class="notesColorInput" value="#1c2430" title="自选颜色" oninput="setNotesColor(this.value)">
<span class="notesStatus"></span></div>
<textarea id="notesText" placeholder="在这里记点什么…" oninput="notesChanged('dlg')"></textarea>
<div class="foot"><span class="notesStatus" style="align-self:center"></span><span style="flex:1"></span>
<button type="button" class="btn-ghost" onclick="closeNotes()">关闭</button></div></form></dialog>
<div id="toast"></div>
<script>
const $=id=>document.getElementById(id);let profiles=[],lastGroups=[],testingIds=new Set(),loadBusy=false;
let expandedImportIds=new Set();
let curGroup=null,collapsedGroups=new Set(JSON.parse(localStorage.getItem('xpbCollapsed')||'[]'));
let groupOrder=[],dragGroupIdx=null;
function sortGroups(names){
  const known=groupOrder.filter(g=>names.includes(g));
  const rest=names.filter(g=>!known.includes(g));
  // 已排序的在前;新分组(不在顺序表里)按出现顺序排最后,未分组默认最后
  return known.concat(rest.filter(g=>g)).concat(rest.includes('')?['']:[]);
}
async function saveGroupOrder(){
  try{await api('/api/groups/order',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({order:groupOrder})})}catch(e){toast(e.message)}}
let notesTimer=null,notesDirty=false,notesSaving=false,notesLoaded=false;
let notesStyle={size:15,color:'#1c2430'};
function notesAreas(){return [$('notesText'),$('notesTextView')].filter(Boolean)}
function setNotesStatus(t){document.querySelectorAll('.notesStatus').forEach(el=>el.textContent=t)}
function applyNotesStyle(){
  notesAreas().forEach(a=>{a.style.fontSize=notesStyle.size+'px';a.style.color=notesStyle.color});
  document.querySelectorAll('.notesSizeSel').forEach(el=>el.value=String(notesStyle.size));
  document.querySelectorAll('.notesColorInput').forEach(el=>el.value=notesStyle.color)}
async function loadNotes(){
  const d=await api('/api/notes');
  notesAreas().forEach(a=>a.value=d.notes||'');
  if(d.style)notesStyle={size:d.style.size||15,color:d.style.color||'#1c2430'};
  applyNotesStyle();notesDirty=false;notesLoaded=true;
  setNotesStatus('已保存')}
async function saveNotesStyle(){
  try{await api('/api/notes',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({style:notesStyle})});
    setNotesStatus('已保存 '+new Date().toLocaleTimeString());
  }catch(e){setNotesStatus('保存失败:'+e.message)}}
function setNotesSize(v){notesStyle.size=parseInt(v,10)||15;applyNotesStyle();saveNotesStyle()}
function setNotesColor(c){notesStyle.color=c;applyNotesStyle();saveNotesStyle()}
async function showNotesView(){
  try{if(!notesLoaded)await loadNotes();
    $('envLayout').style.display='none';
    const em=$('empty');if(em)em.style.display='none';
    $('notesView').style.display='';
    $('tabEnv').classList.remove('on');$('tabNotes').classList.add('on');
    $('notesTextView').focus();
  }catch(e){toast(e.message)}}
async function showEnvView(){
  clearTimeout(notesTimer);await saveNotes();
  $('notesView').style.display='none';
  $('envLayout').style.display='';
  $('tabNotes').classList.remove('on');$('tabEnv').classList.add('on');
  renderProfiles()}
async function openNotes(){
  try{if(!notesLoaded)await loadNotes();
    dlgNotes.showModal();
    $('notesText').focus();
  }catch(e){toast(e.message)}}
function notesChanged(src){
  const from=src==='view'?$('notesTextView'):$('notesText');
  notesAreas().forEach(a=>{if(a!==from)a.value=from.value});
  notesDirty=true;
  setNotesStatus('未保存…');
  clearTimeout(notesTimer);
  notesTimer=setTimeout(saveNotes,600)}
async function saveNotes(){
  if(!notesDirty||notesSaving)return;
  notesSaving=true;
  const text=$('notesTextView').value;
  try{await api('/api/notes',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({notes:text})});
    if($('notesTextView').value===text){
      notesDirty=false;
      setNotesStatus('已保存 '+new Date().toLocaleTimeString());
    }else{notesChanged('view')}
  }catch(e){setNotesStatus('保存失败:'+e.message)}
  finally{notesSaving=false}}
async function closeNotes(){
  clearTimeout(notesTimer);
  await saveNotes();
  dlgNotes.close()}
function moveGroup(idx,dir){
  const names=sortGroups([...new Set(profiles.map(p=>p.group||''))]);
  const j=idx+dir;if(j<0||j>=names.length)return;
  [names[idx],names[j]]=[names[j],names[idx]];
  groupOrder=names;renderProfiles();saveGroupOrder()}
function dragStartGroup(ev,idx){dragGroupIdx=idx;
  ev.dataTransfer.effectAllowed='move';
  try{ev.dataTransfer.setData('text/plain',String(idx))}catch(_){}
  ev.currentTarget.classList.add('dragging')}
function dragOverGroup(ev,idx){ev.preventDefault();
  ev.dataTransfer.dropEffect='move';
  document.querySelectorAll('.sideitem.dragover').forEach(el=>el.classList.remove('dragover'));
  ev.currentTarget.classList.add('dragover')}
function dropGroup(ev,idx){ev.preventDefault();
  document.querySelectorAll('.sideitem.dragover,.sideitem.dragging')
    .forEach(el=>el.classList.remove('dragover','dragging'));
  if(dragGroupIdx===null||dragGroupIdx===idx)return;
  const names=sortGroups([...new Set(profiles.map(p=>p.group||''))]);
  const [moved]=names.splice(dragGroupIdx,1);
  names.splice(idx,0,moved);
  dragGroupIdx=null;groupOrder=names;renderProfiles();saveGroupOrder()}
let dragProfileId=null;
async function saveProfileOrder(){
  try{await api('/api/profiles/order',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({order:profiles.map(p=>p.id)})})}catch(e){toast(e.message)}}
function applyGroupProfileOrder(group,orderedIds){
  // 组内新顺序填回该组在 profiles 数组里原来的位置,其他组不动
  const queue=[...orderedIds];
  profiles=profiles.map(p=>(p.group||'')===group
    ?profiles.find(x=>x.id===queue.shift()):p)}
function moveProfile(id,dir){
  const p=profiles.find(x=>x.id===id);if(!p)return;
  const items=profiles.filter(x=>(x.group||'')===(p.group||''));
  const idx=items.findIndex(x=>x.id===id),j=idx+dir;
  if(j<0||j>=items.length)return;
  [items[idx],items[j]]=[items[j],items[idx]];
  applyGroupProfileOrder(p.group||'',items.map(x=>x.id));
  renderProfiles();saveProfileOrder()}
function dragStartProfile(ev,id){dragProfileId=id;
  ev.dataTransfer.effectAllowed='move';
  try{ev.dataTransfer.setData('text/plain',id)}catch(_){}
  const card=ev.currentTarget.closest('.card');
  if(card)card.classList.add('dragging')}
function dragOverProfile(ev,id){
  if(dragProfileId===null||dragProfileId===id)return;
  const from=profiles.find(x=>x.id===dragProfileId);
  const to=profiles.find(x=>x.id===id);
  if(!from||!to||(from.group||'')!==(to.group||''))return;
  ev.preventDefault();ev.dataTransfer.dropEffect='move';
  document.querySelectorAll('.card.dragover').forEach(el=>el.classList.remove('dragover'));
  ev.currentTarget.classList.add('dragover')}
function dropProfile(ev,id){ev.preventDefault();
  document.querySelectorAll('.card.dragover,.card.dragging')
    .forEach(el=>el.classList.remove('dragover','dragging'));
  if(dragProfileId===null||dragProfileId===id){dragProfileId=null;return}
  const from=profiles.find(x=>x.id===dragProfileId);
  const to=profiles.find(x=>x.id===id);
  dragProfileId=null;
  if(!from||!to||(from.group||'')!==(to.group||''))return;
  const items=profiles.filter(x=>(x.group||'')===(from.group||''));
  const [moved]=items.splice(items.findIndex(x=>x.id===from.id),1);
  items.splice(items.findIndex(x=>x.id===id),0,moved);
  applyGroupProfileOrder(from.group||'',items.map(x=>x.id));
  renderProfiles();saveProfileOrder()}
function selectGroup(g){curGroup=g;renderProfiles()}
function toggleGroup(g){collapsedGroups.has(g)?collapsedGroups.delete(g):collapsedGroups.add(g);localStorage.setItem('xpbCollapsed',JSON.stringify([...collapsedGroups]));renderProfiles()}
function toggleImportedSites(id){expandedImportIds.has(id)?expandedImportIds.delete(id):expandedImportIds.add(id);renderProfiles()}
function toast(m){const t=$('toast');const open=document.querySelector('dialog[open]');
  (open||document.body).appendChild(t);  // 弹窗在 top layer,toast 搬进去才看得见
  t.textContent=m;t.classList.add('show');clearTimeout(t._h);
  t._h=setTimeout(()=>t.classList.remove('show'),2600)}
const TOKEN='__XPB_TOKEN__';
async function api(path,opt={}){opt.headers={...(opt.headers||{}),'X-XPB-Token':TOKEN};
  const ctl=new AbortController();const timer=setTimeout(()=>ctl.abort(),opt.timeoutMs||20000);
  try{const r=await fetch(path,{...opt,signal:ctl.signal});
    let d=null;try{d=await r.json()}catch(_){/* 非 JSON 响应 */}
    if(!r.ok)throw new Error((d&&d.error)||'后台出错了,请刷新页面重试');
    if(!d)throw new Error('后台返回异常,请刷新页面重试');return d}
  catch(e){if(e.name==='AbortError')throw new Error('请求超时,请重试');
    if(e instanceof TypeError)throw new Error('连不上本地服务,后台可能已退出——请重新双击 start_windows.bat 打开工具');
    throw e}
  finally{clearTimeout(timer)}}
const esc=s=>String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const PALETTE=['#2563eb','#16a34a','#ea580c','#9333ea','#dc2626','#eab308','#92400e','#111827','#64748b'];
$('focusMode').checked=focusModeOn();
$('f_colors').innerHTML=PALETTE.map(c=>`<label><input type="radio" name="f_color" value="${c}"><span class="sw" style="background:${c}"></span></label>`).join('');
async function load(){
  if(loadBusy)return;loadBusy=true;
  try{const d=await api('/api/profiles');profiles=d.profiles;vaultInfo=d.vault||{exists:false};
  if(dragGroupIdx===null)groupOrder=Array.isArray(d.group_order)?d.group_order:[];
  $('browserInfo').textContent=d.browser_path?('浏览器:'+(d.browser_label?d.browser_label+' · ':'')+d.browser_path)
    :(d.detected.length?('已探测到:'+d.detected[0].name+' · '+d.detected[0].path):'⚠ 没探测到 Chrome/Edge,请在设置里点「选择…」选浏览器');
  $('browserInfo').title=$('browserInfo').textContent;
  $('browserLabelInfo').textContent=d.browser_label?('当前使用:'+d.browser_label):'';
  $('detectedInfo').textContent=d.detected.length?('自动探测到:'+d.detected.map(x=>x.name).join('、')):'没探测到浏览器,请手填路径';
  // 设置弹窗开着时绝不回写表单:5 秒轮询会把用户刚选还没保存的
  // 分流模式/路径刷回旧值(v0.6.5 修「选国内直连自动跳回」)
  if(!$('dlgSettings').open){
    $('s_browser_path').value=d.browser_path||'';
    $('s_core_path').value=d.core_path||'';
    const rm=d.route_mode||'global';
    document.querySelectorAll('input[name=s_route_mode]').forEach(r=>r.checked=r.value===rm);
    $('s_custom_direct').value=(d.custom_direct_domains||[]).join('\n');
    $('s_custom_proxy').value=(d.custom_proxy_domains||[]).join('\n');
    $('s_first_open_ip_check').checked=d.first_open_ip_check!==false;
    $('s_ip_check_url').value=d.ip_check_url??'https://ip.sb';
    $('s_ip_check_url2').value=d.ip_check_url2??'https://ipinfo.io/json';
    $('s_search_engine').value=d.default_search_engine||'bing';
  }
  $('rulesetInfo').textContent='规则集:'+(d.rulesets||[]).map(r=>r.name
    +(r.available?` ✔(${r.source==='cache'?'已更新':'包内离线版'}`
      +(r.updated_at?', '+new Date(r.updated_at*1000).toLocaleDateString():'')+')'
      :' ✘ 缺失')).join(' · ')
    +(d.ruleset_updating?' · 更新中…'
      :d.ruleset_last?` · 上次更新 ${new Date(d.ruleset_last.at*1000).toLocaleTimeString()} ${d.ruleset_last.ok?'✔':'✘ '+d.ruleset_last.message}`:'');
  if(!d.ruleset_updating&&$('btnRuleset').disabled&&$('btnRuleset').textContent==='更新中…'){
    $('btnRuleset').disabled=false;$('btnRuleset').textContent='立即更新分流规则集'}
  $('coreInfo').textContent=d.core.found?('已找到核心:'+d.core.type+' · '+d.core.path)
    :'⚠ 还没找到 sing-box/xray 核心,节点链接暂时用不了(手填代理不受影响)';
  $('statTotal').textContent=profiles.length;
  $('statRunning').textContent=profiles.filter(p=>p.running).length;
  $('statGroups').textContent=new Set(profiles.map(p=>p.group||'')).size;
  $('statAccounts').textContent=profiles.reduce((n,p)=>n+(p.sites||[]).filter(x=>x.account).length,0);
  $('empty').style.display=(profiles.length||$('notesView').style.display!=='none')?'none':'block';
  $('groupList').innerHTML=sortGroups([...new Set(profiles.map(p=>p.group).filter(Boolean))])
    .map(g=>`<option value="${esc(g)}">`).join('');
  if(dragProfileId===null)renderProfiles();
  }catch(e){/* 后端忙/重启时下轮再刷,不堆积请求 */}
  finally{loadBusy=false}
}
function renderProfiles(){
  const q=($('searchBox').value||'').trim().toLowerCase();
  const shown=!q?profiles:profiles.filter(p=>[p.name,p.group,p.account,p.note,p.start_url,p.node_name,
    ...(p.sites||[]).flatMap(s=>[s.url,s.account])]
    .some(v=>String(v||'').toLowerCase().includes(q)));
  if(!shown.length&&profiles.length){
    $('groups').innerHTML='<div class="empty">没有匹配「'+esc(q)+'」的环境</div>';return}
  const groupCounts={};profiles.forEach(p=>{const g=p.group||'';groupCounts[g]=(groupCounts[g]||0)+1});
  const cardHtml=p=>`<article class="card ${p.running?'running':''}" style="--c:${esc(p.color||'#2563eb')}"
    ondragover="dragOverProfile(event,'${p.id}')" ondrop="dropProfile(event,'${p.id}')">
    <h3>${groupCounts[p.group||'']>1?`<span class="draghandle" draggable="true" title="拖拽排序(组内)"
      ondragstart="dragStartProfile(event,'${p.id}')"
      ondragend="document.querySelectorAll('.card.dragover,.card.dragging').forEach(el=>el.classList.remove('dragover','dragging'));dragProfileId=null">⠿</span>`:''}<span class="avatar" style="background:${esc(p.color||'#2563eb')}22;color:${esc(p.color||'#2563eb')}"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3z"/></svg></span>
    <span class="pname" title="${esc(p.name)}">${esc(p.name)}</span><span class="grow" style="flex:1"></span>${groupCounts[p.group||'']>1?`<span class="mv" title="上移(组内)" onclick="moveProfile('${p.id}',-1)">▲</span><span class="mv" title="下移(组内)" onclick="moveProfile('${p.id}',1)">▼</span>`:''}<span class="statuspill ${p.running?'on':''}">${p.running?'运行中':'未启动'}</span></h3>
    ${(()=>{const manual=(p.sites||[]).filter(s=>s.source!=='import');
      const imported=(p.sites||[]).filter(s=>s.source==='import');
      const row=s=>`<div class="siterow">
      <span class="site" title="打开 ${esc(s.url)}" onclick="openSite('${p.id}','${s.id}')">${esc(s.url.replace(/^https?:\/\//,''))}</span>
      ${s.account?`<span class="acct" title="${esc(s.account)}">${esc(s.account)}</span><button class="copybtn" onclick="copyText('${esc(s.account)}')">复制</button>`
                 :'<span class="acct none">未填账号(编辑里填)</span>'}
    </div>`;
      if(!manual.length&&!imported.length)
        return '<div class="sites"><div class="siterow"><span class="acct none">未填账号 · 编辑里添加网站+账号</span></div></div>';
      const open=expandedImportIds.has(p.id);
      return `<div class="sites">${manual.map(row).join('')}
      ${imported.length?`<button class="importtoggle" onclick="toggleImportedSites('${p.id}')">导入账号 ${imported.length} 个 ${open?'▾':'▸'}</button>
      ${open?imported.map(row).join(''):''}`:''}</div>`})()}
    <div class="meta">
      ${p.has_node?`<span class="tag">节点 ${esc(p.node_protocol)}${p.node_name?' · '+esc(p.node_name):''}${(p.nodes||[]).length>1?` (共${p.nodes.length}个)`:''}</span>`
        :(p.proxy_mode==='manual'&&p.proxy?`<span class="tag">代理 ${esc(p.proxy.replace(/\/\/[^/@]+@/, '//***@'))}</span>`:'<span class="tag">直连</span>')}
      ${p.lang?`<span class="tag">${esc(p.lang)}</span>`:''}${p.timezone?`<span class="tag">${esc(p.timezone)}</span>`:''}
      ${p.has_subscription?`<span class="tag">订阅 ${p.subscription_node_count} 节点${p.subscription_host?' · '+esc(p.subscription_host):''}</span>`:''}
      ${p.has_node&&p.effective_route_mode&&p.effective_route_mode!=='global'
        ?`<span class="tag">${p.effective_route_mode==='bypass_cn'?'国内直连':'全部直连'}${p.route_mode?'(本环境)':''}</span>`:''}
      ${p.fingerprint_enabled!==false?'<span class="tag">指纹伪装</span>':''}
      ${p.auto_switch?`<span class="tag">自动切换${p.auto_paused?'(已暂停,重启恢复)':''}</span>`:''}
      ${p.last_switch?`<div>上次切换:${esc(p.last_switch.from_name||'—')} → ${esc(p.last_switch.to_name||'—')}(${esc(p.last_switch.reason||'')})</div>`:''}
      ${p.hotkey?`<span class="tag">快捷键 Ctrl+Alt+${esc(p.hotkey)}</span>`:''}
      ${p.traffic&&(p.traffic.available||p.traffic.total_up||p.traffic.total_down)?`<div>流量 本次 ↑${fmtBytes(p.traffic.session_up)} ↓${fmtBytes(p.traffic.session_down)} · 累计 ↑${fmtBytes(p.traffic.total_up)} ↓${fmtBytes(p.traffic.total_down)}</div>`:''}
      <div>${p.disk?`占用 ${fmtBytes(p.disk.total)} · 其中缓存 ${fmtBytes(p.disk.cache)}`:'占用计算中…'}</div>
      ${p.has_subscription&&p.subscription_last_result?`<div>订阅上次刷新:${new Date(p.subscription_last_result.at*1000).toLocaleString()} ${p.subscription_last_result.ok?'✔':'✘'} ${esc(p.subscription_last_result.message||'')}${p.subscription_auto_hours?`(每${p.subscription_auto_hours}小时自动)`:''}</div>`:''}
      ${p.note?`<div>${esc(p.note)}</div>`:''}
    </div>
    ${(p.nodes||[]).length>1?`<select class="nodesel" onchange="switchNode('${p.id}',this.value)" title="切换当前节点${p.running?'(运行中立即生效,不用关窗口)':''}">
      ${p.nodes.map(n=>`<option value="${esc(n.id)}" ${n.active?'selected':''}>${n.active?'● ':'○ '}${esc(n.protocol)}${n.name?' · '+esc(n.name):''}</option>`).join('')}
    </select>`:''}
    ${(()=>{const n=(p.nodes||[]).find(x=>x.active);const t=n&&n.last_test;
      return t?`<div class="meta">${t.ok?`测速 ✔ ${t.latency_ms}ms${t.exit_ip?' · 出口 '+esc(t.exit_ip):''}${t.location?'('+esc(t.location)+')':''}`:'测速 ✘ 不通'+(t.error?'('+esc(t.error)+')':'')}${t.at?' · '+new Date(t.at*1000).toLocaleString() :''}</div>`:''})()}
    <div class="actions">
      ${p.running?`<button class="btn-switch" onclick="switchTo('${p.id}')" title="把这个窗口拉到前台,其他环境窗口最小化">⇄ 切换到此窗口</button>
      <button class="btn-ghost" onclick="act('${p.id}','stop')">关闭</button>`
                 :`<button class="btn" onclick="launchOrSwitch('${p.id}')">启动</button>`}
      ${(p.nodes||[]).length?`<button class="btn-ghost" ${testingIds.has(p.id)?'disabled':''} onclick="testNode('${p.id}',this)">${testingIds.has(p.id)?'测速中…':'测速'}</button>`:''}
      <button class="btn-ghost" onclick="checkIp('${p.id}',this)" title="只打开 IP 检测页核对出口,不打开起始网址">验IP</button>
      <button class="btn-ghost" onclick="openForm('${p.id}')">编辑</button>
      <span class="morewrap"><button class="btn-ghost" onclick="toggleMore(event,'${p.id}')">更多</button>
      <span class="moremenu" id="more-${p.id}">
        ${p.has_subscription?`<button onclick="refreshSub('${p.id}',this)">刷新订阅</button>`:''}
        <button onclick="openPwImport('${p.id}')">导入 Chrome 密码</button>
        <button onclick="openVaultUnlock(['${p.id}'])">从密码池导入</button>
        <button onclick="cloneProfile('${p.id}')">复制环境</button>
        <button onclick="clearCache('${p.id}')">清理缓存</button>
        <button class="danger" onclick="del('${p.id}')">删除环境</button>
      </span></span>
    </div></article>`;
  const allNames=[...new Set(profiles.map(p=>p.group||''))];
  const allOrdered=sortGroups(allNames);
  if(curGroup!==null&&!allOrdered.includes(curGroup))curGroup=null;
  const runningList=profiles.filter(p=>p.running);
  $('sidebar').innerHTML=(runningList.length
    ?'<h3>运行中 · 点一下切换</h3>'+runningList.map(p=>
      `<button class="quickitem" onclick="switchTo('${p.id}')" title="切换到「${esc(p.name)}」,其他窗口最小化"><span class="run" style="width:8px;height:8px;border-radius:50%;background:#22c55e;flex:none"></span><span class="gname">${esc(p.name)}</span><span class="sw">切换</span></button>`).join('')
    :'')
    +'<h3>分组</h3>'
    +`<button class="sideitem ${curGroup===null?'cur':''}" onclick="selectGroup(null)"><span class="gname">全部环境</span>${profiles.some(p=>p.running)?'<span class="run"></span>':''}<span class="cnt">${profiles.length}</span></button>`
    +allOrdered.map((g,gi)=>{const its=profiles.filter(p=>(p.group||'')===g);
      return `<button class="sideitem ${curGroup===g?'cur':''}" draggable="true"
        ondragstart="dragStartGroup(event,${gi})" ondragover="dragOverGroup(event,${gi})"
        ondrop="dropGroup(event,${gi})"
        ondragend="document.querySelectorAll('.sideitem.dragover,.sideitem.dragging').forEach(el=>el.classList.remove('dragover','dragging'));dragGroupIdx=null"
        onclick="selectGroup(allGroups[${gi}])" title="拖拽排序 · ${esc(g||'未分组')}"><span class="gname">${esc(g||'未分组')}</span>${its.some(p=>p.running)?'<span class="run"></span>':''}<span class="cnt">${its.length}</span><span class="mv" title="上移" onclick="event.stopPropagation();moveGroup(${gi},-1)">▲</span><span class="mv" title="下移" onclick="event.stopPropagation();moveGroup(${gi},1)">▼</span></button>`}).join('')
    +(allOrdered.length>1?'<div class="sorttip">拖拽分组或点 ▲▼ 自定义排序,自动保存</div>':'');
  window.allGroups=allOrdered;
  const groupNames=[...new Set(shown.map(p=>p.group||''))];
  let ordered=sortGroups(groupNames);
  if(curGroup!==null)ordered=ordered.filter(g=>g===curGroup);
  lastGroups=ordered;
  $('groups').innerHTML=ordered.map((g,gi)=>{
    const items=shown.filter(p=>(p.group||'')===g);
    const folded=collapsedGroups.has(g)&&!q;
    const head=`<div class="grouphead"><button class="btn-ghost foldbtn" onclick="toggleGroup(lastGroups[${gi}])" title="${folded?'展开':'折叠'}">${folded?'▸':'▾'}</button><h2>${esc(g||'未分组')}</h2>
      <span class="hint">${items.length} 个环境 · ${items.filter(p=>p.running).length} 运行中${folded?' · 已折叠':''}</span>
      <button class="btn-ghost" onclick="groupAct(lastGroups[${gi}],'launch')">一键全开</button>
      <button class="btn-ghost" onclick="groupAct(lastGroups[${gi}],'stop')">一键全关</button></div>`;
    return head+(folded?'':'<div class="grid">'+items.map(cardHtml).join('')+'</div>');
  }).join('')||'<div class="empty">这个分组下没有环境</div>';
}
function focusModeOn(){return localStorage.getItem('xpb-focus-mode')==='1'}
function setFocusMode(on){localStorage.setItem('xpb-focus-mode',on?'1':'0');
  toast(on?'专注模式开:切换账号时其他窗口自动最小化':'专注模式关')}
async function switchTo(id){
  try{const d=await api(`/api/profiles/${id}/switch`,{method:'POST'});
    toast(d.message||'已切换');setTimeout(load,600)}catch(e){toast(e.message)}}
async function launchOrSwitch(id){
  if(focusModeOn())return switchTo(id);
  return act(id,'launch')}
async function act(id,action){try{await api(`/api/profiles/${id}/${action}`,{method:'POST'});
  toast(action==='launch'?'已启动':'已关闭');setTimeout(load,600)}catch(e){toast(e.message)}}
async function switchNode(id,nodeId){
  try{const d=await api(`/api/profiles/${id}/switch-node`,{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify({node_id:nodeId})});
    toast(d.message||'已切换')}catch(e){toast(e.message)}
  load()}
async function testNode(id,btn){
  if(testingIds.has(id))return;
  testingIds.add(id);btn.disabled=true;btn.textContent='测速中…';
  try{const d=await api(`/api/profiles/${id}/test-node`,{method:'POST',timeoutMs:15000,
    headers:{'Content-Type':'application/json'},body:'{}'});
    const r=d.result;
    toast(r.ok?`通 ✔ ${r.latency_ms}ms${r.exit_ip?' 出口 '+r.exit_ip:''}${r.location?'('+r.location+')':''}`
              :'不通 ✘ '+(r.error||''));
  }catch(e){toast(e.message)}
  finally{testingIds.delete(id);load()}}
function toggleMore(ev,id){ev.stopPropagation();
  document.querySelectorAll('.moremenu.open').forEach(m=>{
    if(m.id!=='more-'+id)m.classList.remove('open')});
  $('more-'+id).classList.toggle('open')}
document.addEventListener('click',()=>
  document.querySelectorAll('.moremenu.open').forEach(m=>m.classList.remove('open')));
async function openSite(id,siteId){
  try{const d=await api(`/api/profiles/${id}/open-site`,{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({site_id:siteId})});
    toast(d.message||'已打开');setTimeout(load,600)}catch(e){toast(e.message)}}
async function checkIp(id,btn){
  if(btn){btn.disabled=true;btn.textContent='验IP中…'}
  try{const d=await api(`/api/profiles/${id}/check-ip`,{method:'POST',
    headers:{'Content-Type':'application/json'},body:'{}'});
    toast(d.message||'已打开 IP 检测页');setTimeout(load,600)}
  catch(e){toast(e.message)}
  finally{if(btn){btn.disabled=false;btn.textContent='验IP'}}}
async function copyText(t){
  try{await navigator.clipboard.writeText(t);toast('已复制账号')}
  catch(e){toast('复制失败,请手动复制')}}
async function refreshSub(id,btn){
  if(btn){btn.disabled=true;btn.textContent='刷新中…'}
  try{const d=await api(`/api/profiles/${id}/refresh-subscription`,{method:'POST',
    headers:{'Content-Type':'application/json'},body:'{}'});
    toast(`订阅已刷新:${d.count} 个节点`+(d.skipped?`,跳过 ${d.skipped} 条不支持的`:''))}catch(e){toast(e.message)}
  load()}
async function refreshSubForm(){
  const id=$('f_id').value;
  if(!id){toast('先保存环境,再点刷新订阅');return}
  const btn=$('btnRefreshSub');btn.disabled=true;btn.textContent='刷新中…';
  try{const d=await api(`/api/profiles/${id}/refresh-subscription`,{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({subscription_url:$('f_subscription_url').value.trim()})});
    $('f_subscription_url').value='';
    toast(`订阅已刷新:${d.count} 个节点`+(d.skipped?`,跳过 ${d.skipped} 条`:''));dlg.close();load()}
  catch(e){toast(e.message)}
  btn.disabled=false;btn.textContent='刷新订阅'}
async function cloneProfile(id){
  const p=profiles.find(x=>x.id===id);
  const copyData=confirm(`复制环境「${p.name}」\n\n确定 = 连登录态一起复制(新环境打开就是已登录)\n取消 = 全新环境(只复制配置和节点,登录态空白)`);
  try{const d=await api(`/api/profiles/${id}/clone`,{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({copy_data:copyData})});
    toast('已复制为「'+d.profile.name+'」');load()}catch(e){toast(e.message)}}
async function clearCache(id){
  const p=profiles.find(x=>x.id===id);if(!p)return;
  try{const info=await api(`/api/profiles/${id}/cache-info`,
      {method:'POST',timeoutMs:60000,headers:{'Content-Type':'application/json'},body:'{}'});
    const msg=`清理环境「${p.name}」的缓存?\n\n环境占用 ${fmtBytes(info.total)},其中缓存约 ${fmtBytes(info.cache)}。`
      +(info.running?'\n窗口运行中:让浏览器清理 HTTP 缓存,不用关窗口;关掉窗口后再清一次更彻底。':'')
      +'\n\n只清网页临时缓存,不清 Cookie、密码和登录态,账号不会掉。';
    if(!confirm(msg))return;
    const d=await api(`/api/profiles/${id}/clear-cache`,
      {method:'POST',timeoutMs:120000,headers:{'Content-Type':'application/json'},body:'{}'});
    toast(`已清理「${p.name}」,释放 ${fmtBytes(d.freed)}`
      +(d.skipped?`(跳过 ${d.skipped} 个被占用文件)`:'')
      +(d.note?'。'+d.note:''));
  }catch(e){toast(e.message)}
  load()}
async function clearAllCache(btn){
  try{btn.disabled=true;btn.textContent='统计中…';
    const info=await api('/api/cache/info-all',
      {method:'POST',timeoutMs:120000,headers:{'Content-Type':'application/json'},body:'{}'});
    const running=info.items.filter(x=>x.running).length;
    const msg=`清理全部 ${info.items.length} 个环境的缓存?\n\n总占用 ${fmtBytes(info.total)},其中缓存约 ${fmtBytes(info.cache)}。`
      +(running?`\n有 ${running} 个窗口运行中:那些让浏览器清理 HTTP 缓存,关掉窗口后再清更彻底。`:'')
      +'\n\n只清网页临时缓存,不清 Cookie、密码和登录态,账号不会掉。';
    if(!confirm(msg))return;
    btn.textContent='清理中…';
    const d=await api('/api/cache/clear-all',
      {method:'POST',timeoutMs:180000,headers:{'Content-Type':'application/json'},body:'{}'});
    const bad=d.results.filter(r=>!r.ok);
    toast(`全部清理完成,共释放 ${fmtBytes(d.freed)}`
      +(bad.length?`;失败:${bad.map(r=>r.name).join('、')}`:''));
  }catch(e){toast(e.message)}
  finally{btn.disabled=false;btn.textContent='清理全部缓存';load()}}
let pwProfileId='';
function openPwImport(id){pwProfileId=id;
  const p=profiles.find(x=>x.id===id);
  $('pwEnvName').textContent='目标环境:'+(p?p.name:'');
  dlgPw.showModal()}
async function openPwPage(){
  try{const d=await api(`/api/profiles/${pwProfileId}/open-password-import`,{method:'POST',
    headers:{'Content-Type':'application/json'},body:'{}'});
    toast(d.message+'——在页面里点「导入密码」选 CSV 文件');
    dlgPw.close();setTimeout(load,600)}catch(e){toast(e.message)}}
function parseCsvRows(text){
  const rows=[];let row=[],cell='',q=false;
  for(let i=0;i<text.length;i++){const c=text[i];
    if(q){if(c=='"'){if(text[i+1]=='"'){cell+='"';i++}else q=false}else cell+=c}
    else if(c=='"')q=true;
    else if(c==','){row.push(cell);cell=''}
    else if(c=='\n'||c=='\r'){if(c=='\r'&&text[i+1]=='\n')i++;
      row.push(cell);cell='';if(row.length>1||row[0])rows.push(row);row=[]}
    else cell+=c}
  row.push(cell);if(row.length>1||row[0])rows.push(row);
  return rows}
async function pwCsvSites(input){
  const file=input.files[0];input.value='';if(!file)return;
  try{const text=await file.text();
    const rows=parseCsvRows(text);
    if(!rows.length)throw new Error('CSV 是空的');
    const head=rows[0].map(h=>h.trim().toLowerCase());
    const iu=head.indexOf('url'),inm=head.indexOf('name'),
          iuser=head.indexOf('username');
    if(iu<0||iuser<0)throw new Error('没认出这是 Chrome 导出的密码 CSV(缺 url/username 列)');
    // 只提取网站+账号;密码列在这里丢弃,绝不发送
    const sites=rows.slice(1).map(r=>({url:(r[iu]||r[inm]||'').trim(),
      account:(r[iuser]||'').trim()})).filter(s=>s.url);
    if(!sites.length)throw new Error('CSV 里没有可用的网站行');
    const d=await api(`/api/profiles/${pwProfileId}/import-password-sites`,{method:'POST',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({sites})});
    toast(`备注已生成:新增 ${d.added} 行(卡片默认折叠),跳过 ${d.skipped} 行(重复/垃圾行/超上限)。记得删除 CSV 明文文件!`);
    dlgPw.close();load()}catch(e){toast(e.message)}}
let pwPoolCsv='',pwPoolSiteRows=[];
function openPwPool(){
  $('pwPoolEnvs').innerHTML=profiles.length?profiles.map(p=>
    `<label class="checkrow"><input type="checkbox" class="pwPoolEnv" value="${p.id}" checked>${esc(p.name)}${p.group?' · '+esc(p.group):''}</label>`).join('')
    :'<p class="hint">还没有环境,先新建环境</p>';
  $('pwPoolResults').innerHTML='';
  renderVaultBox();
  dlgPwPool.showModal()}
function closePwPool(){pwPoolCsv='';pwPoolSiteRows=[];vaultNewSecret='';  // 明文只留页面内存,关弹窗即清
  $('pwPoolInfo').textContent='还没选文件';$('btnPwPoolGo').disabled=true;
  dlgPwPool.close()}
async function pwPoolPick(input){
  const file=input.files[0];input.value='';if(!file)return;
  try{const text=await file.text();
    const rows=parseCsvRows(text);
    if(rows.length<2)throw new Error('CSV 里没有密码行');
    const head=rows[0].map(h=>h.trim().toLowerCase());
    const iu=head.indexOf('url'),inm=head.indexOf('name'),
          iuser=head.indexOf('username'),ipw=head.indexOf('password');
    if(iu<0||iuser<0||ipw<0)throw new Error('没认出这是 Chrome 导出的密码 CSV(缺 url/username/password 列)');
    pwPoolCsv=text;
    // 备注行只提取网站+账号;密码列不进备注
    pwPoolSiteRows=rows.slice(1).map(r=>({url:(r[iu]||r[inm]||'').trim(),
      account:(r[iuser]||'').trim()})).filter(s=>s.url);
    $('pwPoolInfo').textContent=`已选 ${file.name}:共 ${rows.length-1} 条密码`;
    $('btnPwPoolGo').disabled=false;
  }catch(e){pwPoolCsv='';toast(e.message)}}

let pwProgressTimer=null;
function pwProgressHtml(d){
  const mark={ok:'✔',manual:'⚠ 需手动',fail:'✘'};
  const head=d.active?`分发中:第 ${d.current}/${d.total} 个${d.name?' · '+esc(d.name):''}${d.phase?' · '+esc(d.phase):''}…`
    :(d.done?`分发完成:共 ${d.total} 个`:'');
  return (head?`<p class="hint"><b>${head}</b></p>`:'')
    +(d.results||[]).map(r=>`<p class="hint">${mark[r.status]||''} ${esc(r.name)}:${esc(r.message)}</p>`).join('')}
function startPwProgress(el){
  stopPwProgress();
  const tick=async()=>{try{const d=await api('/api/password-pool/progress');
    if(el&&(d.active||d.done))el.innerHTML=pwProgressHtml(d)}catch(_){}};
  tick();pwProgressTimer=setInterval(tick,800)}
function stopPwProgress(){if(pwProgressTimer){clearInterval(pwProgressTimer);pwProgressTimer=null}}
async function pwPoolDistribute(btn){
  const ids=[...document.querySelectorAll('.pwPoolEnv:checked')].map(x=>x.value);
  if(!pwPoolCsv){toast('先选导出的 CSV');return}
  if(!ids.length){toast('至少勾选一个环境');return}
  if(!confirm(`把这份密码分发到 ${ids.length} 个环境?\n会逐个打开环境自动导入,导入完自动关窗口再开下一个;个别没走通的保留窗口,自己选源 CSV。`))return;
  btn.disabled=true;btn.textContent='分发中…(逐个环境导入,别关弹窗)';
  $('pwPoolResults').innerHTML='<p class="hint">分发中…</p>';startPwProgress($('pwPoolResults'));
  try{const d=await api('/api/password-pool/distribute',{method:'POST',
      timeoutMs:120000+ids.length*90000,
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({csv_text:pwPoolCsv,profile_ids:ids,
        sites:$('pwPoolSites').checked?pwPoolSiteRows:null})});
    const mark={ok:'✔',manual:'⚠ 需手动',fail:'✘'};
    $('pwPoolResults').innerHTML='<div class="sect">分发结果</div>'
      +d.results.map(r=>`<p class="hint">${mark[r.status]||''} ${esc(r.name)}:${esc(r.message)}</p>`).join('')
      +'<p class="hint"><b style="color:#dc2626">现在立刻删除源 CSV 明文文件,回收站也清掉!</b></p>';
    toast('分发完成,记得删除源 CSV!');
  }catch(e){$('pwPoolResults').innerHTML=`<p class="hint">分发失败:${esc(e.message)}</p>`}
  finally{stopPwProgress();pwPoolCsv='';pwPoolSiteRows=[];  // 分发完页面内存里的明文也清掉
    $('pwPoolInfo').textContent='已分发,明文已从页面内存清除;要再分发重新选文件';
    btn.disabled=true;btn.textContent='开始分发';load()}}
let vaultInfo={exists:false},vaultNewSecret='',vaultUnlockIds=[];
function renderVaultBox(){
  const box=$('vaultBox');if(!box)return;
  if(!vaultInfo.exists){box.innerHTML=`
    <p class="hint" style="line-height:1.9">还没建池。建池后密码 CSV 加密存在本机,以后新建环境勾选一下、输主密码+动态码就自动导入全部密码,不用再导 CSV。<br>
    <b>第 1 步:</b>在下面「一次性分发」区选导出的 CSV(只选文件,先别点分发)。<br>
    <b>第 2 步:</b>设主密码(至少 8 位,别跟别的账号共用;<b style="color:#dc2626">忘了池子作废</b>)。<br>
    <b>第 3 步:</b>点「生成动态码密钥」,把密钥手动加进 2FAS(选手动输入密钥),输当前 6 位码验证,点「建池保存」。建完立刻删除源 CSV。</p>
    <label>主密码</label><input type="password" id="v_master_new" autocomplete="new-password">
    <label>再输一遍主密码</label><input type="password" id="v_master_new2" autocomplete="new-password">
    <button type="button" class="btn-ghost" style="margin-top:10px" onclick="vaultGenSecret(this)">生成动态码密钥</button>
    <div id="v_secret_box"></div>
    <label>2FAS 当前动态码(6 位)</label><input id="v_code_new" inputmode="numeric" maxlength="6">
    <button type="button" class="btn" style="margin-top:10px" onclick="vaultCreate(this)">建池保存</button>`;
    return}
  if(vaultInfo.broken){box.innerHTML=`<p class="hint" style="color:#dc2626">${esc(vaultInfo.error||'密码池文件损坏')}</p>`;return}
  box.innerHTML=`
    <p class="hint">已建池:${vaultInfo.rows} 条密码${vaultInfo.updated_at?' · 更新于 '+new Date(vaultInfo.updated_at*1000).toLocaleString():''}。解锁要主密码+动态码,同一个码只能用一次。</p>
    ${(vaultInfo.sites||[]).length?`<div class="nodelist">${vaultInfo.sites.map(x=>`<div class="noderow"><span class="grow">${esc(String(x.url).replace(/^https?:\/\//,''))}${x.account?' · '+esc(x.account):''}</span></div>`).join('')}</div>`:''}
    <label>主密码</label><input type="password" id="v_master" autocomplete="current-password">
    <label>2FAS 动态码(6 位)</label><input id="v_code" inputmode="numeric" maxlength="6">
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px">
    <button type="button" class="btn" onclick="vaultDistribute(this)">解锁分发到勾选环境</button>
    <button type="button" class="btn-ghost" onclick="vaultUpdate(this)">更新池子(用下面选的 CSV)</button>
    </div>
    <label>新主密码(改主密码时填,至少 8 位)</label><input type="password" id="v_master_change" autocomplete="new-password">
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px">
    <button type="button" class="btn-ghost" onclick="vaultChangeMaster(this)">改主密码</button>
    <button type="button" class="btn-ghost" onclick="vaultGenSecret(this,true)">重新绑定动态码</button>
    <button type="button" class="btn-ghost" onclick="vaultClear(this)">清空池子</button>
    </div>
    <div id="v_secret_box"></div>
    <p class="hint">备份导出不含密码池,换机要重新建池。主密码忘了池子作废,只能清空重建。</p>`;
}
async function vaultGenSecret(btn,rebind){
  try{const d=await api('/api/password-vault/totp-secret',{method:'POST',
      headers:{'Content-Type':'application/json'},body:'{}'});
    vaultNewSecret=d.secret;
    $('v_secret_box').innerHTML=`<p class="hint" style="line-height:1.9">把这个密钥手动加进 2FAS(添加账号 → 手动输入密钥):<br>
      <b style="font-size:16px;letter-spacing:1px">${esc(d.secret)}</b>
      <button type="button" class="copybtn" onclick="copyText('${esc(d.secret.replace(/ /g,''))}')">复制</button><br>
      ${rebind?'加好后在下面输新动态码,点「确认重新绑定」(上面主密码+旧动态码也要填)。':'加好后输当前动态码,点「建池保存」。'}密钥只显示这一次,别截图外传。</p>
      ${rebind?'<label>新动态码(6 位)</label><input id="v_code_rebind" inputmode="numeric" maxlength="6">'
              +'<button type="button" class="btn" style="margin-top:10px" onclick="vaultRebind(this)">确认重新绑定</button>':''}`;
  }catch(e){toast(e.message)}}
function vaultCreds(){return{master_password:($('v_master')||{}).value||'',
  code:($('v_code')||{}).value||''}}
async function vaultCreate(btn){
  if(!pwPoolCsv){toast('先在下面选导出的 CSV 文件');return}
  const m1=$('v_master_new').value,m2=$('v_master_new2').value;
  if(m1.length<8){toast('主密码至少 8 位');return}
  if(m1!==m2){toast('两次主密码不一致');return}
  if(!vaultNewSecret){toast('先点「生成动态码密钥」并加进 2FAS');return}
  btn.disabled=true;btn.textContent='建池中…';
  try{const d=await api('/api/password-vault/create',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({csv_text:pwPoolCsv,master_password:m1,
        totp_secret:vaultNewSecret,code:$('v_code_new').value.trim(),
        sites:pwPoolSiteRows})});
    vaultInfo=d.vault;vaultNewSecret='';pwPoolCsv='';pwPoolSiteRows=[];
    $('pwPoolInfo').textContent='已建池,明文已从页面内存清除';
    $('btnPwPoolGo').disabled=true;
    renderVaultBox();toast('密码池建好了!现在立刻删除源 CSV 明文文件');
  }catch(e){toast(e.message)}
  btn.disabled=false;btn.textContent='建池保存'}
async function vaultDistribute(btn){
  const ids=[...document.querySelectorAll('.pwPoolEnv:checked')].map(x=>x.value);
  if(!ids.length){toast('至少勾选一个环境');return}
  btn.disabled=true;btn.textContent='解锁分发中…';
  $('pwPoolResults').innerHTML='<p class="hint">解锁分发中…</p>';startPwProgress($('pwPoolResults'));
  try{const d=await api('/api/password-vault/distribute',{method:'POST',
      timeoutMs:120000+ids.length*90000,
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({...vaultCreds(),profile_ids:ids,
        with_sites:$('pwPoolSites').checked})});
    const mark={ok:'✔',manual:'⚠ 需手动',fail:'✘'};
    $('pwPoolResults').innerHTML='<div class="sect">分发结果</div>'
      +d.results.map(r=>`<p class="hint">${mark[r.status]||''} ${esc(r.name)}:${esc(r.message)}</p>`).join('');
    if($('v_code'))$('v_code').value='';
    toast('分发完成');load();
  }catch(e){toast(e.message)}
  stopPwProgress();btn.disabled=false;btn.textContent='解锁分发到勾选环境'}
async function vaultUpdate(btn){
  if(!pwPoolCsv){toast('先在下面选新的 CSV 文件');return}
  if(!confirm('用新 CSV 更新密码池?旧内容会被覆盖。'))return;
  btn.disabled=true;
  try{const d=await api('/api/password-vault/update',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({...vaultCreds(),csv_text:pwPoolCsv,
        sites:pwPoolSiteRows})});
    vaultInfo=d.vault;pwPoolCsv='';pwPoolSiteRows=[];
    $('pwPoolInfo').textContent='已更新池子,明文已清除,记得删源 CSV';
    $('btnPwPoolGo').disabled=true;renderVaultBox();toast('池子已更新,记得删除源 CSV');
  }catch(e){toast(e.message)}
  btn.disabled=false}
async function vaultChangeMaster(btn){
  const nm=$('v_master_change').value;
  if(nm.length<8){toast('新主密码至少 8 位');return}
  btn.disabled=true;
  try{await api('/api/password-vault/change-master',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({...vaultCreds(),new_master_password:nm})});
    $('v_master').value='';$('v_code').value='';$('v_master_change').value='';
    toast('主密码已改,下次用新主密码+新动态码');
  }catch(e){toast(e.message)}
  btn.disabled=false}
async function vaultRebind(btn){
  if(!vaultNewSecret){toast('先点「重新绑定动态码」生成新密钥');return}
  btn.disabled=true;
  try{await api('/api/password-vault/rebind-totp',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({...vaultCreds(),totp_secret:vaultNewSecret,
        new_code:$('v_code_rebind').value.trim()})});
    vaultNewSecret='';$('v_secret_box').innerHTML='';
    $('v_code').value='';toast('动态码已重新绑定,2FAS 里旧条目可删');
  }catch(e){toast(e.message)}
  btn.disabled=false}
async function vaultClear(btn){
  if(!confirm('清空密码池?加密保存的全部密码会被删除,不可恢复。'))return;
  btn.disabled=true;
  try{const d=await api('/api/password-vault/clear',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify(vaultCreds())});
    vaultInfo=d.vault;renderVaultBox();toast('密码池已清空');load();
  }catch(e){toast(e.message)}
  btn.disabled=false}
function openVaultUnlock(ids){
  if(!vaultInfo.exists){toast('还没建密码池,先在工具栏「公用密码池」里建池');openPwPool();return}
  vaultUnlockIds=ids;
  const names=ids.map(id=>{const p=profiles.find(x=>x.id===id);return p?p.name:id});
  $('vaultUnlockHint').textContent='导入到:'+names.join('、')+'(共 '+vaultInfo.rows+' 条密码)';
  $('vu_master').value='';$('vu_code').value='';
  dlgVaultUnlock.showModal()}
async function vaultUnlockGo(btn){
  btn.disabled=true;btn.textContent='解锁导入中…';
  $('vuProgress').innerHTML='<p class="hint">解锁导入中…</p>';startPwProgress($('vuProgress'));
  try{const d=await api('/api/password-vault/distribute',{method:'POST',
      timeoutMs:120000+vaultUnlockIds.length*90000,
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({master_password:$('vu_master').value,
        code:$('vu_code').value.trim(),profile_ids:vaultUnlockIds,
        with_sites:$('vu_sites').checked})});
    $('vu_master').value='';$('vu_code').value='';
    const mark={ok:'✔',manual:'⚠ 需手动',fail:'✘'};
    $('vuProgress').innerHTML='<div class="sect">导入结果</div>'
      +d.results.map(r=>`<p class="hint">${mark[r.status]||''} ${esc(r.name)}:${esc(r.message)}</p>`).join('');
    toast('导入完成');
    load();
  }catch(e){toast(e.message);$('vuProgress').innerHTML=`<p class="hint">导入失败:${esc(e.message)}</p>`}
  stopPwProgress();btn.disabled=false;btn.textContent='解锁并导入'}
async function groupAct(group,action){
  try{const d=await api('/api/groups/action',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({group,action})});
    const ok=d.results.filter(r=>r.ok).length;
    const bad=d.results.filter(r=>!r.ok);
    toast(`${action==='launch'?'启动':'关闭'}完成:${ok}/${d.results.length} 成功`
      +(bad.length?`,失败:${bad.map(r=>r.name).join('、')}`:''));
  }catch(e){toast(e.message)}
  setTimeout(load,600)}
async function exportBackup(){
  if(!confirm('导出备份 zip:含全部环境配置、节点链接密钥和登录态。\n⚠ 备份文件等于账号钥匙,请妥善保管,不要发给别人。\n加密密码池不在备份里,换机需重新建池。建议先关闭所有环境窗口再导出(运行中个别文件可能被锁定跳过)。\n\n继续导出?'))return;
  try{const r=await fetch('/api/backup/export',{headers:{'X-XPB-Token':TOKEN}});
    if(!r.ok)throw new Error('导出失败');
    const blob=await r.blob();
    const a=document.createElement('a');
    a.href=URL.createObjectURL(blob);
    a.download='xiaojia-profile-backup.zip';a.click();
    URL.revokeObjectURL(a.href);
    const skipped=r.headers.get('X-XPB-Skipped');
    toast('备份已导出'+(skipped&&skipped!=='0'?`(跳过 ${skipped} 个被锁定文件)`:''));
  }catch(e){toast(e.message)}}
async function importBackup(input){
  const file=input.files[0];input.value='';
  if(!file)return;
  if(!confirm('导入备份:环境会合并进来(重名/同 id 的换新 id,不覆盖现有),导入前会自动备份当前配置。继续?'))return;
  try{const r=await fetch('/api/backup/import',{method:'POST',
      headers:{'X-XPB-Token':TOKEN,'Content-Type':'application/zip'},body:file});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'导入失败');
    toast(`已导入 ${d.imported} 个环境`);load()}catch(e){toast(e.message)}}
let removeNodeIds=new Set(),formNodes=[],formSites=[];
function renderSiteRows(){
  $('siteRows').innerHTML=formSites.map((s,i)=>`<div class="siterow-form">
    <span class="srctag">${s.source==='import'?'导入':'手动'}</span>
    <input placeholder="网站,如:hark.com" value="${esc(s.url)}"
      oninput="formSites[${i}].url=this.value">
    <input placeholder="账号邮箱/用户名" value="${esc(s.account)}"
      oninput="formSites[${i}].account=this.value">
    <button type="button" class="srcbtn" title="${s.source==='import'?'改成手动行,卡片上常显':'改成导入行,卡片上折叠'}"
      onclick="formSites[${i}].source=formSites[${i}].source==='import'?'manual':'import';renderSiteRows()">${s.source==='import'?'显示在卡片':'折叠'}</button>
    <button type="button" class="del" onclick="formSites.splice(${i},1);renderSiteRows()">删除</button>
  </div>`).join('')||'<p class="hint">还没有网站,点下面添加</p>'}
function addSiteRow(){formSites.push({url:'',account:'',source:'manual'});renderSiteRows()}
function clearImportedSites(){const n=formSites.filter(s=>s.source==='import').length;
  if(!n){toast('没有导入行');return}
  if(!confirm(`清空 ${n} 个导入行?手动行不受影响。`))return;
  formSites=formSites.filter(s=>s.source!=='import');renderSiteRows()}
function foldRestSites(){let kept=false;
  formSites.forEach(s=>{if(s.source!=='import'){if(kept)s.source='import';kept=true}});
  renderSiteRows();toast('其余行已标为导入行,保存后卡片上折叠')}
function renderNodeList(){
  const box=$('nodeList');
  const rows=formNodes.filter(n=>!removeNodeIds.has(n.id));
  box.innerHTML=rows.length?rows.map(n=>`<div class="noderow ${n.active?'cur':''}">
    <input type="radio" name="f_active_node" value="${esc(n.id)}" ${n.active?'checked':''}
      onchange="formNodes.forEach(x=>x.active=x.id==='${esc(n.id)}');renderNodeList()">
    <span class="grow">${esc(n.protocol)}${n.name?' · '+esc(n.name):''}${n.source==='subscription'?' <span class="tag">订阅</span>':''}${n.active?' <span class="tag">当前</span>':''}</span>
    <button type="button" onclick="removeNodeIds.add('${esc(n.id)}');renderNodeList()">删除</button>
  </div>`).join(''):'<p class="hint">还没有节点,在下面粘贴添加</p>';
  $('nodeHint').textContent=rows.length
    ?'链接含密钥不回显;删光所有节点保存后出口自动回落直连':'';
}
function toggleMode(){const m=document.querySelector('input[name=proxy_mode]:checked').value;
  $('box_proxy').style.display=m==='manual'?'block':'none';
  $('box_node').style.display=m==='node'?'block':'none'}
function openForm(id){const p=profiles.find(x=>x.id===id)||{};
  $('formTitle').textContent=id?'编辑环境':'新建环境';
  for(const k of['id','name','group','proxy','lang','timezone','user_agent','note'])
    $('f_'+k).value=p[k]||'';
  formSites=(p.sites&&p.sites.length?p.sites:[{url:'',account:'',source:'manual'}])
    .map(s=>({id:s.id||'',url:s.url||'',account:s.account||'',
              source:s.source==='import'?'import':'manual'}));
  renderSiteRows();
  $('f_node_link').value='';  // 链接含密钥不回填,只用于新增
  $('f_subscription_url').value='';  // 订阅含 token 不回填,留空=不改
  $('f_clear_subscription').checked=false;
  $('subHint').textContent=p.has_subscription
    ?`已保存订阅(${p.subscription_host||''},${p.subscription_node_count} 个节点`
      +(p.subscription_updated_at?`,上次刷新 ${new Date(p.subscription_updated_at*1000).toLocaleString()}`:'')+')'
    :'还没填订阅;填好保存后点「刷新订阅」拉节点';
  $('f_hotkey').value=p.hotkey||'';
  $('f_subscription_auto_hours').value=String(p.subscription_auto_hours||0);
  $('f_route_mode').value=p.route_mode||'';
  $('f_fingerprint').checked=p.fingerprint_enabled!==false;
  $('f_auto_switch').checked=!!p.auto_switch;
  $('f_auto_interval_min').value=p.auto_interval_min||5;
  removeNodeIds=new Set();
  formNodes=(p.nodes||[]).map(n=>({...n}));
  renderNodeList();
  const color=PALETTE.includes(p.color)?p.color:PALETTE[profiles.length%PALETTE.length];
  document.querySelector(`input[name=f_color][value="${color}"]`).checked=true;
  const mode=p.proxy_mode||(p.has_node?'node':(p.proxy?'manual':'none'));
  document.querySelector(`input[name=proxy_mode][value=${mode}]`).checked=true;
  toggleMode();
  $('f_vault_row').style.display=(!id&&vaultInfo.exists)?'block':'none';
  $('f_vault_import').checked=false;
  dlg.showModal()}
async function saveProfile(e){e.preventDefault();
  const body={};for(const k of['name','group','proxy','lang','timezone','user_agent','note'])
    body[k]=$('f_'+k).value.trim();
  body.sites=formSites.filter(s=>s.url.trim())
    .map(s=>({id:s.id||'',url:s.url.trim(),account:s.account.trim(),
              source:s.source==='import'?'import':'manual'}));
  body.color=document.querySelector('input[name=f_color]:checked').value;
  body.proxy_mode=document.querySelector('input[name=proxy_mode]:checked').value;
  body.node_links=$('f_node_link').value;
  body.subscription_url=$('f_subscription_url').value.trim();
  body.clear_subscription=$('f_clear_subscription').checked;
  body.hotkey=$('f_hotkey').value;
  body.subscription_auto_hours=parseInt($('f_subscription_auto_hours').value||'0',10);
  body.route_mode=$('f_route_mode').value;
  body.fingerprint_enabled=$('f_fingerprint').checked;
  body.auto_switch=$('f_auto_switch').checked;
  body.auto_interval_min=parseInt($('f_auto_interval_min').value||'5',10);
  body.remove_node_ids=[...removeNodeIds];
  const actNode=formNodes.find(n=>n.active&&!removeNodeIds.has(n.id));
  if(actNode)body.active_node_id=actNode.id;
  try{const id=$('f_id').value;
    const wantVault=!id&&vaultInfo.exists&&$('f_vault_import').checked;
    const d=await api(id?'/api/profiles/'+id:'/api/profiles',
      {method:id?'PUT':'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    dlg.close();toast('已保存');await load();
    if(wantVault&&d.profile)openVaultUnlock([d.profile.id]);
  }catch(err){toast(err.message)}return false}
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
  try{const d=await api('/api/settings',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({browser_path:$('s_browser_path').value.trim(),
                         core_path:$('s_core_path').value.trim(),
                         route_mode:document.querySelector(
                           'input[name=s_route_mode]:checked').value,
                         custom_direct_domains:$('s_custom_direct').value,
                         custom_proxy_domains:$('s_custom_proxy').value,
                         first_open_ip_check:$('s_first_open_ip_check').checked,
                         ip_check_url:$('s_ip_check_url').value.trim(),
                         ip_check_url2:$('s_ip_check_url2').value.trim(),
                         default_search_engine:$('s_search_engine').value})});
  dlgSettings.close();
  toast('已保存'+(d.restarted?`,${d.restarted} 个运行中环境已切换分流`:'')
    +(d.errors&&d.errors.length?'，有环境切换失败:'+d.errors.join(';'):''));
  load()}catch(err){toast(err.message)}return false}
async function installShortcut(){
  try{const d=await api('/api/settings/install-shortcut',{method:'POST'});toast(d.message)}
  catch(e){toast(e.message)}}
async function updateRulesets(){
  const btn=$('btnRuleset');btn.disabled=true;btn.textContent='更新中…';
  try{const d=await api('/api/rulesets/update',{method:'POST',timeoutMs:70000});
    toast(d.message||(d.ok?'规则集已更新':'规则集更新失败,继续用缓存'));
    if(d.errors&&d.errors.length)toast('有环境重启失败:'+d.errors.join(';'));
  }catch(err){toast('规则集更新失败:'+err.message+'(继续用本地缓存)')}
  finally{btn.disabled=false;btn.textContent='立即更新分流规则集';load()}}
async function importLinks(e){e.preventDefault();
  try{const d=await api('/api/profiles/import',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({links:$('i_links').value,start_url:$('i_start_url').value.trim()})});
    dlgImport.close();$('i_links').value='';
    toast(`导入 ${d.created} 个环境`+(d.errors.length?`,${d.errors.length} 行失败(第 ${d.errors.map(x=>x.line).join('、')} 行)`:''));
    load()}catch(err){toast(err.message)}return false}
function openBulkNodes(){
  const groups=[...new Set(profiles.map(p=>p.group||''))];
  const ordered=sortGroups(groups);
  $('bnEnvs').innerHTML=profiles.length?ordered.map((g,gi)=>{
    const items=profiles.filter(p=>(p.group||'')===g);
    const head=(ordered.length>1||g)?`<label class="checkrow" style="font-weight:700"><input type="checkbox" class="bnGroup" data-gi="${gi}" checked onchange="bulkGroupToggle(${gi},this.checked)">${esc(g||'未分组')}(${items.length} 个)</label>`:'';
    return head+items.map(p=>
      `<label class="checkrow"><input type="checkbox" class="bnEnv" data-gi="${gi}" value="${p.id}" checked onchange="bulkGroupSync(${gi})">${esc(p.name)}${p.running?' · 运行中':''}${p.node_name?' · 当前 '+esc(p.node_name):''}</label>`).join('')
  }).join(''):'<p class="hint">还没有环境,先新建环境</p>';
  $('bnResults').innerHTML='';
  dlgBulkNodes.showModal()}
function bulkGroupToggle(gi,on){
  document.querySelectorAll(`.bnEnv[data-gi="${gi}"]`).forEach(x=>x.checked=on)}
function bulkGroupSync(gi){
  const boxes=[...document.querySelectorAll(`.bnEnv[data-gi="${gi}"]`)];
  const head=document.querySelector(`.bnGroup[data-gi="${gi}"]`);
  if(head)head.checked=boxes.length&&boxes.every(x=>x.checked)}
function closeBulkNodes(){$('bn_text').value='';dlgBulkNodes.close()}
async function bulkNodesApply(btn){
  const ids=[...document.querySelectorAll('.bnEnv:checked')].map(x=>x.value);
  const text=$('bn_text').value.trim();
  const mode=document.querySelector('input[name=bn_mode]:checked').value;
  if(!text){toast('先粘贴节点链接或订阅地址');return}
  if(!ids.length){toast('至少勾选一个环境');return}
  if(mode==='replace'&&!confirm(`替换这 ${ids.length} 个环境的现有节点?\n旧节点会被清掉,运行中的环境立即换新节点(不用关窗口)。`))return;
  btn.disabled=true;btn.textContent='应用中…';
  $('bnResults').innerHTML='<p class="hint">应用中…(订阅要先拉取,运行中环境逐个换核心)</p>';
  try{const d=await api('/api/nodes/bulk-apply',{method:'POST',
      timeoutMs:120000+ids.length*30000,
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({profile_ids:ids,mode,text})});
    $('bn_text').value='';  // 链接含密钥,应用完清空输入框
    const okN=d.results.filter(r=>r.ok).length;
    $('bnResults').innerHTML='<div class="sect">应用结果</div>'
      +(d.bad_lines&&d.bad_lines.length?`<p class="hint">第 ${d.bad_lines.join('、')} 行没认出,已跳过</p>`:'')
      +d.results.map(r=>`<p class="hint">${r.ok?'✔':'✘'} ${esc(r.name)}:${esc(r.message)}</p>`).join('');
    toast(`一键设置完成:${okN}/${d.results.length} 个环境成功`);
  }catch(e){$('bnResults').innerHTML=`<p class="hint">应用失败:${esc(e.message)}</p>`}
  finally{btn.disabled=false;btn.textContent='一键应用';load()}}
function fmtBytes(n){n=+n||0;const u=['B','KB','MB','GB','TB'];let i=0;
  while(n>=1024&&i<4){n/=1024;i++}return (i?n.toFixed(1):n.toFixed(0))+u[i]}
async function copyAccount(id){const p=profiles.find(x=>x.id===id);if(!p||!p.account)return;
  try{await navigator.clipboard.writeText(p.account);toast('账号已复制')}
  catch(e){const t=document.createElement('textarea');t.value=p.account;
    document.body.appendChild(t);t.select();document.execCommand('copy');t.remove();
    toast('账号已复制')}}

async function showLoginSummary(btn){
  btn.disabled=true; const old=btn.textContent; btn.textContent='扫描中…';
  try{
    const j=await api('/api/login-summary');
    const rows=j.rows||[];
    const domainOf=u=>{try{return new URL(u.includes('://')?u:'https://'+u).hostname.replace(/^www\./,'');}catch(e){return (u||'').split('/')[0];}};
    // 以你手动填的网站+账号为主,按域名分类;同一域名+同一账号出现在多个环境=重复冲突
    const byDomain={}, seen={};
    rows.forEach(r=>(r.sites||[]).filter(x=>x.source!=='import').forEach(x=>{
      const d=domainOf(x.url); if(!d) return;
      const acct=(x.account||'').trim();
      (byDomain[d]=byDomain[d]||[]).push({env:r.name,envId:r.id,running:!!r.running,account:acct||'—'});
      if(acct){ const key=d+'|'+acct.toLowerCase();
        (seen[key]=seen[key]||new Set()).add(r.name); }
    }));
    const dupKeys=new Set(Object.entries(seen).filter(([k,v])=>v.size>1).map(([k])=>k));
    const domains=Object.keys(byDomain).sort((a,b)=>byDomain[b].length-byDomain[a].length||a.localeCompare(b));
    const totalAccts=domains.reduce((n,d)=>n+byDomain[d].length,0);
    const runningEnvs=rows.filter(r=>r.running).length;
    const statsHtml=`<div class="board-stats">
      <div class="board-stat"><b>${domains.length}</b><span>域名</span></div>
      <div class="board-stat"><b>${totalAccts}</b><span>已记账号</span></div>
      <div class="board-stat${dupKeys.size?' warn':''}"><b>${dupKeys.size}</b><span>重复冲突</span></div>
      <div class="board-stat"><b>${runningEnvs}</b><span>运行中环境</span></div></div>`;
    const acctLine=(d,x,showDomain)=>{
      const key=d+'|'+x.account.toLowerCase();
      const isDup=dupKeys.has(key);
      return `<div class="acct-line${isDup?' dup':''}" data-search="${esc((d+' '+x.account+' '+x.env).toLowerCase())}" title="点一下切换到「${esc(x.env)}」窗口" onclick="boardSwitch('${x.envId}',this)">
        <span class="dot${x.running?' on':''}"></span>${showDomain?`<span class="chip">${esc(d)}</span>`:''}<span class="acct">${esc(x.account)}</span>
        <span class="env">@ ${esc(x.env)}${x.running?' · 运行中':''}</span>
        ${isDup?`<span class="dupbadge">重复 ×${seen[key].size}</span>`:''}
        <span class="go">⇄ 切换</span></div>`;};
    const domHtml=domains.map(d=>{
      const list=byDomain[d].slice().sort((a,b)=>a.account.localeCompare(b.account,'zh',{numeric:true})||a.env.localeCompare(b.env,'zh',{numeric:true}));
      const dupN=list.filter(x=>dupKeys.has(d+'|'+x.account.toLowerCase())).length;
      return `<section class="board-sec" data-domain="${esc(d)}">
        <div class="board-sec-head"><span class="dom">${esc(d)}</span><span class="cnt">${list.length} 个账号</span>
        ${dupN?`<span class="dupbadge">⚠ ${dupN} 处重复</span>`:''}</div>
        ${list.map(x=>acctLine(d,x)).join('')}</section>`;
    }).join('');
    const envRows=rows.slice().sort((a,b)=>((b.running-a.running)||((b.sites||[]).length-(a.sites||[]).length)||a.name.localeCompare(b.name,'zh')));
    const envHtml=envRows.map(r=>{
      const sites=(r.sites||[]).filter(x=>x.source!=='import');
      return `<section class="board-sec" data-env="${esc((r.name+' '+(r.group||'')+' '+r.logged_in.join(' ')).toLowerCase())}">
        <div class="board-env-head" title="点一下切换到「${esc(r.name)}」窗口" onclick="boardSwitch('${r.id}',this)">
          <span class="dot${r.running?' on':''}" style="width:8px;height:8px;border-radius:50%;background:${r.running?'#22c55e':'#cbd5e1'};flex:none"></span>
          <span class="envname">${esc(r.name)}</span>
          ${r.group?`<span class="hint">(${esc(r.group)})</span>`:''}
          <span class="statuspill${r.running?' on':''}" style="margin-left:auto">${r.running?'运行中':'未启动'}</span></div>
        ${sites.map(x=>acctLine(domainOf(x.url),{env:r.name,envId:r.id,running:!!r.running,account:(x.account||'').trim()||'—'},true)).join('')||'<div class="acct-line" style="cursor:default"><span class="hint">未填账号</span></div>'}
        <div class="board-cookie">Cookie 登录态:${r.logged_in.length?r.logged_in.map(x=>`<span class="chip">${esc(x)}</span>`).join(' '):'—'}</div>
      </section>`;}).join('');
    const dlg=document.createElement('dialog'); dlg.className='wide';
    dlg.innerHTML=`<div class="dlg-head" style="display:flex;align-items:center;gap:6px;padding:16px 22px 12px"><b style="font-size:18px;white-space:nowrap">账号看板</b><input class="search" placeholder="搜索账号/网址/环境" style="margin-left:12px;flex:1" oninput="const q=this.value.trim().toLowerCase();const dlg=this.closest('dialog');dlg.querySelectorAll('.board-sec').forEach(sec=>{const whole=!q||(sec.dataset.domain||sec.dataset.env||'').includes(q);let any=false;sec.querySelectorAll('.acct-line').forEach(el=>{const hit=whole||(el.dataset.search||'').includes(q);el.style.display=hit?'':'none';if(hit)any=true;});sec.style.display=(whole||any)?'':'none';});"><span class="hint">点账号行直接切换到对应环境窗口</span></div>
    <div style="max-height:68vh;overflow:auto;padding:0 22px">
    ${statsHtml}
    ${dupKeys.size?`<p style="color:#b91c1c;margin:8px 0">⚠ ${dupKeys.size} 个账号在多个环境重复填了(红底标出),新加环境前先看这里,别重复登录同一账号。</p>`:'<p class="hint" style="margin:8px 0">没有重复账号,很好。</p>'}
    <h4 style="margin:12px 0 2px">按网址分类</h4>
    ${domHtml||'<p class="hint">还没填任何网站账号</p>'}
    <h4 style="margin:16px 0 2px">按环境</h4>
    ${envHtml}
    </div>
    <div class="dlg-foot" style="padding:12px 22px"><button class="btn-ghost" onclick="this.closest('dialog').close()">关闭</button></div>`;
    document.body.appendChild(dlg); dlg.showModal();
    dlg.addEventListener('close',()=>dlg.remove());
  }catch(e){ alert('账号看板失败:'+e.message); }
  btn.disabled=false; btn.textContent=old;
}
function boardSwitch(id,el){
  const dlg=el.closest('dialog'); if(dlg)dlg.close();
  switchTo(id);
}
async function shutdownApp(){
  if(!confirm('彻底退出?所有环境窗口、节点核心和管理器都会关闭。\n(升级覆盖新版前请先退出,关页面不算退出)'))return;
  const page=(title,body)=>{document.body.innerHTML='<div style="max-width:560px;margin:18vh auto;padding:40px 32px;background:#fff;border:1px solid #e5e7eb;border-radius:20px;text-align:center;font-family:Microsoft YaHei,PingFang SC,system-ui,sans-serif"><h1 style="font-size:24px;margin-bottom:14px">'+title+'</h1><p style="color:#6b7280;line-height:1.9">'+body+'</p></div>'};
  page('正在彻底退出…','正在关闭所有环境窗口、节点核心和管理器,请稍等几秒。');
  try{await api('/api/shutdown',{method:'POST',timeoutMs:5000})}catch(e){}
  // 后端真退了健康检查才会连不上;连得上就还没退完,不先报喜
  const deadline=Date.now()+40000;
  while(Date.now()<deadline){
    await new Promise(r=>setTimeout(r,800));
    try{await api('/api/health',{timeoutMs:2000})}
    catch(e){
      page('已彻底退出','环境窗口、节点核心和管理器都已关闭,不再占文件。<br>现在可以覆盖升级新版;重新使用双击 start_windows.bat。');
      return}}
  page('退出还没完成','后台可能还在收尾。等半分钟刷新本页;还打得开就双击包里的 stop_windows.bat 彻底关闭。')}
async function tileWindows(btn){btn.disabled=true;
  try{const d=await api('/api/windows/tile',{method:'POST'});toast(d.message)}
  catch(e){toast(e.message)}btn.disabled=false}
document.addEventListener('keydown',async e=>{
  if(!e.ctrlKey||!e.altKey||e.metaKey)return;
  if(!/^[1-9]$/.test(e.key))return;
  const tag=(document.activeElement||{}).tagName;
  if(tag==='INPUT'||tag==='TEXTAREA'||tag==='SELECT')return;
  if(document.querySelector('dialog[open]'))return;
  const p=profiles.find(x=>x.hotkey===e.key);
  if(!p)return;
  e.preventDefault();
  try{if(p.running){const d=await api(`/api/profiles/${p.id}/focus`,{method:'POST'});
      toast(d.focused?('已切到「'+p.name+'」'):('「'+p.name+'」已在运行'))}
    else{await api(`/api/profiles/${p.id}/launch`,{method:'POST'});
      toast('已启动「'+p.name+'」');setTimeout(load,600)}}
  catch(err){toast(err.message)}});
// 弹窗拖动:拖标题栏移动,双击回居中;位置夹在窗口内(标题栏始终可见)
// 用 window 级 pointermove/up,不依赖 setPointerCapture(它抛错会中断监听注册,导致拖不动)
function centerDialog(d){d.style.position='';d.style.left='';d.style.top='';d.style.right='';d.style.bottom='';d.style.margin=''}
document.querySelectorAll('dialog').forEach(d=>{
  const head=d.querySelector('.dlg-head');if(!head)return;
  head.addEventListener('dblclick',e=>{if(!e.target.closest('button,select,input'))centerDialog(d)});
  head.addEventListener('pointerdown',e=>{
    if(e.button!==0||e.target.closest('button,select,input,textarea,a'))return;
    const r=d.getBoundingClientRect();
    d.style.position='fixed';d.style.margin='0';
    d.style.right='auto';d.style.bottom='auto';
    d.style.left=r.left+'px';d.style.top=r.top+'px';
    const dx=e.clientX-r.left,dy=e.clientY-r.top;
    const move=ev=>{
      const w=d.offsetWidth;
      d.style.left=Math.min(Math.max(ev.clientX-dx,-w+140),innerWidth-140)+'px';
      d.style.top=Math.min(Math.max(ev.clientY-dy,0),innerHeight-56)+'px'};
    const up=()=>{removeEventListener('pointermove',move);
      removeEventListener('pointerup',up);
      removeEventListener('pointercancel',up)};
    addEventListener('pointermove',move);
    addEventListener('pointerup',up);
    addEventListener('pointercancel',up);
    try{head.setPointerCapture(e.pointerId)}catch(_){}
    e.preventDefault()});
  d.addEventListener('close',()=>centerDialog(d));  // 下次打开回居中
});
addEventListener('resize',()=>document.querySelectorAll('dialog[open]').forEach(d=>{
  if(!d.style.left)return;const r=d.getBoundingClientRect();
  d.style.left=Math.min(Math.max(r.left,-d.offsetWidth+140),innerWidth-140)+'px';
  d.style.top=Math.min(Math.max(r.top,0),innerHeight-56)+'px'}));
load();setInterval(load,5000);
</script></body></html>
"""


def main():
    global _server
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    PROFILES_ROOT.mkdir(parents=True, exist_ok=True)
    existing = probe_existing_instance()
    if existing is not None:
        url = f"http://{HOST}:{PORT}/"
        print(f"检测到旧实例已在运行(版本 v{existing or '未知'}),不重复启动。")
        print("想升级新版:先在旧界面点工具栏「退出」,或双击 stop_windows.bat,")
        print("等它彻底退出后再双击 start_windows.bat。")
        if os.environ.get("XPB_NO_BROWSER") != "1":
            webbrowser.open(url)
        return
    try:
        server = ThreadingHTTPServer((HOST, PORT), Handler)
    except OSError as e:
        print(f"端口 {PORT} 被占用,启动不了:{e}")
        print("若是本工具旧实例没退干净,双击 stop_windows.bat 彻底关闭后再启动。")
        return
    _server = server
    threading.Thread(target=watch_subscription_refresh, daemon=True).start()
    threading.Thread(target=watch_rulesets, daemon=True).start()
    try:
        with _lock:
            maybe_update_rulesets_async(load_store())
    except Exception:
        pass
    threading.Thread(target=watch_global_hotkeys, daemon=True).start()
    ensure_shortcut_async()  # 桌面/开始菜单没快捷方式就静默补建
    url = f"http://{HOST}:{PORT}/"
    print(f"{APP_NAME} v{VERSION} 已启动:{url}")
    print("退出请点管理页工具栏「退出」(或双击 stop_windows.bat),只关页面/黑窗口后台还在。数据目录:", DATA_DIR)
    if os.environ.get("XPB_NO_BROWSER") != "1":
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        shutdown_all(exit_process=False)


if __name__ == "__main__":
    main()
