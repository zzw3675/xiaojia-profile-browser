#!/usr/bin/env python3
"""自检:用临时数据目录 + 假浏览器/假核心脚本验证接口、启动命令拼接、
节点链接解析与核心联动启停。运行:python3 test_selfcheck.py"""
import base64
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
PORT = "18799"
TOKEN = "test-token-123"


def call(method, path, body=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{PORT}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "X-XPB-Token": TOKEN})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())


FAKE_UUID = "11111111-2222-3333-4444-555555555555"
FAKE_VLESS = (f"vless://{FAKE_UUID}@example.com:443?security=reality"
              "&sni=www.microsoft.com&fp=chrome&pbk=FAKEPBK&sid=ab12"
              "&flow=xtls-rprx-vision&type=tcp#美国节点")


def unit_tests():
    sys.path.insert(0, str(HERE))
    os.environ.setdefault("XPB_DATA_DIR", tempfile.mkdtemp(prefix="xpb-unit-"))
    import app
    cases = [
        FAKE_VLESS,
        f"vless://{FAKE_UUID}@cdn.example.com:443?security=tls&type=ws&host=cdn.example.com&path=%2Fws#WS",
        "trojan://fakepass@example.com:8443?sni=example.com&type=grpc&serviceName=gun#日本",
        "ss://" + base64.urlsafe_b64encode(b"aes-256-gcm:fakepass").decode().rstrip("=")
        + "@example.com:8388#新加坡",
        "ss://2022-blake3-aes-128-gcm:" + base64.b64encode(b"0123456789abcdef").decode()
        + "@example.com:8389#SS2022",
        "ss://" + base64.urlsafe_b64encode(b"aes-128-gcm:fakepass@example.com:8388").decode() + "#旧式",
        "hysteria2://fakepass@example.com:443?sni=example.com&obfs=salamander&obfs-password=fake&insecure=1#Hy2",
    ]
    for link in cases:
        node = app.parse_node_link(link)
        assert node["server"] == "example.com" or node["server"].endswith("example.com")
        cfg = app.build_singbox_config(node, 10801)
        assert cfg["inbounds"][0]["listen"] == "127.0.0.1"
        assert cfg["inbounds"][0]["listen_port"] == 10801
        if node["protocol"] == "hysteria2":
            assert cfg["outbounds"][0]["obfs"]["type"] == "salamander"
            try:
                app.build_xray_config(node, 10802)
                raise AssertionError("xray 不该支持 hy2")
            except ValueError:
                pass
        else:
            xcfg = app.build_xray_config(node, 10802)
            assert xcfg["inbounds"][0]["listen"] == "127.0.0.1"
    reality = app.build_singbox_config(app.parse_node_link(FAKE_VLESS), 10801)
    assert reality["outbounds"][0]["tls"]["reality"]["public_key"] == "FAKEPBK"
    # ---- v0.6.0 分流:三种模式 + 自定义规则优先 + DNS 分流
    _node = app.parse_node_link(FAKE_VLESS)
    _g = app.build_singbox_config(_node, 10801, "global")
    assert _g["route"]["final"] == "proxy" and "rules" not in _g["route"]
    assert "dns" not in _g, "纯全局不该带 DNS 分流(保持旧行为)"
    _b = app.build_singbox_config(
        _node, 10801, "bypass_cn", ["mycompany.com"], ["google.com"],
        ruleset_paths={"geosite-cn": "/tmp/geosite-cn.srs",
                       "geoip-cn": "/tmp/geoip-cn.srs"})
    assert _b["route"]["final"] == "proxy"
    _outs = [r.get("outbound") for r in _b["route"]["rules"]]
    # 自定义走节点最先,其次自定义直连,再默认规则集/兜底
    assert _outs[1] == "proxy" and _outs[2] == "direct", _b["route"]["rules"]
    assert _b["route"]["rules"][1]["domain_suffix"] == ["google.com"]
    assert _b["route"]["rules"][2]["domain_suffix"] == ["mycompany.com"]
    assert {r["tag"] for r in _b["route"]["rule_set"]} == {"geosite-cn", "geoip-cn"}
    assert any(r.get("rule_set") == ["geosite-cn"] and r["outbound"] == "direct"
               for r in _b["route"]["rules"])
    assert any(r.get("ip_is_private") for r in _b["route"]["rules"])
    assert _b["dns"]["final"] == "remote"
    assert _b["route"]["default_domain_resolver"] == "local"
    _dns = {tuple(r.get("domain_suffix", [])): r["server"]
            for r in _b["dns"]["rules"] if r.get("domain_suffix")}
    assert _dns[("google.com",)] == "remote"
    assert _dns[("mycompany.com",)] == "local"
    _d = app.build_singbox_config(_node, 10801, "direct", [], ["google.com"])
    assert _d["route"]["final"] == "direct"
    assert _d["route"]["rules"][1]["outbound"] == "proxy", "全部直连时自定义走节点仍生效"
    _xb = app.build_xray_config(_node, 10802, "bypass_cn",
                                ["mycompany.com"], ["google.com"], xray_geo=True)
    _xr = _xb["routing"]["rules"]
    assert _xr[0]["outboundTag"] == "proxy" and "domain:google.com" in _xr[0]["domain"]
    assert _xr[1]["outboundTag"] == "direct"
    assert any("geosite:cn" in (r.get("domain") or []) for r in _xr)
    assert _xr[-1]["outboundTag"] == "proxy"
    assert app.route_mode_of({}) == "global"
    assert app.route_mode_of({"route_mode": "bypass_cn"}) == "bypass_cn"
    assert app.route_mode_of({"route_mode": "bypass_cn"},
                             {"route_mode": "direct"}) == "direct"
    assert app.route_mode_of({"route_mode": "bogus"}) == "global"
    assert app.sanitize_domains(
        "https://WWW.Example.com/path\n*.foo.cn, bar.com\n#注释\nbar.com") == \
        ["www.example.com", "foo.cn", "bar.com"]
    try:
        app.sanitize_domains("不是域名!!")
        raise AssertionError("坏域名没报错")
    except ValueError:
        pass
    # 规则集下载/缓存:假拉取校验 SRS 魔数并落盘,坏内容不覆盖
    import tempfile as _tf
    _old_data = app.DATA_DIR
    app.DATA_DIR = Path(_tf.mkdtemp(prefix="xpb-rules-"))
    try:
        _res = app.download_rulesets(fetch_fn=lambda url: b"SRS\x01" + b"x" * 2000)
        assert _res["ok"] and all(r["source"] == "cache"
                                  for r in _res["rulesets"]), _res
        _res2 = app.download_rulesets(fetch_fn=lambda url: b"<html>404</html>")
        assert not _res2["ok"]
        assert all(r["available"] for r in app.rulesets_status()), "坏下载不该毁缓存"
        # v0.6.5:规则集更新总时限——慢 fetch 到点报错不卡死,结果有记录
        import time as _t2
        _t0 = _t2.time()
        _res3 = app.download_rulesets(
            fetch_fn=lambda url: _t2.sleep(5) or b"SRS" + b"x" * 2000,
            deadline_s=1)
        assert _t2.time() - _t0 < 8, "超时应尽快返回不卡死"
        assert _res3["ok"] is False and app._ruleset_last["ok"] is False
        assert app._ruleset_updating is False, "更新标志应复位"
        assert "dlgSettings').open" in app.INDEX_HTML, "轮询不该覆盖设置表单"
        assert "s_first_open_ip_check" in app.INDEX_HTML
        assert "s_ip_check_url" in app.INDEX_HTML
        assert "s_ip_check_url2" in app.INDEX_HTML
        assert "ruleset_last" in app.INDEX_HTML
    finally:
        app.DATA_DIR = _old_data
    assert reality["outbounds"][0]["flow"] == "xtls-rprx-vision"
    for bad in ["http://example.com", "vless://@example.com:443",
                "trojan://pass@example.com", "ss://@@"]:
        try:
            app.parse_node_link(bad)
            raise AssertionError(f"坏链接没报错:{bad}")
        except ValueError:
            pass
    # ---- v0.6.0 指纹伪装:同种子一致、不同环境不同、默认开、种子不回显
    _fa = {"id": "a", "fingerprint_seed": "seed-a"}
    _fb = {"id": "b", "fingerprint_seed": "seed-b"}
    assert app.fingerprint_script(_fa) == app.fingerprint_script(_fa)
    assert app.fingerprint_script(_fa) != app.fingerprint_script(_fb)
    for _k in ("getImageData", "toDataURL", "37445", "37446",
               "getFloatFrequencyData", "getChannelData",
               "hardwareConcurrency", "deviceMemory", "fonts.check",
               "availWidth"):
        assert _k in app.fingerprint_script(_fa), _k
    _fp = app.sanitize_profile({"name": "指纹环境"})
    assert _fp["fingerprint_enabled"] is True and _fp["fingerprint_seed"]
    _pub = app.public_profile(_fp)
    assert "fingerprint_seed" not in _pub and _pub["fingerprint_enabled"]
    _fp2 = app.sanitize_profile({"fingerprint_enabled": False}, existing=_fp)
    assert _fp2["fingerprint_enabled"] is False
    assert _fp2["fingerprint_seed"] == _fp["fingerprint_seed"], "种子应保持不变"
    # ---- v0.6.8/v0.6.10 启动验 IP:每次启动只开检测页,不开起始网址
    assert app.ip_check_settings({}) == (
        True, ["https://ip.sb", "https://ipinfo.io/json"])
    assert app.ip_check_settings(
        {"first_open_ip_check": False, "ip_check_url": "ip.example.com",
         "ip_check_url2": ""}
    ) == (False, ["https://ip.example.com"])
    assert app.ip_check_settings(
        {"ip_check_url": "", "ip_check_url2": ""})[1] == ["https://ip.sb"]
    # v0.6.11:旧默认 ipinfo.io 首页自动迁移到 /json,自填地址不迁移
    for _old in ("https://ipinfo.io", "https://ipinfo.io/",
                 "http://ipinfo.io", "ipinfo.io"):
        assert app.ip_check_settings(
            {"ip_check_url2": _old})[1][1] == "https://ipinfo.io/json", _old
    assert app.migrate_ip_check_url2(
        "https://ipinfo.io/8.8.8.8") == "https://ipinfo.io/8.8.8.8"
    assert app.migrate_ip_check_url2("") == ""
    assert app.sanitize_ip_check_url("") == "https://ip.sb"
    assert app.sanitize_ip_check_url("example.com/ip") == "https://example.com/ip"
    try:
        app.sanitize_ip_check_url("javascript:alert(1)")
        raise AssertionError("坏检测页地址应被拒绝")
    except ValueError:
        pass
    _new = app.sanitize_profile({"name": "首开", "start_url": "hark.com"})
    assert _new["first_open_done"] is False
    _edited = app.sanitize_profile({"name": "首开改名"}, existing=_new)
    assert _edited["first_open_done"] is False, "编辑保存不该重置旧标记"
    _old = app.sanitize_profile(
        {"name": "老环境改名"},
        existing={"id": "old1", "name": "老环境", "start_url": "hark.com"})
    assert _old["first_open_done"] is True, "旧标记兼容保留"
    # ---- v0.6.9 退出清扫残留:只认本工具自己的进程,不误杀
    _base = r"C:\Tools\xiaojia-profile-browser"
    _data = _base + r"\data"
    _procs = [
        # 本目录旧后端(不在册) -> 杀
        {"ProcessId": 101, "Name": "python.exe",
         "ExecutablePath": _base + r"\python\python.exe",
         "CommandLine": f'"{_base}\\python\\python.exe" "{_base}\\app.py"'},
        # 自己 -> 不杀
        {"ProcessId": 999, "Name": "python.exe",
         "ExecutablePath": _base + r"\python\python.exe",
         "CommandLine": f'"{_base}\\app.py"'},
        # 用户其他 Python -> 不杀
        {"ProcessId": 102, "Name": "python.exe",
         "ExecutablePath": r"C:\Python312\python.exe",
         "CommandLine": r'"C:\Python312\python.exe" C:\work\mine.py'},
        # 本目录 sing-box 核心残留 -> 杀
        {"ProcessId": 103, "Name": "sing-box.exe",
         "ExecutablePath": _base + r"\bin\sing-box.exe",
         "CommandLine": f'sing-box run -c "{_data}\\cores\\x.json"'},
        # 别处 sing-box(用户自己的)-> 不杀
        {"ProcessId": 104, "Name": "sing-box.exe",
         "ExecutablePath": r"D:\proxy\sing-box.exe",
         "CommandLine": r"sing-box run -c D:\proxy\config.json"},
        # 环境窗口(user-data-dir 在本工具 data/profiles)-> 杀
        {"ProcessId": 105, "Name": "chrome.exe",
         "ExecutablePath": r"C:\Program Files\Google\Chrome\chrome.exe",
         "CommandLine": f'chrome --user-data-dir="{_data}\\profiles\\abc"'},
        # 用户日常 Chrome -> 不杀
        {"ProcessId": 106, "Name": "chrome.exe",
         "ExecutablePath": r"C:\Program Files\Google\Chrome\chrome.exe",
         "CommandLine": "chrome --profile-directory=Default"},
        # Edge 环境窗口 -> 杀;无关进程 -> 不杀
        {"ProcessId": 107, "Name": "msedge.exe", "ExecutablePath": "",
         "CommandLine": f'msedge --user-data-dir="{_data}\\profiles\\def"'},
        {"ProcessId": 108, "Name": "notepad.exe", "ExecutablePath": "",
         "CommandLine": "notepad"},
        {"ProcessId": "bad", "Name": "python.exe",
         "ExecutablePath": _base + r"\python\python.exe", "CommandLine": ""},
    ]
    assert app._orphan_pids(_procs, base_dir=_base, data_dir=_data,
                            own_pid=999) == [101, 103, 105, 107], \
        app._orphan_pids(_procs, base_dir=_base, data_dir=_data, own_pid=999)
    assert app._orphan_pids([], base_dir=_base, data_dir=_data) == []
    assert app._orphan_pids(None, base_dir=_base, data_dir=_data) == []

    class _FakeProc:
        def poll(self): return None
    _orig_launch = {k: getattr(app, k) for k in
                    ("resolve_browser", "save_store")}
    _orig_popen = app.subprocess.Popen
    _saved = []
    try:
        app.resolve_browser = lambda store: "chrome"
        app.save_store = lambda store: _saved.append(store)
        app.subprocess.Popen = lambda cmd, **kw: _FakeProc()

        def _launch(store, prof, override=""):
            cmd = app.launch_profile(store, prof,
                                     start_url_override=override)
            entry = app._running.pop(prof["id"], None)
            if entry and entry.get("stop_event"):
                entry["stop_event"].set()
            return cmd

        _store = {"profiles": [_new]}
        _cmd = _launch(_store, _new)
        assert "https://ip.sb" in _cmd and "https://ipinfo.io/json" in _cmd, _cmd
        assert not any("hark.com" in c for c in _cmd), _cmd
        _cmd = _launch(_store, _new)  # v0.6.10:第二次启动照样先验 IP
        assert "https://ip.sb" in _cmd and "https://ipinfo.io/json" in _cmd, _cmd
        assert not any("hark.com" in c for c in _cmd), _cmd
        # 已有/老环境(无标记)每次启动也先验 IP,不开起始网址
        _legacy = {"id": "legacy1", "name": "老", "start_url": "hark.com",
                   "proxy_mode": "none", "first_open_done": True}
        _cmd = _launch({"profiles": [_legacy]}, _legacy)
        assert "https://ip.sb" in _cmd, _cmd
        assert not any("hark.com" in c for c in _cmd), _cmd
        # 设置关掉:启动直接开起始网址
        _off = app.sanitize_profile({"name": "关", "start_url": "hark.com"})
        _cmd = _launch({"profiles": [_off], "first_open_ip_check": False}, _off)
        assert "https://hark.com" in _cmd, _cmd
        assert "https://ip.sb" not in _cmd, _cmd
        # 自定义检测页
        _custom = app.sanitize_profile({"name": "自定义", "start_url": "hark.com"})
        _cmd = _launch({"profiles": [_custom],
                        "ip_check_url": "https://example.com/ip",
                        "ip_check_url2": "https://example.org/ip"}, _custom)
        assert "https://example.com/ip" in _cmd, _cmd
        assert "https://example.org/ip" in _cmd, _cmd
        # 显式打开网站/密码导入页不拦截
        _exp = app.sanitize_profile({"name": "显式", "start_url": "hark.com"})
        _cmd = _launch({"profiles": [_exp]}, _exp,
                       override=app.PASSWORD_IMPORT_URL)
        assert app.PASSWORD_IMPORT_URL in _cmd
        assert "https://ip.sb" not in _cmd, _cmd
        # 克隆环境启动同样先验 IP
        _clone_store = {"profiles": [_old]}
        _clone = app.clone_profile(_clone_store, _old)
        _cmd = _launch(_clone_store, _clone)
        assert "https://ip.sb" in _cmd, _cmd
        # 「验IP」未运行:启动只开两个检测页(关了开关也验,手动操作)
        _chk = app.sanitize_profile({"name": "验", "start_url": "hark.com"})
        _launched, _msg = app.open_ip_check(
            {"profiles": [_chk], "first_open_ip_check": False}, _chk)
        _entry = app._running.pop(_chk["id"], None)
        if _entry and _entry.get("stop_event"):
            _entry["stop_event"].set()
        assert _launched and "IP" in _msg
        # 「验IP」运行中:现有窗口新开两个标签,不开起始网址
        _opened = []
        class _Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b"{}"
        _orig_urlopen = app.urllib.request.urlopen
        app.urllib.request.urlopen = lambda req, timeout=5: (
            _opened.append(req.full_url), _Resp())[1]
        try:
            app._running[_chk["id"]] = {
                "proc": _FakeProc(), "debug_port": 29999,
                "started_at": app.time.time(), "cdp_checked_at": 0}
            _launched, _msg = app.open_ip_check({"profiles": [_chk]}, _chk)
        finally:
            app.urllib.request.urlopen = _orig_urlopen
            app._running.pop(_chk["id"], None)
        assert not _launched and len(_opened) == 2, _opened
        assert any("ip.sb" in u for u in _opened), _opened
        assert any("ipinfo.io" in u for u in _opened), _opened
        assert not any("hark.com" in u for u in _opened), _opened
        assert "验IP" in app.INDEX_HTML and "check-ip" in app.INDEX_HTML
    finally:
        for _k, _v in _orig_launch.items():
            setattr(app, _k, _v)
        app.subprocess.Popen = _orig_popen
    # 旧实例探测:本工具页面返回版本号,没服务返回 None
    import threading as _th
    from http.server import BaseHTTPRequestHandler as _H, ThreadingHTTPServer as _S
    class _Fake(_H):
        def log_message(self, *a): pass
        def do_GET(self):
            body = "<title>小葭多账号隔离浏览器 v0.5.0</title>".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
    _srv = _S(("127.0.0.1", 0), _Fake)
    _th.Thread(target=_srv.serve_forever, daemon=True).start()
    assert app.probe_existing_instance(_srv.server_address[1]) == "0.5.0"
    _srv.shutdown()
    assert app.probe_existing_instance(1) is None
    # 浏览器识别 + 快捷方式解析(非 .lnk 原样返回)
    assert app.browser_label(r"C:\Program Files\Google\Chrome\Application\chrome.exe") == "Google Chrome"
    assert app.browser_label(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe") == "Microsoft Edge"
    assert app.browser_label("/usr/bin/chromium") == "Chromium"
    assert app.browser_label("") == ""
    assert app.resolve_shortcut(r"C:\x\chrome.exe") == r"C:\x\chrome.exe"
    # 密码导入(v0.5.4):启动带 PasswordImport 开关;备注合并只认
    # url/account,多传的 password 字段绝不落盘;去重+上限
    _cmd = app.build_command("chrome", {"id": "pwtest", "start_url": ""}, 9999)
    assert "--enable-features=PasswordImport" in _cmd, _cmd
    assert app.PASSWORD_IMPORT_URL == "chrome://password-manager/settings"
    _pw = {"id": "pw1", "name": "密码环境", "start_url": "hark.com",
           "account": "a@x.com"}
    _added, _skipped = app.merge_password_sites(_pw, [
        {"url": "https://github.com", "account": "wz",
         "password": "SECRET_PW_SHOULD_NOT_SAVE"},
        {"url": "hark.com", "account": "a@x.com"},          # 与已有重复
        {"url": "", "account": "nobody"},                    # 空 url
        {"url": "https://example.com", "account": "b@x.com",
         "password": "ANOTHER_SECRET"},
    ] + [{"url": f"https://s{i}.example.com", "account": "u"}
         for i in range(30)])
    assert _added == 32, (_added, _skipped)  # v0.6.5 导入行上限 100,不再挤手动行
    assert len(_pw["sites"]) == 33
    assert _pw["sites"][0]["source"] == "manual"
    assert all(x["source"] == "import" for x in _pw["sites"][1:])
    _dump = json.dumps(_pw)
    assert "SECRET_PW" not in _dump and "ANOTHER_SECRET" not in _dump
    assert "password" not in _dump
    # ---- v0.6.2 公用密码池:校验/结果判定/临时文件覆写删除/分发不落盘
    _csv = ("name,url,username,password\n"
            "GitHub,https://github.com,wz,POOL_SECRET_1\n"
            "Hark,https://hark.com,wz@x.com,POOL_SECRET_2\n")
    assert app._pw_csv_validate(_csv) == 2
    for _bad in ("", "a,b,c\n1,2,3\n", "name,url,username,password\n"):
        try:
            app._pw_csv_validate(_bad)
            raise AssertionError("坏 CSV 应被拒绝")
        except ValueError:
            pass
    assert app._pw_import_result("已导入 2 个密码") == "ok"
    assert app._pw_import_result("2 passwords imported") == "ok"
    assert app._pw_import_result("导入失败:文件格式不正确") == "fail"
    assert app._pw_import_result("导入密码 导出密码") is None
    # 分发:假启动+假 CDP 导入,验证临时 CSV 分发时存在、完后删除,
    # 密码不进 store/结果,备注只生成网站+账号
    _pool_store = {"profiles": [
        {"id": "pool1", "name": "池环境1", "start_url": "hark.com"},
        {"id": "pool2", "name": "池环境2", "start_url": "hark.com"}]}
    _seen_tmp = {}
    _orig = {k: getattr(app, k) for k in
             ("launch_profile", "is_running", "_cdp_import_passwords",
              "resolve_browser", "browser_label", "save_store",
              "stop_profile")}
    _events = []
    try:
        app.resolve_browser = lambda store: "chrome"
        app.browser_label = lambda p: "Google Chrome"
        app.is_running = lambda pid: False
        app.save_store = lambda store: None
        def _fake_launch(store, profile, start_url_override=""):
            _events.append(("launch", profile["id"]))
            app._running[profile["id"]] = {"debug_port": 1}
        def _fake_stop(pid):
            _events.append(("stop", pid))
            app._running.pop(pid, None)
            return True
        app.stop_profile = _fake_stop
        def _fake_cdp(debug_port, csv_path, timeout=60):
            _events.append(("import", debug_port))
            _seen_tmp["path"] = str(csv_path)
            _seen_tmp["content"] = Path(csv_path).read_text(encoding="utf-8")
            return "ok", "已自动导入"
        app.launch_profile = _fake_launch
        app._cdp_import_passwords = _fake_cdp
        _out = app.distribute_password_pool(
            _pool_store, _csv, ["pool1", "pool2"],
            sites=[{"url": "https://github.com", "account": "wz",
                    "password": "POOL_SECRET_1"}])
    finally:
        for _k, _v in _orig.items():
            setattr(app, _k, _v)
        app._running.pop("pool1", None)
        app._running.pop("pool2", None)
    assert _out["rows"] == 2
    assert [r["status"] for r in _out["results"]] == ["ok", "ok"], _out
    assert "POOL_SECRET" in _seen_tmp["content"]  # 分发时临时文件确有内容
    assert not Path(_seen_tmp["path"]).exists(), "临时 CSV 分发完必须删除"
    assert not list((app.DATA_DIR / "tmp").glob("pwpool-*.csv")), "临时目录不该留明文"
    _dump = json.dumps(_pool_store) + json.dumps(_out)
    assert "POOL_SECRET" not in _dump, "密码绝不进配置/结果"
    assert _pool_store["profiles"][0]["sites"][-1]["account"] == "wz"
    # v0.6.13:严格串行 打开->导入->关窗->下一个,不堆窗口
    assert _events == [("launch", "pool1"), ("import", 1), ("stop", "pool1"),
                       ("launch", "pool2"), ("import", 1), ("stop", "pool2")], _events
    assert all("窗口已自动关闭" in r["message"] for r in _out["results"])
    _prog = app.pw_distribute_progress()
    assert _prog["done"] and not _prog["active"] and _prog["total"] == 2
    assert len(_prog["results"]) == 2 and "POOL_SECRET" not in json.dumps(_prog)
    # v0.6.13:原本运行中不关;manual 保留窗口;fail 关窗且跳过继续
    _pool_store2 = {"profiles": [
        {"id": "run1", "name": "运行中", "start_url": "hark.com"},
        {"id": "man1", "name": "需手动", "start_url": "hark.com"},
        {"id": "bad1", "name": "会失败", "start_url": "hark.com"},
        {"id": "ok1", "name": "最后成功", "start_url": "hark.com"}]}
    _events2, _cdp_calls = [], []
    _orig2 = {k: getattr(app, k) for k in
              ("launch_profile", "is_running", "_cdp_import_passwords",
               "resolve_browser", "browser_label", "save_store",
               "stop_profile")}
    try:
        app.resolve_browser = lambda store: "chrome"
        app.browser_label = lambda p: "Google Chrome"
        app.save_store = lambda store: None
        app.is_running = lambda pid: pid == "run1"
        app._running["run1"] = {"debug_port": 9}
        def _launch2(store, profile, start_url_override=""):
            _events2.append(("launch", profile["id"]))
            app._running[profile["id"]] = {"debug_port": 2}
        def _stop2(pid):
            _events2.append(("stop", pid))
            app._running.pop(pid, None)
            return True
        def _cdp2(debug_port, csv_path, timeout=60):
            _cdp_calls.append(debug_port)
            return [("ok", "已自动导入"), ("manual", "请手动导入"),
                    ("fail", "导入失败"), ("ok", "已自动导入")][len(_cdp_calls) - 1]
        app.launch_profile = _launch2
        app.stop_profile = _stop2
        app._cdp_import_passwords = _cdp2
        # 运行中环境走 /json/new 开标签,假 urlopen 拦住真请求
        _orig_urlopen = app.urllib.request.urlopen
        class _FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b"{}"
        app.urllib.request.urlopen = lambda req, timeout=5: _FakeResp()
        try:
            _out2 = app.distribute_password_pool(
                _pool_store2, _csv, ["run1", "man1", "bad1", "ok1"])
        finally:
            app.urllib.request.urlopen = _orig_urlopen
    finally:
        for _k, _v in _orig2.items():
            setattr(app, _k, _v)
        for _pid in ("run1", "man1", "bad1", "ok1"):
            app._running.pop(_pid, None)
    assert [r["status"] for r in _out2["results"]] == ["ok", "manual", "fail", "ok"], _out2
    # run1 不关、man1 保留、bad1/ok1 关;且关窗在开下一个之前
    assert _events2 == [("launch", "man1"), ("launch", "bad1"), ("stop", "bad1"),
                        ("launch", "ok1"), ("stop", "ok1")], _events2
    assert "保持运行" in _out2["results"][0]["message"]
    assert "窗口保留" in _out2["results"][1]["message"]
    assert "窗口已自动关闭" in _out2["results"][2]["message"]
    _prog2 = app.pw_distribute_progress()
    assert _prog2["done"] and _prog2["total"] == 4 and _prog2["current"] == 4
    # ---- v0.6.4 加密密码池:主密码+动态码双重解锁
    # AEAD RFC 8439 官方向量 + TOTP RFC 6238 向量
    _k = bytes.fromhex(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    _nonce = bytes.fromhex("070000004041424344454647")
    _aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    _pt = (b"Ladies and Gentlemen of the class of '99: If I could offer "
           b"you only one tip for the future, sunscreen would be it.")
    _otk = app._chacha20_block(_k, 0, _nonce)[:32]
    _ct = app._chacha20_xor(_k, _nonce, _pt, counter=1)
    import struct as _st
    _mac = (_aad + b"\0" * 4 + _ct + b"\0" * ((16 - len(_ct) % 16) % 16)
            + _st.pack("<QQ", len(_aad), len(_ct)))
    assert app._poly1305_mac(_otk, _mac).hex() == \
        "1ae10b594f09e26a7e902ecbd0600691"
    assert app._aead_decrypt(
        _k, _nonce, _ct, bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691"),
        _aad) == _pt
    assert app._totp_code(b"12345678901234567890", 1, digits=8) == "94287082"
    assert app._totp_code(b"12345678901234567890", 1) == "287082"
    # 建池/解锁全流程(固定时间步,临时数据目录)
    _old_data2 = app.DATA_DIR
    app.DATA_DIR = Path(tempfile.mkdtemp(prefix="xpb-vault-"))
    app._vault_fail.update(count=0, locked_until=0.0)
    try:
        _now = 1_700_000_000  # 固定时间
        _gen = app.vault_new_totp_secret()
        _secret = app._totp_secret_from_b32(_gen["secret"])
        _code = app._totp_code(_secret, int(_now // 30))
        _vcsv = ("name,url,username,password\n"
                 "GitHub,https://github.com,wz,VAULT_SECRET_1\n"
                 "Hark,https://hark.com,wz@x.com,VAULT_SECRET_2\n")
        # 错动态码建不了池;主密码太短也不行
        for _args in ((_vcsv, "master-pass-1", _gen["secret"], "000000"),
                      (_vcsv, "short", _gen["secret"], _code)):
            try:
                app.create_vault(*_args, now=_now)
                raise AssertionError("坏建池应被拒绝")
            except ValueError:
                pass
        _stt = app.create_vault(
            _vcsv, "master-pass-1", _gen["secret"], _code,
            sites=[{"url": "https://github.com", "account": "wz",
                    "password": "VAULT_SECRET_1"}], now=_now)
        assert _stt["exists"] and _stt["rows"] == 2
        assert _stt["sites"] == [{"url": "https://github.com",
                                  "account": "wz"}]
        _raw = app._vault_path().read_text(encoding="utf-8")
        assert "VAULT_SECRET" not in _raw, "池子文件不该有密码明文"
        assert _gen["secret"].replace(" ", "") not in _raw.replace(" ", ""), \
            "TOTP 密钥不该明文落盘"
        assert "master-pass-1" not in _raw
        # 防重放:建池用过的码不能再解锁
        try:
            app._vault_unlock("master-pass-1", _code, now=_now)
            raise AssertionError("重放动态码应被拒绝")
        except ValueError as e:
            assert "动态码" in str(e)
        # 错主密码 / 错动态码分别报错
        _now2 = _now + 30
        _code2 = app._totp_code(_secret, int(_now2 // 30))
        try:
            app._vault_unlock("wrong-pass-1", _code2, now=_now2)
            raise AssertionError("错主密码应被拒绝")
        except ValueError as e:
            assert "主密码" in str(e)
        try:
            app._vault_unlock("master-pass-1", "000000", now=_now2)
            raise AssertionError("错动态码应被拒绝")
        except ValueError as e:
            assert "动态码" in str(e)
        # 正确双重解锁拿到原文
        _got, _meta, _sec, _data = app._vault_unlock(
            "master-pass-1", _code2, now=_now2)
        assert _got == _vcsv and _sec == _secret
        # 从池子分发:假分发函数捕获 CSV,验证解锁后喂对内容
        _now3 = _now2 + 30
        _code3 = app._totp_code(_secret, int(_now3 // 30))
        _orig_dist = app.distribute_password_pool
        _captured = {}
        try:
            def _fake_dist(store, csv_text, profile_ids, sites=None):
                _captured["csv"] = csv_text
                _captured["ids"] = profile_ids
                _captured["sites"] = sites
                return {"rows": 2, "results": []}
            app.distribute_password_pool = _fake_dist
            app.distribute_from_vault(
                {"profiles": []}, "master-pass-1", _code3, ["p1"], now=_now3)
        finally:
            app.distribute_password_pool = _orig_dist
        assert _captured["csv"] == _vcsv and _captured["ids"] == ["p1"]
        assert _captured["sites"][0]["account"] == "wz"
        # 更新池子 / 改主密码 / 重新绑定 / 清空(每步新动态码)
        _t = _now3
        def _next_code(secret=_secret):
            nonlocal _t
            _t += 30
            return app._totp_code(secret, int(_t // 30)), _t
        _c, _t = _next_code()
        _vcsv2 = _vcsv + "X,https://x.example.com,u,VAULT_SECRET_3\n"
        assert app.update_vault(_vcsv2, "master-pass-1", _c,
                                sites=[], now=_t)["rows"] == 3
        _c, _t = _next_code()
        app.change_vault_master("master-pass-1", _c, "master-pass-2", now=_t)
        _c, _t = _next_code()
        try:
            app._vault_unlock("master-pass-1", _c, now=_t)
            raise AssertionError("旧主密码应失效")
        except ValueError:
            pass
        _gen2 = app.vault_new_totp_secret()
        _secret2 = app._totp_secret_from_b32(_gen2["secret"])
        _c, _t = _next_code()
        _c2 = app._totp_code(_secret2, int(_t // 30))
        app.rebind_vault_totp("master-pass-2", _c, _gen2["secret"], _c2,
                              now=_t)
        _t += 30
        _c3 = app._totp_code(_secret2, int(_t // 30))
        _got2, _, _, _ = app._vault_unlock("master-pass-2", _c3, now=_t)
        assert _got2 == _vcsv2
        _t += 30
        _c4 = app._totp_code(_secret2, int(_t // 30))
        assert app.clear_vault("master-pass-2", _c4, now=_t) == \
            {"exists": False}
        assert not app._vault_path().exists()
        assert app.vault_status() == {"exists": False}
        # 备份导出不含池子文件
        _c, _t = _next_code(_secret2)
        app.create_vault(_vcsv, "master-pass-9", _gen2["secret"], _c,
                         now=_t)
        _zip_name, _ = app.export_backup({"profiles": []})
        try:
            with __import__("zipfile").ZipFile(_zip_name) as _zf:
                assert not any("vault" in n for n in _zf.namelist()), \
                    "备份不该含密码池"
                assert "密码池" in _zf.read("BACKUP-README.txt").decode()
        finally:
            os.unlink(_zip_name)
    finally:
        app.DATA_DIR = _old_data2
        app._vault_fail.update(count=0, locked_until=0.0)
    # 假 CDP 密码页:验证自动导入全流程(点导入->拦截选择框->喂文件->报成功)
    import hashlib as _hl2
    import socket as _sk2
    import threading as _th2
    _pw_received = []
    _pw_state = {"fed": False}
    _pw_srv = _sk2.socket()
    _pw_srv.setsockopt(_sk2.SOL_SOCKET, _sk2.SO_REUSEADDR, 1)
    _pw_srv.bind(("127.0.0.1", 0))
    _pw_srv.listen(5)
    _pw_port = _pw_srv.getsockname()[1]

    def _ws_frame(payload_bytes):
        n = len(payload_bytes)
        if n < 126:
            return bytes([0x81, n]) + payload_bytes
        return bytes([0x81, 126]) + n.to_bytes(2, "big") + payload_bytes

    def _fake_pw_cdp():
        _pw_srv.settimeout(15)
        try:
            while True:
                conn, _ = _pw_srv.accept()
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                if b"/json/list" in data.split(b"\r\n")[0]:
                    body = json.dumps([{
                        "id": "pw", "type": "page",
                        "url": "chrome://password-manager/settings",
                        "webSocketDebuggerUrl":
                            f"ws://127.0.0.1:{_pw_port}/devtools/page/pw"
                    }]).encode()
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                 b"Content-Length: " + str(len(body)).encode()
                                 + b"\r\n\r\n" + body)
                    conn.close()
                    continue
                key = [l.split(":", 1)[1].strip() for l in
                       data.decode("utf-8", "replace").split("\r\n")
                       if l.lower().startswith("sec-websocket-key")][0]
                accept = base64.b64encode(_hl2.sha1(
                    (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
                ).digest()).decode()
                conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                              "Connection: Upgrade\r\nSec-WebSocket-Accept: "
                              + accept + "\r\n\r\n").encode())
                buf = b""
                conn.settimeout(10)
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                    while len(buf) >= 2:
                        length = buf[1] & 0x7F
                        offset = 2
                        if length == 126:
                            if len(buf) < 4:
                                break
                            length = int.from_bytes(buf[2:4], "big")
                            offset = 4
                        if len(buf) < offset + 4 + length:
                            break
                        mask = buf[offset:offset + 4]
                        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(
                            buf[offset + 4:offset + 4 + length]))
                        buf = buf[offset + 4 + length:]
                        msg = json.loads(payload)
                        _pw_received.append(msg)
                        method = msg.get("method", "")
                        result = {}
                        if method == "Runtime.evaluate":
                            expr = msg["params"]["expression"]
                            if "hasBtn" in expr:
                                text = ("已导入 2 个密码 完成" if _pw_state["fed"]
                                        else "导入密码 导出密码")
                                result = {"result": {"value": {
                                    "ready": "complete", "text": text,
                                    "hasBtn": True, "hasFile": False}}}
                            else:
                                result = {"result": {"value": True}}
                        elif method == "DOM.setFileInputFiles":
                            _pw_state["fed"] = True
                            _pw_state["files"] = msg["params"]["files"]
                        conn.sendall(_ws_frame(json.dumps(
                            {"id": msg["id"], "result": result}).encode()))
                        if method == "Runtime.evaluate" and \
                                "btn.click" in msg["params"]["expression"]:
                            conn.sendall(_ws_frame(json.dumps({
                                "method": "Page.fileChooserOpened",
                                "params": {"backendNodeId": 42}}).encode()))
                conn.close()
        except Exception:
            pass
        finally:
            _pw_srv.close()

    _th2.Thread(target=_fake_pw_cdp, daemon=True).start()
    _tmp_csv = Path(tempfile.mkdtemp()) / "pw.csv"
    _tmp_csv.write_text(_csv, encoding="utf-8")
    _status, _msg = app._cdp_import_passwords(_pw_port, _tmp_csv, timeout=20)
    assert _status == "ok", (_status, _msg)
    assert _pw_state["files"] == [str(_tmp_csv)], _pw_state
    _methods = [m["method"] for m in _pw_received]
    assert "Page.setInterceptFileChooserDialog" in _methods, _methods
    assert "DOM.setFileInputFiles" in _methods, _methods
    _pw_srv.close()
    # 颜色标记:校验/自动分配不撞色/老环境稳定分配
    assert app.valid_color("#2563EB") == "#2563eb"
    assert app.valid_color("red") == "" and app.valid_color("#12345") == ""
    store = {"profiles": []}
    colors = []
    for i in range(9):
        p = app.sanitize_profile({"name": f"环境{i}"})
        app.assign_color(store, p)
        store["profiles"].append(p)
        colors.append(p["color"])
    assert len(set(colors)) == 9, f"自动分配撞色:{colors}"
    old = {"id": "abc123", "name": "老环境"}
    assert app.color_for(old) == app.color_for(old)  # 稳定
    assert app.public_profile(old)["color"] == app.color_for(old)
    # 标题注入脚本:前缀/色条/防重复/不外发
    script = app.title_marker_script({"name": "Hark-1", "color": "#16a34a"})
    assert "🟢 [Hark-1] " in script and "#16a34a" in script
    assert "__xpb_bar" in script and "startsWith(P)" in script
    assert "fetch(" not in script and "http" not in script
    # 假 CDP 服务器:验证监听线程给新标签页注册注入脚本
    import hashlib as _hl
    import socket as _sk
    import threading as _th
    received = []
    srv = _sk.socket()
    srv.setsockopt(_sk.SOL_SOCKET, _sk.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    cdp_port = srv.getsockname()[1]

    def fake_cdp():
        srv.settimeout(10)
        try:
            while len(received) < 3:
                conn, _ = srv.accept()
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                if b"/json/list" in data.split(b"\r\n")[0]:
                    body = json.dumps([{"id": "t1", "type": "page",
                                        "webSocketDebuggerUrl":
                                        f"ws://127.0.0.1:{cdp_port}/devtools/page/t1"}]).encode()
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                 b"Content-Length: " + str(len(body)).encode()
                                 + b"\r\n\r\n" + body)
                    conn.close()
                    continue
                key = [l.split(":", 1)[1].strip() for l in
                       data.decode("utf-8", "replace").split("\r\n")
                       if l.lower().startswith("sec-websocket-key")][0]
                accept = base64.b64encode(_hl.sha1(
                    (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                              "Connection: Upgrade\r\nSec-WebSocket-Accept: "
                              + accept + "\r\n\r\n").encode())
                buf = b""
                conn.settimeout(5)
                while len(received) < 3:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                    while len(buf) >= 2:
                        length = buf[1] & 0x7F
                        offset = 2
                        if length == 126:
                            if len(buf) < 4:
                                break
                            length = int.from_bytes(buf[2:4], "big")
                            offset = 4
                        if len(buf) < offset + 4 + length:
                            break
                        mask = buf[offset:offset + 4]
                        payload = bytes(b ^ mask[i % 4] for i, b in
                                        enumerate(buf[offset + 4:offset + 4 + length]))
                        buf = buf[offset + 4 + length:]
                        received.append(json.loads(payload))
                conn.close()
        except Exception:
            pass
        finally:
            srv.close()

    _th.Thread(target=fake_cdp, daemon=True).start()
    stop = _th.Event()
    watcher = _th.Thread(
        target=app.watch_title_marker,
        args=({"name": "Hark-1", "color": "#16a34a"}, cdp_port, stop,
              lambda: True),
        kwargs={"poll_interval": 0.2}, daemon=True)
    watcher.start()
    for _ in range(50):
        if len(received) >= 3:
            break
        time.sleep(0.2)
    stop.set()
    methods = [m["method"] for m in received]
    assert methods == ["Page.enable", "Page.addScriptToEvaluateOnNewDocument",
                       "Runtime.evaluate"], methods
    assert "🟢 [Hark-1] " in received[1]["params"]["source"]

    # 旧数据迁移:单 node_link -> 节点列表第一项,备份生成,不重复迁移
    import tempfile as _tf
    mig_dir = Path(_tf.mkdtemp(prefix="xpb-mig-"))
    old_file, old_data = app.PROFILES_FILE, app.DATA_DIR
    try:
        app.DATA_DIR = mig_dir
        app.PROFILES_FILE = mig_dir / "profiles.json"
        app.PROFILES_FILE.write_text(json.dumps({
            "browser_path": "", "core_path": "", "profiles": [{
                "id": "hark1old", "name": "Hark-1", "start_url": "hark.com",
                "proxy": "", "node_link": FAKE_VLESS,
                "node_name": "美国节点", "node_protocol": "vless"}]}),
            encoding="utf-8")
        store = app.load_store()
        prof = store["profiles"][0]
        assert len(prof["nodes"]) == 1 and prof["nodes"][0]["name"] == "美国节点"
        assert prof["active_node_id"] == prof["nodes"][0]["id"]
        assert prof["proxy_mode"] == "node" and prof["node_link"] == FAKE_VLESS
        assert (mig_dir / "profiles.json.pre-multinode.bak").exists(), "迁移前备份没生成"
        store2 = app.load_store()
        assert len(store2["profiles"][0]["nodes"]) == 1, "重复迁移"
        pub = app.public_profile(store2["profiles"][0])
        assert pub["nodes"][0]["active"] and FAKE_UUID not in json.dumps(pub)
    finally:
        app.PROFILES_FILE, app.DATA_DIR = old_file, old_data
    # 多节点增删:加两条、切当前、删当前回落第一条、删光回落直连
    jp = "trojan://fakepass@jp.example.com:8443?sni=jp.example.com#日本备用"
    mp = app.sanitize_profile({"name": "多节点", "proxy_mode": "node",
                               "node_links": FAKE_VLESS + "\n" + jp})
    assert len(mp["nodes"]) == 2 and mp["node_name"] == "美国节点"
    mp = app.sanitize_profile({"active_node_id": mp["nodes"][1]["id"]}, existing=mp)
    assert mp["node_name"] == "日本备用"
    mp = app.sanitize_profile(
        {"remove_node_ids": [mp["nodes"][1]["id"]]}, existing=mp)
    assert len(mp["nodes"]) == 1 and mp["node_name"] == "美国节点"
    mp = app.sanitize_profile(
        {"proxy_mode": "node", "remove_node_ids": [mp["nodes"][0]["id"]]},
        existing=mp)
    assert mp["nodes"] == [] and mp["proxy_mode"] == "none" and not mp["node_link"]

    # ---- 订阅解析:明文 / base64 / Clash YAML / 坏条目跳过
    sub_links = [FAKE_VLESS, jp,
                 "ss://" + base64.urlsafe_b64encode(b"aes-256-gcm:fakepass").decode().rstrip("=")
                 + "@sg.example.com:8388#新加坡"]
    valid, bad = app.parse_subscription_text("\n".join(sub_links + ["不是链接", "vmess://xyz"]))
    assert len(valid) == 3, valid
    b64 = base64.b64encode("\n".join(sub_links).encode()).decode()
    valid2, _ = app.parse_subscription_text(b64)
    assert valid2 == sub_links, valid2
    clash = (
        "port: 7890\nproxies:\n"
        "  - name: 美国Clash\n    type: vless\n    server: us.example.com\n"
        "    port: 443\n    uuid: " + FAKE_UUID + "\n    tls: true\n"
        "    servername: us.example.com\n    network: ws\n"
        "    ws-opts:\n      path: /ws\n      headers:\n        Host: cdn.example.com\n"
        "  - name: 日本Clash\n    type: trojan\n    server: jp.example.com\n"
        "    port: 8443\n    password: fakepass\n    sni: jp.example.com\n"
        "  - name: 旧VMess\n    type: vmess\n    server: old.example.com\n"
        "    port: 443\n    uuid: " + FAKE_UUID + "\n"
        "proxy-groups:\n  - name: 自动\n    type: select\n")
    valid3, bad3 = app.parse_subscription_text(clash)
    assert len(valid3) == 2 and bad3 == 1, (valid3, bad3)
    n0 = app.parse_node_link(valid3[0])
    assert n0["protocol"] == "vless" and n0["params"].get("type") == "ws"
    assert n0["params"].get("host") == "cdn.example.com"
    # 订阅刷新:手动节点保留,当前订阅节点按名+服务器匹配保 id,消失回落第一个
    sp = app.sanitize_profile({"name": "订阅环境", "proxy_mode": "node",
                               "node_links": jp,
                               "subscription_url": "https://sub.example.com/x?token=SECRET",
                               "auto_switch": True, "auto_interval_min": 3})
    assert sp["auto_switch"] and sp["auto_interval_min"] == 3
    pub = app.public_profile(sp)
    assert pub["has_subscription"] and "SECRET" not in json.dumps(pub)
    assert "subscription_url" not in pub
    store = {"profiles": [sp]}
    count, skipped = app.refresh_subscription(
        store, sp, fetch_fn=lambda url: b64)
    assert count == 3 and len(sp["nodes"]) == 4, sp["nodes"]  # 3 订阅 + 1 手动
    assert sp["nodes"][-1]["source"] == "manual"
    # 切到订阅的日本节点后刷新(节点改名消失)-> 回落订阅第一个
    jp_sub = [n for n in sp["nodes"]
              if n["source"] == "subscription" and n["name"] == "日本备用"][0]
    sp["active_node_id"] = jp_sub["id"]
    keep_id = [n for n in sp["nodes"] if n["name"] == "美国节点"][0]["id"]
    new_b64 = base64.b64encode(
        (FAKE_VLESS + "\nss://" + base64.urlsafe_b64encode(
            b"aes-256-gcm:fakepass").decode().rstrip("=")
         + "@sg.example.com:8388#新加坡").encode()).decode()
    count, _ = app.refresh_subscription(store, sp, fetch_fn=lambda url: new_b64)
    assert count == 2 and len(sp["nodes"]) == 3
    assert sp["active_node_id"] == keep_id, "当前节点消失应回落订阅第一个且保 id"
    # 当前节点还在时刷新保 id
    app.refresh_subscription(store, sp, fetch_fn=lambda url: new_b64)
    assert sp["active_node_id"] == keep_id

    # ---- v0.6.6 一键设置所有环境节点:替换/追加/订阅/运行中生效/不回显
    class _BulkFakeProc:
        def poll(self):
            return None
        def terminate(self):
            pass
        def wait(self, timeout=None):
            return 0
    bp1 = app.sanitize_profile({"name": "批量甲", "group": "Hark组",
                                "proxy_mode": "node", "node_links": jp,
                                "subscription_url":
                                "https://old.example.com/s?token=OLDSECRET"})
    bp2 = app.sanitize_profile({"name": "批量乙", "group": "Hark组"})
    bp3 = app.sanitize_profile({"name": "批量丙", "proxy_mode": "node",
                                "node_links": FAKE_VLESS, "auto_switch": True})
    bstore = {"profiles": [bp1, bp2, bp3]}
    # 替换:链接多行,旧节点+旧订阅清掉,当前=第一条;结果不回显链接
    _r = app.apply_bulk_nodes(bstore, [bp1["id"], bp2["id"]], "replace",
                              FAKE_VLESS + "\n" + jp + "\n不是链接")
    assert _r["kind"] == "links" and _r["bad_lines"] == [3], _r
    assert all(x["ok"] for x in _r["results"]), _r
    assert len(bp1["nodes"]) == 2 and bp1["node_name"] == "美国节点"
    assert bp1["subscription_url"] == "" and bp2["proxy_mode"] == "node"
    assert FAKE_UUID not in json.dumps(_r) and "OLDSECRET" not in json.dumps(_r)
    # 追加:现有保留、当前不变、重复跳过
    _sg = ("ss://" + base64.urlsafe_b64encode(b"aes-256-gcm:fakepass")
           .decode().rstrip("=") + "@sg.example.com:8388#新加坡")
    _r = app.apply_bulk_nodes(bstore, [bp1["id"]], "append",
                              _sg + "\n" + FAKE_VLESS)
    assert _r["results"][0]["ok"] and len(bp1["nodes"]) == 3
    assert bp1["node_name"] == "美国节点", "追加不该换当前节点"
    assert "追加 1 个" in _r["results"][0]["message"]
    # 订阅替换:只拉一次,手动节点清掉只留订阅;token 不回显
    _fetch_calls = []
    def _fake_fetch(url):
        _fetch_calls.append(url)
        return b64
    _r = app.apply_bulk_nodes(
        bstore, [bp1["id"], bp2["id"]], "replace",
        "https://sub.example.com/x?token=NEWSECRET", fetch_fn=_fake_fetch)
    assert _r["kind"] == "subscription" and len(_fetch_calls) == 1, _r
    assert all(x["ok"] for x in _r["results"]), _r
    assert len(bp1["nodes"]) == 3 and all(
        n["source"] == "subscription" for n in bp1["nodes"]), bp1["nodes"]
    assert "NEWSECRET" not in json.dumps(_r)
    # 订阅追加:手动节点保留
    _r = app.apply_bulk_nodes(
        bstore, [bp3["id"]], "append",
        "https://sub.example.com/x?token=NEWSECRET", fetch_fn=_fake_fetch)
    assert _r["results"][0]["ok"] and len(bp3["nodes"]) == 4
    assert bp3["node_name"] == "美国节点"
    # 坏输入:混粘订阅+链接、空勾选、坏方式都报错且不动配置
    for _args in (([bp1["id"]], "replace",
                   "https://sub.example.com/x\n" + FAKE_VLESS),
                  ([], "replace", FAKE_VLESS),
                  ([bp1["id"]], "覆盖", FAKE_VLESS),
                  ([bp1["id"]], "replace", "全是废话")):
        try:
            app.apply_bulk_nodes(bstore, *_args)
            raise AssertionError(f"坏批量输入应报错:{_args}")
        except (ValueError, RuntimeError):
            pass
    # 运行中替换:同端口重启核心立即生效,自动切换本次暂停
    _saved_running = dict(app._running)
    _saved_start = app.start_core
    _started = []
    try:
        app._running[bp3["id"]] = {
            "proc": _BulkFakeProc(), "core_proc": _BulkFakeProc(),
            "core_port": 18099, "core_config": None, "core_log": None,
            "auto_paused": False}
        app.start_core = lambda store, profile, node, local_port=None, **kw: (
            _started.append((node["name"], local_port))
            or (_BulkFakeProc(), local_port, None, None))
        _r = app.apply_bulk_nodes(bstore, [bp3["id"]], "replace", jp)
        assert _r["results"][0]["ok"] and _r["results"][0]["live"], _r
        assert _started == [("日本备用", 18099)], _started
        assert bp3["node_name"] == "日本备用"
        assert app._running[bp3["id"]]["auto_paused"] is True
        # 新核心起不来:回滚旧节点核心,结果报失败、配置恢复
        def _fail_start(store, profile, node, local_port=None, **kw):
            if node["name"] == "美国节点":
                raise RuntimeError("假核心起不来")
            _started.append((node["name"], local_port))
            return (_BulkFakeProc(), local_port, None, None)
        app.start_core = _fail_start
        _r = app.apply_bulk_nodes(bstore, [bp3["id"]], "replace", FAKE_VLESS)
        assert not _r["results"][0]["ok"], _r
        assert bp3["node_name"] == "日本备用", "失败应恢复原配置"
        assert _started[-1] == ("日本备用", 18099), "应回滚旧节点核心"
    finally:
        app.start_core = _saved_start
        app._running.clear()
        app._running.update(_saved_running)

    # ---- 自动切换:健康检查失败切下一个 / 手动暂停不切 / 启动选可用
    class _FakeProc:
        def poll(self):
            return None
    hp = app.sanitize_profile({"name": "自动环境", "proxy_mode": "node",
                               "node_links": FAKE_VLESS + "\n" + jp,
                               "auto_switch": True})
    hstore = {"profiles": [hp]}
    us_id, jp_id2 = hp["nodes"][0]["id"], hp["nodes"][1]["id"]
    saved = (app.test_node, app.switch_node, dict(app._running))
    switched = []
    try:
        app._running[hp["id"]] = {"proc": _FakeProc(), "core_proc": _FakeProc(),
                                  "core_port": 1, "auto_paused": False}
        # 当前(美国)不通,日本通 -> 切日本
        app.test_node = lambda s, p, nid="", timeout=6: {"ok": nid == jp_id2}
        app.switch_node = lambda s, p, nid, **kw: switched.append((nid, kw)) or (True, "ok")
        assert app.health_check_once(hstore, hp) is True
        assert switched and switched[0][0] == jp_id2
        assert switched[0][1]["manual"] is False
        # 手动暂停后不切
        switched.clear()
        app._running[hp["id"]]["auto_paused"] = True
        assert app.health_check_once(hstore, hp) is False and not switched
        app._running[hp["id"]]["auto_paused"] = False
        # 当前通 -> 不切
        app.test_node = lambda s, p, nid="", timeout=6: {"ok": True}
        assert app.health_check_once(hstore, hp) is False and not switched
        # 启动选可用:当前不通切到日本
        app.test_node = lambda s, p, nid="", timeout=6: {"ok": nid == jp_id2}
        picked = app.auto_pick_node(hstore, hp)
        assert picked["id"] == jp_id2 and switched[-1][0] == jp_id2
    finally:
        app.test_node, app.switch_node = saved[0], saved[1]
        app._running.clear()
        app._running.update(saved[2])
    # ---- v0.5.0:账号备注/快捷键/平铺/流量/定时刷新
    ap = app.sanitize_profile({"name": "账号环境", "account": "wz01@example.com",
                               "hotkey": "1", "subscription_auto_hours": 12})
    assert ap["account"] == "wz01@example.com" and ap["hotkey"] == "1"
    assert ap["subscription_auto_hours"] == 12
    pub_ap = app.public_profile(ap)
    assert pub_ap["account"] == "wz01@example.com" and pub_ap["hotkey"] == "1"
    assert pub_ap["traffic"]["available"] is False
    try:
        app.sanitize_profile({"name": "x", "hotkey": "0"})
        raise AssertionError("非法快捷键应报错")
    except ValueError:
        pass
    other = app.sanitize_profile({"name": "另一个", "hotkey": "1"})
    hk_store = {"profiles": [ap, other]}
    cleared = app.dedupe_hotkey(hk_store, other)
    assert cleared == ["账号环境"] and ap["hotkey"] == "" and other["hotkey"] == "1"
    # 平铺矩形:不重叠、总面积=工作区、都在界内
    for n in (1, 2, 3, 4, 5, 9):
        rects = app.tile_rects(n, (0, 0, 1920, 1040))
        assert len(rects) == n
        assert sum(w * h for _, _, w, h in rects) == 1920 * 1040, (n, rects)
        for x, y, w, h in rects:
            assert 0 <= x and 0 <= y and x + w <= 1920 and y + h <= 1040
    assert app.tile_rects(0, (0, 0, 100, 100)) == []
    # v0.7.0-beta2:窗口按进程归属匹配——标题没标记也能认领(打桩验证)
    _wins = [
        {"hwnd": 11, "title": "新标签页", "pid": 100,
         "cls": "Chrome_WidgetWin_1"},
        {"hwnd": 12, "title": "设置", "pid": 100,
         "cls": "Chrome_WidgetWin_1"},
        {"hwnd": 21, "title": "🔵 [乙] 某站", "pid": 999,
         "cls": "Chrome_WidgetWin_1"},
        {"hwnd": 31, "title": "无关窗口", "pid": 555, "cls": "Other"},
    ]
    # 进程匹配优先:甲的两个窗口全认领(标题无标记也行)
    assert app._match_profile_windows(
        {"id": "p1", "name": "甲"}, _wins, pids={100}) == [11, 12]
    # 进程匹配不到时标题标记兜底
    assert app._match_profile_windows(
        {"id": "p2", "name": "乙"}, _wins, pids=set()) == [21]
    # 别人的进程/标题都不沾:认领为空,不误伤
    assert app._match_profile_windows(
        {"id": "p3", "name": "丙"}, _wins, pids={777}) == []
    # 一键切换:目标聚焦、其他环境全部窗口最小化(打桩验证)
    _store = {"profiles": [{"id": "p1", "name": "甲"},
                           {"id": "p2", "name": "乙"},
                           {"id": "p3", "name": "丙"}]}
    _minimized = []
    _orig = (app.is_running, app._find_profile_windows,
             app._minimize_window, app.focus_profile_window)
    app.is_running = lambda pid: pid in ("p1", "p2")
    app._find_profile_windows = (
        lambda p, windows=None: ["hw-" + p["id"] + "a", "hw-" + p["id"] + "b"]
        if p["id"] in ("p1", "p2") else [])
    app._minimize_window = lambda h: _minimized.append(h) or True
    app.focus_profile_window = lambda p, windows=None: True
    try:
        _sw = app.switch_profile_window(_store, _store["profiles"][0])
        # 目标窗口找不到:如实回报没切过去,不假装成功
        app._find_profile_windows = lambda p, windows=None: (
            ["hw-p2"] if p["id"] == "p2" else [])
        app.focus_profile_window = lambda p, windows=None: False
        _sw2 = app.switch_profile_window(_store, _store["profiles"][0])
    finally:
        (app.is_running, app._find_profile_windows,
         app._minimize_window, app.focus_profile_window) = _orig
    assert _sw["focused"] and _sw["minimized"] == ["乙"], _sw
    assert _minimized == ["hw-p2a", "hw-p2b", "hw-p2"], _minimized
    assert not _sw2["focused"] and "没找到" in _sw2["message"], _sw2
    # 快捷方式自动补建:非 Windows / 设了 opt-out 时静默跳过
    if not app.sys.platform.startswith("win"):
        assert app.ensure_shortcut() == []
    _old_env = app.os.environ.get("XPB_NO_SHORTCUT")
    app.os.environ["XPB_NO_SHORTCUT"] = "1"
    try:
        assert app.ensure_shortcut() == []
    finally:
        if _old_env is None:
            app.os.environ.pop("XPB_NO_SHORTCUT", None)
        else:
            app.os.environ["XPB_NO_SHORTCUT"] = _old_env
    assert app.format_bytes(512) == "512B" and app.format_bytes(1536) == "1.5KB"
    assert app.format_bytes(5 * 1024 ** 3) == "5.0GB"
    # 流量统计:本地 SOCKS 中继转发并计数(假上游 SOCKS -> 本地 HTTP)
    from http.server import BaseHTTPRequestHandler as _BH, ThreadingHTTPServer as _TS
    import socket as _sock5
    import struct as _struct5
    import threading as _th
    class _Echo(_BH):
        def log_message(self, *a):
            pass
        def do_GET(self):
            body = b"hello-traffic" * 100
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
    echo_srv = _TS(("127.0.0.1", 0), _Echo)
    _th.Thread(target=echo_srv.serve_forever, daemon=True).start()
    # 假上游 SOCKS5:收到 CONNECT 后直连目标(模拟节点核心)
    fake_socks = _sock5.socket()
    fake_socks.bind(("127.0.0.1", 0)); fake_socks.listen(5)
    def _fake_socks_loop():
        while True:
            try:
                c, _ = fake_socks.accept()
            except OSError:
                return
            def _h(c=c):
                try:
                    head = c.recv(2); c.recv(head[1]); c.sendall(b"\x05\x00")
                    req = c.recv(4)
                    if req[3] == 1:
                        host = _sock5.inet_ntoa(c.recv(4))
                    else:
                        host = c.recv(c.recv(1)[0]).decode()
                    tport = _struct5.unpack(">H", c.recv(2))[0]
                    up = _sock5.create_connection((host, tport), timeout=5)
                    c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                    def _pump(a, b):
                        try:
                            while True:
                                d = a.recv(65536)
                                if not d:
                                    break
                                b.sendall(d)
                        except OSError:
                            pass
                        finally:
                            try:
                                b.shutdown(_sock5.SHUT_WR)
                            except OSError:
                                pass
                    _th.Thread(target=_pump, args=(c, up), daemon=True).start()
                    _pump(up, c)
                except OSError:
                    pass
                finally:
                    c.close()
            _th.Thread(target=_h, daemon=True).start()
    _th.Thread(target=_fake_socks_loop, daemon=True).start()
    relay = app.SocksRelay(fake_socks.getsockname()[1])
    relay.start()
    status, body = app._socks5_http(
        relay.port, f"127.0.0.1:{echo_srv.server_address[1]}", "/", timeout=5)
    assert status == 200 and "hello-traffic" in body, (status, body[:80])
    time.sleep(0.3)
    up_n, down_n = relay.counters()
    assert up_n > 0 and down_n >= 1300, (up_n, down_n)
    entry5 = {"relay": relay, "traffic_persisted_up": 0,
              "traffic_persisted_down": 0}
    assert app.session_traffic(entry5) == (up_n, down_n)
    prof5 = {"traffic_total_up": 500, "traffic_total_down": 700}
    assert app.sync_entry_traffic(prof5, entry5) is True
    assert prof5["traffic_total_up"] == 500 + up_n
    assert prof5["traffic_total_down"] == 700 + down_n
    assert app.sync_entry_traffic(prof5, entry5) is False  # 无增量不重复计
    app._close_relay(entry5)
    assert app.session_traffic(entry5) == (up_n, down_n)  # 关后仍可读最终值
    assert app.session_traffic({}) is None  # 直连/手填代理无统计
    fake_socks.close(); echo_srv.shutdown()
    # 定时刷新到期判断 + 失败记录
    now5 = 1_800_000_000
    due_p = {"subscription_url": "https://example.com/sub?token=SECRET",
             "subscription_auto_hours": 6,
             "subscription_last_attempt_at": now5 - 7 * 3600,
             "subscription_updated_at": now5 - 7 * 3600, "nodes": []}
    assert app.subscription_refresh_due(due_p, now5) is True
    due_p["subscription_last_attempt_at"] = now5 - 3600
    assert app.subscription_refresh_due(due_p, now5) is False
    due_p["subscription_auto_hours"] = 0
    due_p["subscription_last_attempt_at"] = 0
    assert app.subscription_refresh_due(due_p, now5) is False
    fail_store = {"profiles": [due_p]}
    try:
        app.refresh_subscription_recorded(
            fail_store, due_p,
            fetch_fn=lambda url: (_ for _ in ()).throw(RuntimeError("拉取失败X")))
        raise AssertionError("刷新失败应抛错")
    except RuntimeError:
        pass
    assert due_p["subscription_last_result"]["ok"] is False
    assert "拉取失败X" in due_p["subscription_last_result"]["message"]
    assert "SECRET" not in due_p["subscription_last_result"]["message"]
    # ---- v0.5.2:测速总超时——对方慢滴数据也不能拖过上限
    import socket as _s2, threading as _t2
    trickle = _s2.socket(); trickle.bind(("127.0.0.1", 0)); trickle.listen(1)
    def _trickle():
        try:
            c, _ = trickle.accept()
            c.recv(3); c.sendall(b"\x05\x00")
            req = c.recv(64)
            c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
            c.recv(4096)
            c.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 9999\r\n\r\n")
            for _ in range(30):
                time.sleep(0.4); c.sendall(b"x")  # 慢滴,旧版每次 recv 单独计时会一直拖
        except OSError:
            pass
    _t2.Thread(target=_trickle, daemon=True).start()
    t0 = time.time()
    try:
        app._socks5_http(trickle.getsockname()[1], "example.com",
                         "/generate_204", timeout=2)
        raise AssertionError("慢滴响应应总超时")
    except TimeoutError:
        pass
    assert time.time() - t0 < 4, "测速总超时没封顶"
    trickle.close()
    # 不通的节点(假 SOCKS 端口没人听)快速报错不卡
    t0 = time.time()
    try:
        app._socks5_http(1, "example.com", "/generate_204", timeout=3)
        raise AssertionError("连不上应报错")
    except (ConnectionError, OSError):
        pass
    assert time.time() - t0 < 4
    # ---- v0.5.2:多网站+账号迁移与保存
    legacy = {"start_url": "hark.com", "account": "a@example.com"}
    assert app.migrate_profile_sites(legacy) is True
    assert legacy["sites"][0]["url"] == "hark.com"
    assert legacy["sites"][0]["account"] == "a@example.com"
    multi = app.sanitize_profile({"name": "多站", "sites": [
        {"url": "hark.com", "account": "a@example.com"},
        {"url": "github.com", "account": "b@example.com"},
        {"url": "", "account": "空行丢弃"}]})
    assert [s["url"] for s in multi["sites"]] == ["hark.com", "github.com"]
    assert multi["start_url"] == "hark.com" and multi["account"] == "a@example.com"
    cleared = app.sanitize_profile({"name": "多站", "sites": []},
                                   existing=dict(multi))
    assert cleared["sites"] == [] and cleared["start_url"] == ""
    pub = app.public_profile(dict(multi))
    assert pub["sites"][1]["account"] == "b@example.com"
    # ---- v0.6.5:导入行折叠/垃圾行过滤/旧数据来源识别
    for _junk in ("https://1.2.3.4:8080/login", "http://192.168.1.1",
                  "https://localhost:3000", "https://nas.local",
                  "https://06e702845e112abc.example.com",
                  "chrome://settings", "https://[::1]/x", "intranet"):
        assert app.is_junk_site_url(_junk), _junk
    for _ok in ("hark.com", "https://github.com", "accounts.google.com",
                "https://mail.qq.com", "sub.domain.co.uk"):
        assert not app.is_junk_site_url(_ok), _ok
    _old = {"start_url": "hark.com", "account": "me@x.com", "sites": [
        {"id": "a", "url": "hark.com", "account": "me@x.com"},
        {"id": "b", "url": "1.2.3.4:8080", "account": "u1"},
        {"id": "c", "url": "06e702845e112abc.com", "account": "u2"},
        {"id": "d", "url": "github.com", "account": "wz"}]}
    app.migrate_profile_sites(_old)
    assert [(x["url"], x["source"]) for x in _old["sites"]] == [
        ("hark.com", "manual"), ("github.com", "manual"),
        ("1.2.3.4:8080", "import"), ("06e702845e112abc.com", "import")], _old["sites"]
    assert _old["start_url"] == "hark.com"
    _imp = {"id": "imp1", "name": "导入环境", "start_url": "hark.com",
            "account": "me@x.com"}
    _a, _sk = app.merge_password_sites(_imp, [
        {"url": "https://github.com", "account": "wz"},
        {"url": "https://10.0.0.8/admin", "account": "root"},
        {"url": "https://localhost", "account": "dev"},
        {"url": "https://a1b2c3d4e5f6a7b8.example.com", "account": "x"}])
    assert (_a, _sk) == (1, 3), (_a, _sk)
    assert _imp["sites"][-1]["source"] == "import"
    assert _imp["start_url"] == "hark.com"  # 导入行不抢启动网址
    # 编辑保存保留来源;手动行上限 20 与导入行分开算
    _ed = app.sanitize_profile({"name": "编辑", "sites": [
        {"url": "hark.com", "account": "me", "source": "manual"},
        {"url": "github.com", "account": "wz", "source": "import"}]})
    assert [x["source"] for x in _ed["sites"]] == ["manual", "import"]
    _html = app.INDEX_HTML if hasattr(app, "INDEX_HTML") else ""
    if _html:
        assert "导入账号" in _html and "清空导入行" in _html
    # ---- v0.5.2:手动关窗状态检测——进程被外部杀掉
    sleeper = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"])
    fake_core = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"])
    app._running["deadtest"] = {
        "proc": sleeper, "debug_port": 1, "started_at": time.time() - 60,
        "core_proc": fake_core, "core_config": None, "core_log": None,
        "stop_event": __import__("threading").Event()}
    sleeper.kill(); sleeper.wait()
    assert app.is_running("deadtest") is False, "进程死了状态应变未运行"
    assert "deadtest" not in app._running
    assert fake_core.poll() is not None, "核心应跟着收掉"
    # 窗口关了只剩后台进程:CDP 无页面连续两次判定已关
    from http.server import BaseHTTPRequestHandler as _BH, HTTPServer as _HS
    class _NoPage(_BH):
        def log_message(self, *a): pass
        def do_GET(self):
            body = b"[]"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
    cdp_srv = _HS(("127.0.0.1", 0), _NoPage)
    _t2.Thread(target=cdp_srv.serve_forever, daemon=True).start()
    bg = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"])
    app._running["bgtest"] = {
        "proc": bg, "debug_port": cdp_srv.server_address[1],
        "started_at": time.time() - 60, "cdp_checked_at": 0,
        "core_proc": None, "core_config": None, "core_log": None,
        "stop_event": __import__("threading").Event()}
    assert app.is_running("bgtest") is True   # 第一次无页面先观察
    app._running["bgtest"]["cdp_checked_at"] = 0
    assert app.is_running("bgtest") is False  # 第二次判定关窗
    assert bg.poll() is not None, "后台残留进程应被收掉"
    cdp_srv.shutdown()
    # 前端含搜索/平铺/复制账号/快捷键
    for needle in ("searchBox", "renderProfiles", "tileWindows",
                   "copyAccount", "Ctrl+Alt", "siteRows", "f_hotkey",
                   "f_subscription_auto_hours", "不存密码",
                   "更多", "复制环境", "删除环境", "未填账号",
                   "testingIds", "openSite", "siterow"):
        assert needle in app.INDEX_HTML, needle
    # ---- v0.6.1 清理缓存:只删缓存目录,Cookie/密码/登录态原样保留
    _cp = {"id": "cachetest", "name": "缓存环境"}
    _root = app.PROFILES_ROOT / "cachetest"
    _keep = {
        "Default/Cookies": 111, "Default/Login Data": 222,
        "Default/Local Storage/leveldb/000003.log": 333,
        "Default/IndexedDB/https_example.com_0.indexeddb.leveldb/000003.log": 444,
        "Default/Bookmarks": 55,
        "Default/Service Worker/Database/000003.log": 66,
        "Default/Extensions/abc/1.0/manifest.json": 77,
    }
    _cache_files = {
        "Default/Cache/Cache_Data/data_1": 1000,
        "Default/Code Cache/js/index-dir/the-real-index": 2000,
        "Default/GPUCache/data_1": 3000,
        "Default/Service Worker/CacheStorage/abc/index.txt": 4000,
        "Default/Service Worker/ScriptCache/def": 500,
        "ShaderCache/data_1": 600,
        "GrShaderCache/data_1": 700,
        "component_crx_cache/crx.bin": 800,
    }
    for _rel, _size in {**_keep, **_cache_files}.items():
        _f = _root / _rel
        _f.parent.mkdir(parents=True, exist_ok=True)
        _f.write_bytes(b"x" * _size)
    _usage = app.profile_disk_usage(_cp)
    assert _usage["cache"] == sum(_cache_files.values()), _usage
    assert _usage["total"] == sum(_keep.values()) + sum(_cache_files.values())
    _res = app.clear_profile_cache({"profiles": [_cp]}, _cp)
    assert _res["method"] == "files" and _res["freed"] == sum(_cache_files.values()), _res
    for _rel in _cache_files:
        assert not (_root / _rel).exists(), f"缓存没清掉:{_rel}"
    for _rel, _size in _keep.items():
        _f = _root / _rel
        assert _f.exists() and _f.stat().st_size == _size, f"登录态被误删:{_rel}"
    _usage2 = app.profile_disk_usage(_cp)
    assert _usage2["cache"] == 0 and _usage2["total"] == sum(_keep.values())
    # 卡片占用:缓存命中直接给,界面标记在
    assert app.public_profile(_cp)["disk"]["total"] == sum(_keep.values())
    for needle in ("清理缓存", "清理全部缓存", "clearCache", "clearAllCache",
                   "占用", "不清 Cookie"):
        assert needle in app.INDEX_HTML, needle
    # 默认搜索引擎(v0.6.15):设置解析 + Preferences 三种情况
    assert app.search_engine_of({}) == "bing"
    assert app.search_engine_of({"default_search_engine": "google"}) == "google"
    assert app.search_engine_of({"default_search_engine": "none"}) == "none"
    assert app.search_engine_of({"default_search_engine": "junk"}) == "bing"
    _se_root = Path(tempfile.mkdtemp(prefix="xpb-se-"))
    _old_root = app.PROFILES_ROOT
    app.PROFILES_ROOT = _se_root
    try:
        # ① 无 Preferences:建最小 JSON
        assert app.apply_search_engine("p1", "bing") is True
        _prefs = json.loads((_se_root / "p1" / "Default" /
                             "Preferences").read_text(encoding="utf-8"))
        _tpl = _prefs["default_search_provider_data"]["template_url_data"]
        assert _tpl["short_name"] == "Bing" and _tpl["keyword"] == "bing.com"
        assert "{searchTerms}" in _tpl["url"] and _tpl["is_active"] == 1
        assert _prefs["default_search_provider"]["enabled"] is True
        assert _prefs["default_search_provider"]["search_url"] == _tpl["url"]
        # ② 有 Preferences 含其他键:保留其他键,换 Google
        _p2 = _se_root / "p2" / "Default"
        _p2.mkdir(parents=True)
        (_p2 / "Preferences").write_text(json.dumps(
            {"homepage": "https://example.com",
             "session": {"restore_on_startup": 4}}), encoding="utf-8")
        assert app.apply_search_engine("p2", "google") is True
        _prefs2 = json.loads((_p2 / "Preferences").read_text(encoding="utf-8"))
        assert _prefs2["homepage"] == "https://example.com"
        assert _prefs2["session"] == {"restore_on_startup": 4}
        assert _prefs2["default_search_provider_data"][
            "template_url_data"]["short_name"] == "Google"
        # ③ 坏 JSON:跳过不崩、不改文件
        _p3 = _se_root / "p3" / "Default"
        _p3.mkdir(parents=True)
        (_p3 / "Preferences").write_text("{坏掉的", encoding="utf-8")
        assert app.apply_search_engine("p3", "bing") is False
        assert (_p3 / "Preferences").read_text(encoding="utf-8") == "{坏掉的"
        # none:什么都不写
        assert app.apply_search_engine("p4", "none") is False
        assert not (_se_root / "p4").exists()
    finally:
        app.PROFILES_ROOT = _old_root
    for needle in ("默认搜索引擎", "s_search_engine", "default_search_engine"):
        assert needle in app.INDEX_HTML, needle
    print("节点解析/配置生成单元测试通过 ✔")


def main():
    unit_tests()
    tmp = Path(tempfile.mkdtemp(prefix="xpb-test-"))
    # 假浏览器:把收到的参数写进文件,然后睡一会儿模拟运行
    fake = tmp / "fake-browser.sh"
    fake.write_text('#!/bin/sh\necho "$@" > "$(dirname "$0")/args.txt"\nsleep 30\n')
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)

    # 本地测速目标:generate_204 + 出口 IP 查询
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading as _threading
    class _Target(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def do_GET(self):
            if self.path.startswith("/sub"):
                links = (FAKE_VLESS + "\n"
                         "trojan://fakepass@jp.example.com:8443?sni=jp.example.com#日本备用")
                body = base64.b64encode(links.encode())
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body)
            elif self.path.startswith("/json"):
                body = json.dumps({"status": "success", "country": "美国",
                                   "regionName": "纽约州", "city": "纽约",
                                   "query": "1.2.3.4"}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body)
            elif self.path.startswith("/generate_204"):
                self.send_response(204); self.end_headers()
            else:
                body = b'{"ip": "1.2.3.4"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body)
    target_srv = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    _threading.Thread(target=target_srv.serve_forever, daemon=True).start()
    target_host = f"127.0.0.1:{target_srv.server_address[1]}"
    env = dict(os.environ, XPB_PORT=PORT, XPB_TOKEN=TOKEN, XPB_DATA_DIR=str(tmp / "data"),
               XPB_NO_BROWSER="1", XPB_TEST_204_HOST=target_host,
               XPB_TEST_GEO_HOST=target_host,
               XPB_TEST_IP_HOST=target_host)
    server = subprocess.Popen([sys.executable, str(HERE / "app.py")], env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                assert call("GET", "/api/health")["ok"]
                break
            except Exception:
                time.sleep(0.2)
        else:
            raise AssertionError("后端没起来")

        call("POST", "/api/settings", {"browser_path": str(fake)})
        p = call("POST", "/api/profiles", {
            "name": "测试环境", "start_url": "example.com",
            "proxy": "socks5://127.0.0.1:1080", "lang": "en-US",
            "timezone": "America/New_York", "user_agent": "TestUA/1.0"})["profile"]
        assert (tmp / "data" / "profiles" / p["id"]).is_dir(), "隔离目录没建"
        assert p["color"].startswith("#") and len(p["color"]) == 7, "没自动分配颜色"

        out = call("POST", f"/api/profiles/{p['id']}/launch", {})
        assert "command" not in out, "接口不该回显启动命令(可能含代理密码)"
        time.sleep(0.5)
        args = (tmp / "args.txt").read_text()
        for needle in [f"--user-data-dir={tmp}/data/profiles/{p['id']}",
                       "--proxy-server=socks5://127.0.0.1:1080",
                       "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                       "--lang=en-US", "--user-agent=TestUA/1.0",
                       "https://ip.sb"]:
            assert needle in args, f"命令缺 {needle}: {args}"
        # v0.6.10:每次启动只开两个 IP 检测页,不开起始网址
        assert "https://ipinfo.io/json" in args, args
        assert "https://example.com" not in args, args
        listing = call("GET", "/api/profiles")["profiles"]
        assert listing[0]["running"] is True, "运行状态不对"

        call("POST", f"/api/profiles/{p['id']}/stop", {})
        time.sleep(0.5)
        assert call("GET", "/api/profiles")["profiles"][0]["running"] is False
        # 第二次启动照样先验 IP,不开起始网址
        call("POST", f"/api/profiles/{p['id']}/launch", {})
        time.sleep(0.5)
        args = (tmp / "args.txt").read_text()
        assert "https://ip.sb" in args and "https://ipinfo.io/json" in args, args
        assert "https://example.com" not in args, args
        call("POST", f"/api/profiles/{p['id']}/stop", {})
        time.sleep(0.5)
        # 「验IP」接口:未运行启动只开检测页
        out = call("POST", f"/api/profiles/{p['id']}/check-ip", {})
        assert out["ok"] and out["launched"], out
        time.sleep(0.5)
        args = (tmp / "args.txt").read_text()
        assert "https://ip.sb" in args and "https://ipinfo.io/json" in args, args
        assert "https://example.com" not in args, args
        call("POST", f"/api/profiles/{p['id']}/stop", {})
        time.sleep(0.5)

        call("PUT", f"/api/profiles/{p['id']}", {"name": "改名了", "color": "#9333ea"})
        renamed = call("GET", "/api/profiles")["profiles"][0]
        assert renamed["name"] == "改名了" and renamed["color"] == "#9333ea"
        call("DELETE", f"/api/profiles/{p['id']}?wipe=1")
        assert call("GET", "/api/profiles")["profiles"] == []
        assert not (tmp / "data" / "profiles" / p["id"]).exists()

        # ---- 节点链接:假核心(读配置端口并监听)联动启停
        fake_core = tmp / "sing-box"
        fake_core.write_text(
            "#!/usr/bin/env python3\n"
            "import json,socket,struct,sys,threading\n"
            "cfg=json.load(open(sys.argv[sys.argv.index('-c')+1]))\n"
            "port=cfg['inbounds'][0]['listen_port']\n"
            "srv=socket.socket();srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
            "srv.bind(('127.0.0.1',port));srv.listen(50)\n"
            "open(sys.argv[sys.argv.index('-c')+1]+'.port','w').write(str(port))\n"
            "def handle(c):\n"
            "    try:\n"
            "        c.recv(3);c.sendall(b'\\x05\\x00')\n"
            "        head=c.recv(4);atyp=head[3]\n"
            "        if atyp==1: host=socket.inet_ntoa(c.recv(4))\n"
            "        elif atyp==3: host=c.recv(c.recv(1)[0]).decode()\n"
            "        else: return\n"
            "        tport=struct.unpack('>H',c.recv(2))[0]\n"
            "        up=socket.create_connection((host,tport),timeout=5)\n"
            "        c.sendall(b'\\x05\\x00\\x00\\x01\\x7f\\x00\\x00\\x01\\x00\\x00')\n"
            "        def pump(a,b):\n"
            "            try:\n"
            "                while True:\n"
            "                    d=a.recv(65536)\n"
            "                    if not d: break\n"
            "                    b.sendall(d)\n"
            "            except OSError: pass\n"
            "            finally:\n"
            "                try: b.shutdown(socket.SHUT_WR)\n"
            "                except OSError: pass\n"
            "        threading.Thread(target=pump,args=(c,up),daemon=True).start()\n"
            "        pump(up,c)\n"
            "    except OSError: pass\n"
            "    finally: c.close()\n"
            "while True:\n"
            "    conn,_=srv.accept()\n"
            "    threading.Thread(target=handle,args=(conn,),daemon=True).start()\n")
        fake_core.chmod(fake_core.stat().st_mode | stat.S_IEXEC)
        call("POST", "/api/settings", {"core_path": str(fake_core)})
        assert call("GET", "/api/profiles")["core"]["type"] == "sing-box"

        np = call("POST", "/api/profiles", {
            "name": "节点环境", "start_url": "example.com",
            "proxy_mode": "node", "node_link": FAKE_VLESS})["profile"]
        assert np["has_node"] and np["node_protocol"] == "vless" and np["node_name"] == "美国节点"
        assert "node_link" not in np, "接口不该回显节点链接"
        listing = call("GET", "/api/profiles")
        assert FAKE_UUID not in json.dumps(listing), "列表里漏了节点 UUID"
        # 改名不该丢节点
        call("PUT", f"/api/profiles/{np['id']}", {"name": "节点环境2"})
        assert call("GET", "/api/profiles")["profiles"][0]["has_node"]

        call("POST", f"/api/profiles/{np['id']}/launch", {})
        time.sleep(0.8)
        core_cfg = tmp / "data" / "cores" / f"{np['id']}.json"
        assert core_cfg.exists(), "核心配置没生成"
        assert oct(core_cfg.stat().st_mode)[-3:] == "600", "核心配置权限没收紧"
        core_port = (tmp / "data" / "cores" / f"{np['id']}.json.port").read_text()
        args = (tmp / "args.txt").read_text()
        # 浏览器走本地计数中继(中继再转发到核心端口),不是直连核心
        import re as _re5
        m5 = _re5.search(r"--proxy-server=socks5://127\.0\.0\.1:(\d+)", args)
        assert m5 and m5.group(1) != core_port, f"浏览器没走计数中继:{args}"
        relay_port = int(m5.group(1))
        # 经中继发请求应能通到测速目标且流量被计数
        import socket as _sock6
        import struct as _struct6
        with _sock6.create_connection(("127.0.0.1", relay_port), timeout=5) as _c:
            _c.sendall(b"\x05\x01\x00"); assert _c.recv(2) == b"\x05\x00"
            _host, _tport = target_host.rsplit(":", 1)
            _c.sendall(b"\x05\x01\x00\x01" + _sock6.inet_aton(_host)
                       + _struct6.pack(">H", int(_tport)))
            _rep = _c.recv(10)
            assert _rep[1] == 0, _rep
            _c.sendall(b"GET /generate_204 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            _data = b""
            while True:
                _chunk = _c.recv(4096)
                if not _chunk:
                    break
                _data += _chunk
            assert b"204" in _data.split(b"\r\n")[0], _data[:80]
        time.sleep(0.3)
        _prof_now = call("GET", "/api/profiles")["profiles"][0]
        assert _prof_now["traffic"]["available"] is True, _prof_now["traffic"]
        assert _prof_now["traffic"]["session_up"] > 0, _prof_now["traffic"]
        assert _prof_now["traffic"]["session_down"] > 0, _prof_now["traffic"]
        assert FAKE_UUID not in args, "浏览器参数里漏了 UUID"
        assert call("GET", "/api/profiles")["profiles"][0]["running"] is True

        call("POST", f"/api/profiles/{np['id']}/stop", {})
        time.sleep(0.5)
        assert call("GET", "/api/profiles")["profiles"][0]["running"] is False
        assert not core_cfg.exists(), "停环境后核心配置(含密钥)该删掉"
        import socket as _sock
        probe = _sock.socket()
        assert probe.connect_ex(("127.0.0.1", int(core_port))) != 0, "核心进程没停"
        probe.close()

        # ---- 多节点:加备用节点,运行中切换(同端口换上游)+ 测速
        jp_link = "trojan://fakepass@jp.example.com:8443?sni=jp.example.com#日本备用"
        call("PUT", f"/api/profiles/{np['id']}",
             {"proxy_mode": "node", "node_links": jp_link})
        prof = call("GET", "/api/profiles")["profiles"][0]
        assert len(prof["nodes"]) == 2 and prof["node_name"] == "美国节点", prof
        jp_id = [n["id"] for n in prof["nodes"] if n["name"] == "日本备用"][0]
        call("POST", f"/api/profiles/{np['id']}/launch", {})
        time.sleep(0.8)
        port_before = (tmp / "data" / "cores" / f"{np['id']}.json.port").read_text()
        sw = call("POST", f"/api/profiles/{np['id']}/switch-node",
                  {"node_id": jp_id})
        assert sw["live"] is True and sw["profile"]["node_name"] == "日本备用", sw
        cfg_now = json.loads(core_cfg.read_text())
        assert cfg_now["outbounds"][0]["server"] == "jp.example.com", cfg_now
        port_after = (tmp / "data" / "cores" / f"{np['id']}.json.port").read_text()
        assert port_after == port_before, "切换后本地端口应不变"
        assert call("GET", "/api/profiles")["profiles"][0]["running"] is True
        # 测速(经假核心 SOCKS 转发到本地目标)
        tr = call("POST", f"/api/profiles/{np['id']}/test-node", {})
        assert tr["result"]["ok"] is True, tr
        assert tr["result"]["exit_ip"] == "1.2.3.4", tr
        assert "美国" in tr["result"]["location"], tr
        assert "纽约" in tr["result"]["location"], tr
        assert tr["result"]["latency_ms"] is not None
        assert FAKE_UUID not in json.dumps(tr), "测速结果漏了密钥"
        # ---- v0.6.0 全局分流:设置里切国内直连+自定义规则,运行中重启核心生效
        _set = call("POST", "/api/settings", {
            "route_mode": "bypass_cn",
            "custom_direct_domains": "mycompany.com",
            "custom_proxy_domains": "google.com"})
        assert _set["route_changed"] is True and _set["restarted"] == 1, _set
        time.sleep(0.5)
        _cfg = json.loads(core_cfg.read_text())
        assert _cfg["route"]["final"] == "proxy"
        assert _cfg["route"]["rules"][1]["domain_suffix"] == ["google.com"]
        assert _cfg["route"]["rules"][2]["domain_suffix"] == ["mycompany.com"]
        _lst = call("GET", "/api/profiles")
        assert _lst["route_mode"] == "bypass_cn"
        assert _lst["custom_direct_domains"] == ["mycompany.com"]
        assert _lst["profiles"][0]["effective_route_mode"] == "bypass_cn"
        assert all(r["available"] for r in _lst["rulesets"]), _lst["rulesets"]
        # 每环境覆盖回全部走节点,同样立即生效
        _put = call("PUT", f"/api/profiles/{np['id']}", {"route_mode": "global"})
        assert _put["restarted"] == 1, _put
        time.sleep(0.5)
        _cfg = json.loads(core_cfg.read_text())
        assert not any(r.get("rule_set") for r in _cfg["route"].get("rules", [])), _cfg
        # 还原全局默认,免得影响后面用例
        call("PUT", f"/api/profiles/{np['id']}", {"route_mode": ""})
        call("POST", "/api/settings", {"route_mode": "global",
             "custom_direct_domains": "", "custom_proxy_domains": ""})
        # ---- 启动验 IP 设置:保存/回读/坏地址拒绝
        _lst = call("GET", "/api/profiles")
        assert _lst["first_open_ip_check"] is True, _lst
        assert _lst["ip_check_url"] == "https://ip.sb", _lst
        assert _lst["ip_check_url2"] == "https://ipinfo.io/json", _lst
        call("POST", "/api/settings", {"first_open_ip_check": False,
             "ip_check_url": "example.com/ip",
             "ip_check_url2": "example.org/ip"})
        _lst = call("GET", "/api/profiles")
        assert _lst["first_open_ip_check"] is False
        assert _lst["ip_check_url"] == "https://example.com/ip"
        assert _lst["ip_check_url2"] == "https://example.org/ip"
        try:
            call("POST", "/api/settings",
                 {"ip_check_url": "javascript:alert(1)"})
            raise AssertionError("坏检测页地址应被拒绝")
        except Exception as e:
            assert "400" in str(e), e
        call("POST", "/api/settings", {"first_open_ip_check": True,
             "ip_check_url": "https://ip.sb",
             "ip_check_url2": "https://ipinfo.io/json"})
        call("POST", f"/api/profiles/{np['id']}/stop", {})
        time.sleep(0.5)
        # ---- v0.5.2 多网站+账号:保存/卡片数据/点开网站/外部关窗
        call("PUT", f"/api/profiles/{np['id']}", {"sites": [
            {"url": "hark.com", "account": "a@example.com"},
            {"url": "github.com", "account": "b@example.com"}]})
        prof = [p for p in call("GET", "/api/profiles")["profiles"]
                if p["id"] == np["id"]][0]
        assert [s["account"] for s in prof["sites"]] == \
            ["a@example.com", "b@example.com"], prof["sites"]
        gh_id = prof["sites"][1]["id"]
        opened = call("POST", f"/api/profiles/{np['id']}/open-site",
                      {"site_id": gh_id})
        assert opened["launched"] is True, opened
        time.sleep(0.5)
        assert "github.com" in (tmp / "args.txt").read_text()
        assert [p for p in call("GET", "/api/profiles")["profiles"]
                if p["id"] == np["id"]][0]["running"] is True
        # 模拟手动关窗:外部杀掉假浏览器进程,状态应变未运行
        subprocess.run(["pkill", "-f", "fake-browser.sh"], check=False)
        for _ in range(25):
            time.sleep(0.2)
            if not [p for p in call("GET", "/api/profiles")["profiles"]
                    if p["id"] == np["id"]][0]["running"]:
                break
        else:
            raise AssertionError("外部关窗后卡片状态没变未运行")
        # ---- 订阅:本地假订阅服务器(base64)刷新 + 自动切换字段
        sub_url = f"http://{target_host}/sub?token=SECRETTOKEN"
        subp = call("POST", "/api/profiles", {
            "name": "订阅环境", "start_url": "example.com",
            "proxy_mode": "node", "subscription_url": sub_url,
            "auto_switch": True, "auto_interval_min": 2})["profile"]
        assert subp["has_subscription"] and subp["auto_switch"]
        assert "SECRETTOKEN" not in json.dumps(subp), "订阅 token 漏了"
        ref = call("POST", f"/api/profiles/{subp['id']}/refresh-subscription", {})
        assert ref["count"] == 2, ref
        assert ref["profile"]["subscription_node_count"] == 2
        assert [n["source"] for n in ref["profile"]["nodes"]] == ["subscription"] * 2
        assert ref["profile"]["node_name"] == "美国节点"
        assert "SECRETTOKEN" not in json.dumps(
            call("GET", "/api/profiles")), "列表漏了订阅 token"
        # 无令牌刷订阅应 403
        req = urllib.request.Request(
            f"http://127.0.0.1:{PORT}/api/profiles/{subp['id']}/refresh-subscription",
            method="POST", data=b"{}",
            headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=5)
            raise AssertionError("刷订阅接口无令牌应 403")
        except Exception as e:
            assert getattr(e, "code", None) == 403
        call("DELETE", f"/api/profiles/{subp['id']}?wipe=1")
        # ---- 复制环境(连登录态)+ 分组一键全开全关
        marker = tmp / "data" / "profiles" / np["id"] / "marker.txt"
        marker.write_text("login-state")
        clone = call("POST", f"/api/profiles/{np['id']}/clone",
                     {"copy_data": True})["profile"]
        assert clone["name"].endswith("副本") and clone["id"] != np["id"]
        assert len(clone["nodes"]) == 2
        assert (tmp / "data" / "profiles" / clone["id"] / "marker.txt").exists()
        fresh = call("POST", f"/api/profiles/{np['id']}/clone",
                     {"copy_data": False})["profile"]
        assert not (tmp / "data" / "profiles" / fresh["id"] / "marker.txt").exists()
        call("DELETE", f"/api/profiles/{fresh['id']}?wipe=1")
        for pid in (np["id"], clone["id"]):
            call("PUT", f"/api/profiles/{pid}", {"group": "Hark组"})
        ga = call("POST", "/api/groups/action",
                  {"group": "Hark组", "action": "launch"})
        assert len(ga["results"]) == 2 and all(r["ok"] for r in ga["results"]), ga
        time.sleep(0.8)
        assert all(p["running"] for p in call("GET", "/api/profiles")["profiles"])
        ga = call("POST", "/api/groups/action",
                  {"group": "Hark组", "action": "stop"})
        assert all(r["ok"] for r in ga["results"]), ga
        time.sleep(0.5)
        assert not any(p["running"] for p in call("GET", "/api/profiles")["profiles"])
        # ---- 备份导出/导入 + 路径穿越拒绝
        import io as _io
        import zipfile as _zip
        import urllib.error as _uerr
        req = urllib.request.Request(
            f"http://127.0.0.1:{PORT}/api/backup/export",
            headers={"X-XPB-Token": TOKEN})
        with urllib.request.urlopen(req, timeout=10) as r:
            backup_bytes = r.read()
        zf = _zip.ZipFile(_io.BytesIO(backup_bytes))
        assert "profiles.json" in zf.namelist()
        assert any(n.endswith("marker.txt") for n in zf.namelist())
        def import_zip(data):
            req = urllib.request.Request(
                f"http://127.0.0.1:{PORT}/api/backup/import", method="POST",
                data=data, headers={"X-XPB-Token": TOKEN,
                                    "Content-Type": "application/zip"})
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status, json.loads(r.read())
            except _uerr.HTTPError as e:
                return e.code, json.loads(e.read())
        code, out = import_zip(backup_bytes)
        assert code == 200 and out["imported"] == 2, out
        names = [p["name"] for p in call("GET", "/api/profiles")["profiles"]]
        assert any(n.endswith("(导入)") for n in names), names
        evil = _io.BytesIO()
        with _zip.ZipFile(evil, "w") as ez:
            ez.writestr("profiles.json", '{"profiles": []}')
            ez.writestr("../evil.txt", "x")
        code, out = import_zip(evil.getvalue())
        assert code == 400, out
        assert not (tmp / "evil.txt").exists()
        for p in call("GET", "/api/profiles")["profiles"]:
            call("DELETE", f"/api/profiles/{p['id']}?wipe=1")
        assert call("GET", "/api/profiles")["profiles"] == []

        # ---- 批量导入:2 条好 + 1 条坏
        imp = call("POST", "/api/profiles/import", {"links":
            FAKE_VLESS + "\ntrojan://fakepass@example.com:8443#日本节点\n不是链接"})
        assert imp["created"] == 2 and len(imp["errors"]) == 1, imp
        names = [x["name"] for x in call("GET", "/api/profiles")["profiles"]]
        assert names == ["美国节点", "日本节点"], names
        for x in call("GET", "/api/profiles")["profiles"]:
            call("DELETE", f"/api/profiles/{x['id']}?wipe=1")
        # 安全:无令牌 / 坏 Origin / 坏 Host 都必须 403(防任意网页跨站调用)
        import urllib.error as _uerr2
        def raw(headers):
            req = urllib.request.Request(f"http://127.0.0.1:{PORT}/api/profiles",
                                         method="POST", data=b"{}",
                                         headers={"Content-Type": "application/json", **headers})
            try:
                urllib.request.urlopen(req, timeout=5)
                return 200
            except _uerr2.HTTPError as e:
                return e.code
        assert raw({}) == 403, "无令牌应 403"
        assert raw({"X-XPB-Token": TOKEN, "Origin": "https://evil.example"}) == 403, "坏 Origin 应 403"
        assert raw({"X-XPB-Token": TOKEN, "Host": "evil.example"}) == 403, "坏 Host 应 403"
        # 文件选择器接口同样要令牌(无令牌不该弹对话框)
        req = urllib.request.Request(f"http://127.0.0.1:{PORT}/api/settings/pick-browser",
                                     method="POST", data=b"{}",
                                     headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=5)
            raise AssertionError("选择器接口无令牌应 403")
        except _uerr2.HTTPError as e:
            assert e.code == 403
        # 保存浏览器路径后列表回显种类
        call("POST", "/api/settings", {"browser_path": r"C:\Program Files\Google\Chrome\Application\chrome.exe"})
        assert call("GET", "/api/profiles")["browser_label"] == "Google Chrome"
        # ---- v0.5.0 接口:账号备注/快捷键唯一/平铺/聚焦
        a1 = call("POST", "/api/profiles",
                  {"name": "快捷一", "account": "wz01@example.com",
                   "hotkey": "1"})["profile"]
        assert a1["account"] == "wz01@example.com" and a1["hotkey"] == "1"
        a2 = call("POST", "/api/profiles",
                  {"name": "快捷二", "hotkey": "1"})
        assert a2["hotkey_cleared"] == ["快捷一"], a2
        by_name = {x["name"]: x for x in call("GET", "/api/profiles")["profiles"]}
        assert by_name["快捷一"]["hotkey"] == ""
        assert by_name["快捷二"]["hotkey"] == "1"
        assert by_name["快捷一"]["traffic"]["available"] is False
        tile = call("POST", "/api/windows/tile")
        assert tile["ok"] and tile["tiled"] == [], tile
        foc = call("POST", f"/api/profiles/{a1['id']}/focus")
        assert foc["ok"] and foc["focused"] is False, foc
        # v0.7.0-beta:切换接口存在性由单测覆盖(集成里启动真浏览器不可控)
        for x in call("GET", "/api/profiles")["profiles"]:
            call("DELETE", f"/api/profiles/{x['id']}?wipe=1")
        # ---- v0.5.1:版本号显示 + 彻底退出
        assert call("GET", "/api/health")["version"] == "0.7.0-beta2"
        with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/", timeout=5) as r:
            index = r.read().decode("utf-8")
        assert "v0.7.0-beta2" in index and "shutdownApp" in index, "界面没显示版本号/退出按钮"
        assert "正在彻底退出" in index and "/api/health" in index, "退出应等后端真退了才报已退出"
        # ---- v0.5.3:弹窗加宽/可拖动/界面优化标记
        for mark in ('class="wide"', 'class="mid"', "dlg-head", "dlg-x",
                     "pointerdown", "centerDialog", "max-height:92dvh",
                     "@media (max-width:680px)"):
            assert mark in index, f"界面优化标记缺失:{mark}"
        for mark in ("s_route_mode", "s_custom_direct", "s_custom_proxy",
                     "f_route_mode", "updateRulesets", "国内直连",
                     "f_fingerprint", "指纹伪装"):
            assert mark in index, f"分流界面标记缺失:{mark}"
        for mark in ("dlgPw", "openPwImport", "pwCsvSites",
                     "导入 Chrome 密码", "立刻删除导出的 CSV"):
            assert mark in index, f"密码导入界面标记缺失:{mark}"
        # 密码备注接口:只收 url/account,传 password 也不落盘
        _pwp = call("POST", "/api/profiles", {"name": "密码备注环境"})["profile"]
        _r = call("POST", f"/api/profiles/{_pwp['id']}/import-password-sites",
                  {"sites": [{"url": "https://github.com", "account": "wz",
                              "password": "SECRET_PW_API"}]})
        assert _r["added"] == 1 and "SECRET_PW_API" not in json.dumps(_r)
        call("DELETE", f"/api/profiles/{_pwp['id']}?wipe=1")
        # ---- v0.6.2 公用密码池:界面标记+接口校验+无令牌 403
        for mark in ("dlgPwPool", "openPwPool", "pwPoolDistribute",
                     "公用密码池", "立刻删除源 CSV",
                     "startPwProgress", "vuProgress",
                     "导入完自动关窗口再开下一个"):
            assert mark in index, f"密码池界面标记缺失:{mark}"
        # v0.6.13 分发进度接口
        _prog_api = call("GET", "/api/password-pool/progress")
        assert _prog_api["ok"] and "total" in _prog_api and "results" in _prog_api
        for _bad_body in ({"csv_text": "a,b\n1,2", "profile_ids": ["x"]},
                          {"csv_text": "name,url,username,password\na,b,c,d",
                           "profile_ids": []}):
            try:
                call("POST", "/api/password-pool/distribute", _bad_body)
                raise AssertionError("坏分发请求应 400")
            except Exception as e:
                assert "400" in str(e) or getattr(e, "code", None) == 400, e
        _req2 = urllib.request.Request(
            f"http://127.0.0.1:{PORT}/api/password-pool/distribute",
            method="POST", data=b"{}",
            headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(_req2, timeout=5)
            raise AssertionError("密码池分发无令牌应 403")
        except Exception as e:
            assert getattr(e, "code", None) == 403, e
        # ---- v0.6.6 一键设置节点:界面标记+接口应用+不回显+无令牌 403
        for mark in ("dlgBulkNodes", "openBulkNodes", "bulkNodesApply",
                     "一键设置节点", "替换现有节点", "追加为备用节点",
                     "bulkGroupToggle"):
            assert mark in index, f"一键设置节点界面标记缺失:{mark}"
        _bp = call("POST", "/api/profiles",
                   {"name": "批量接口环境", "group": "批量组"})["profile"]
        _br = call("POST", "/api/nodes/bulk-apply",
                   {"profile_ids": [_bp["id"]], "mode": "replace",
                    "text": FAKE_VLESS})
        assert _br["results"][0]["ok"] and _br["kind"] == "links", _br
        assert FAKE_UUID not in json.dumps(_br)
        _bp2 = [p for p in call("GET", "/api/profiles")["profiles"]
                if p["id"] == _bp["id"]][0]
        assert _bp2["node_name"] == "美国节点" and _bp2["has_node"]
        for _bad in ({"profile_ids": [], "mode": "replace",
                      "text": FAKE_VLESS},
                     {"profile_ids": [_bp["id"]], "mode": "x",
                      "text": FAKE_VLESS},
                     {"profile_ids": [_bp["id"]], "mode": "replace",
                      "text": "废话"}):
            try:
                call("POST", "/api/nodes/bulk-apply", _bad)
                raise AssertionError("坏批量请求应 400")
            except Exception as e:
                assert getattr(e, "code", None) == 400, e
        _reqb = urllib.request.Request(
            f"http://127.0.0.1:{PORT}/api/nodes/bulk-apply",
            method="POST", data=b"{}",
            headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(_reqb, timeout=5)
            raise AssertionError("一键设置节点无令牌应 403")
        except Exception as e:
            assert getattr(e, "code", None) == 403, e
        call("DELETE", f"/api/profiles/{_bp['id']}?wipe=1")
        # ---- v0.6.4 加密密码池接口:建池/错码拒绝/状态不回显/清空
        for mark in ("dlgVaultUnlock", "openVaultUnlock", "renderVaultBox",
                     "f_vault_import", "主密码+动态码", "从密码池导入",
                     "btn-exit-top"):
            assert mark in index, f"密码池界面标记缺失:{mark}"
        assert call("GET", "/api/profiles")["vault"] == {"exists": False}
        _gen = call("POST", "/api/password-vault/totp-secret", {})
        assert _gen["secret"] and _gen["otpauth"].startswith("otpauth://")
        import base64 as _b64, hashlib as _hl, hmac as _hm, struct as _st2
        _sec = _b64.b32decode(_gen["secret"].replace(" ", ""))
        def _code_at(t):
            _d = _hm.new(_sec, _st2.pack(">Q", int(t // 30)),
                         _hl.sha1).digest()
            _o = _d[-1] & 0x0F
            return str((_st2.unpack(">I", _d[_o:_o + 4])[0] & 0x7FFFFFFF)
                       % 1000000).zfill(6)
        _vcsv = ("name,url,username,password\n"
                 "GitHub,https://github.com,wz,API_VAULT_SECRET\n")
        try:
            call("POST", "/api/password-vault/create",
                 {"csv_text": _vcsv, "master_password": "master-pass-1",
                  "totp_secret": _gen["secret"], "code": "000000"})
            raise AssertionError("错动态码建池应 400")
        except Exception as e:
            assert getattr(e, "code", None) == 400, e
        _created = call("POST", "/api/password-vault/create",
                        {"csv_text": _vcsv,
                         "master_password": "master-pass-1",
                         "totp_secret": _gen["secret"],
                         "code": _code_at(time.time()),
                         "sites": [{"url": "https://github.com",
                                    "account": "wz"}]})
        assert _created["vault"]["rows"] == 1
        assert "API_VAULT_SECRET" not in json.dumps(_created)
        _vst = call("GET", "/api/profiles")["vault"]
        assert _vst["exists"] and _vst["rows"] == 1
        assert "API_VAULT_SECRET" not in json.dumps(_vst)
        _req3 = urllib.request.Request(
            f"http://127.0.0.1:{PORT}/api/password-vault/clear",
            method="POST", data=b"{}",
            headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(_req3, timeout=5)
            raise AssertionError("清空池子无令牌应 403")
        except Exception as e:
            assert getattr(e, "code", None) == 403, e
        # 等下一个时间步的新码再清空(防重放)
        _wait = 30 - (time.time() % 30) + 0.2
        if _wait > 8:
            # 不真等太久:用下一时间步的码(容错 ±1 步可通过)
            _clear_code = _code_at(time.time() + 30)
        else:
            time.sleep(_wait)
            _clear_code = _code_at(time.time())
        _cleared = call("POST", "/api/password-vault/clear",
                        {"master_password": "master-pass-1",
                         "code": _clear_code})
        assert _cleared["vault"] == {"exists": False}
        assert call("GET", "/api/profiles")["vault"] == {"exists": False}
        # ---- v0.6.1 清理缓存接口:统计→确认→清理,登录态保留;全部清理
        _cp2 = call("POST", "/api/profiles", {"name": "缓存接口环境"})["profile"]
        _dir2 = tmp / "data" / "profiles" / _cp2["id"]
        (_dir2 / "Default" / "Cache").mkdir(parents=True, exist_ok=True)
        (_dir2 / "Default" / "Cache" / "big.bin").write_bytes(b"y" * 5000)
        (_dir2 / "Default" / "Cookies").write_bytes(b"c" * 123)
        _info = call("POST", f"/api/profiles/{_cp2['id']}/cache-info", {})
        assert _info["cache"] == 5000 and _info["total"] == 5123, _info
        assert _info["running"] is False
        _clr = call("POST", f"/api/profiles/{_cp2['id']}/clear-cache", {})
        assert _clr["freed"] == 5000 and _clr["after_cache"] == 0, _clr
        assert (_dir2 / "Default" / "Cookies").exists()
        assert not (_dir2 / "Default" / "Cache").exists()
        (_dir2 / "Default" / "GPUCache").mkdir(parents=True, exist_ok=True)
        (_dir2 / "Default" / "GPUCache" / "g.bin").write_bytes(b"g" * 700)
        _all_info = call("POST", "/api/cache/info-all", {})
        assert _all_info["cache"] == 700, _all_info
        _all = call("POST", "/api/cache/clear-all", {})
        assert _all["freed"] == 700 and all(r["ok"] for r in _all["results"]), _all
        assert (_dir2 / "Default" / "Cookies").exists()
        _req = urllib.request.Request(
            f"http://127.0.0.1:{PORT}/api/cache/clear-all",
            method="POST", data=b"{}",
            headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(_req, timeout=5)
            raise AssertionError("清理全部缓存无令牌应 403")
        except _uerr2.HTTPError as e:
            assert e.code == 403
        call("DELETE", f"/api/profiles/{_cp2['id']}?wipe=1")
        assert "__XPB_VERSION__" not in index
        # ---- v0.6.3 一键加到开始菜单:界面标记+无令牌 403+bat 纯 ASCII+图标在位
        assert "installShortcut" in index and "加到开始菜单" in index
        _req2 = urllib.request.Request(
            f"http://127.0.0.1:{PORT}/api/settings/install-shortcut",
            method="POST", data=b"{}",
            headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(_req2, timeout=5)
            raise AssertionError("加快捷方式无令牌应 403")
        except _uerr2.HTTPError as e:
            assert e.code == 403
        _bat = (HERE / "install_shortcut.bat").read_bytes()
        assert all(b < 128 for b in _bat), "install_shortcut.bat 不是纯 ASCII"
        assert (HERE / "icon.ico").is_file() and (HERE / "icon.ico").stat().st_size > 1000
        # ---- v0.6.7 保存 Failed to fetch:异常必须回 JSON 中文错误不断连
        # 多加一行网站账号(含空行/null)保存应成功,不存 'None'
        np = call("POST", "/api/profiles",
                  {"name": "保存测试", "start_url": "hark.com"})["profile"]
        _sv = call("PUT", f"/api/profiles/{np['id']}", {"sites": [
            {"url": "hark.com", "account": "a@example.com"},
            {"url": "", "account": ""},
            {"url": None, "account": None},
            {"url": "github.com", "account": None}]})
        assert [s["url"] for s in _sv["profile"]["sites"]] == \
            ["hark.com", "github.com"], _sv["profile"]["sites"]
        assert _sv["profile"]["sites"][1]["account"] == ""
        # 坏 JSON 请求体回 400 JSON,不掐连接
        _bad = urllib.request.Request(
            f"http://127.0.0.1:{PORT}/api/profiles/{np['id']}",
            method="PUT", data=b"{not json",
            headers={"Content-Type": "application/json",
                     "X-XPB-Token": TOKEN})
        try:
            urllib.request.urlopen(_bad, timeout=5)
            raise AssertionError("坏 JSON 应 400")
        except _uerr2.HTTPError as e:
            assert e.code == 400
            assert "刷新" in json.loads(e.read())["error"]
        # 配置文件写不进去(只读目录)保存回中文 JSON 错误,连接不断,
        # 之后恢复可写还能正常保存
        _data_dir = tmp / "data"
        _pj = _data_dir / "profiles.json"
        os.chmod(_pj, 0o444)
        os.chmod(_data_dir, 0o555)
        try:
            _ro = urllib.request.Request(
                f"http://127.0.0.1:{PORT}/api/profiles/{np['id']}",
                method="PUT",
                data=json.dumps({"name": "只读测试"}).encode(),
                headers={"Content-Type": "application/json",
                         "X-XPB-Token": TOKEN})
            try:
                _resp = urllib.request.urlopen(_ro, timeout=5)
                _body = json.loads(_resp.read())
                # root 运行会绕过只读位直接成功,也算不断连
                assert _body.get("ok") or "保存失败" in _body.get("error", "")
            except _uerr2.HTTPError as e:
                assert e.code in (400, 500), e.code
                assert "保存失败" in json.loads(e.read())["error"]
        finally:
            os.chmod(_data_dir, 0o755)
            os.chmod(_pj, 0o644)
        assert call("PUT", f"/api/profiles/{np['id']}",
                    {"name": "恢复保存"})["ok"]
        assert "连不上本地服务" in index and "Failed to fetch" not in index
        req = urllib.request.Request(f"http://127.0.0.1:{PORT}/api/shutdown",
                                     method="POST", data=b"{}",
                                     headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=5)
            raise AssertionError("退出接口无令牌应 403")
        except _uerr2.HTTPError as e:
            assert e.code == 403
        assert call("POST", "/api/shutdown", {})["ok"]
        server.wait(timeout=10)
        assert server.poll() is not None, "退出后后端进程还在"
        print("自检全部通过 ✔")
    finally:
        if server.poll() is None:
            server.terminate()


if __name__ == "__main__":
    main()
