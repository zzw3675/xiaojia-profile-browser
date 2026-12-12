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
    assert reality["outbounds"][0]["flow"] == "xtls-rprx-vision"
    for bad in ["http://example.com", "vless://@example.com:443",
                "trojan://pass@example.com", "ss://@@"]:
        try:
            app.parse_node_link(bad)
            raise AssertionError(f"坏链接没报错:{bad}")
        except ValueError:
            pass
    # 浏览器识别 + 快捷方式解析(非 .lnk 原样返回)
    assert app.browser_label(r"C:\Program Files\Google\Chrome\Application\chrome.exe") == "Google Chrome"
    assert app.browser_label(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe") == "Microsoft Edge"
    assert app.browser_label("/usr/bin/chromium") == "Chromium"
    assert app.browser_label("") == ""
    assert app.resolve_shortcut(r"C:\x\chrome.exe") == r"C:\x\chrome.exe"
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
    print("节点解析/配置生成单元测试通过 ✔")


def main():
    unit_tests()
    tmp = Path(tempfile.mkdtemp(prefix="xpb-test-"))
    # 假浏览器:把收到的参数写进文件,然后睡一会儿模拟运行
    fake = tmp / "fake-browser.sh"
    fake.write_text('#!/bin/sh\necho "$@" > "$(dirname "$0")/args.txt"\nsleep 30\n')
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)

    env = dict(os.environ, XPB_PORT=PORT, XPB_TOKEN=TOKEN, XPB_DATA_DIR=str(tmp / "data"),
               XPB_NO_BROWSER="1")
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
                       "https://example.com"]:
            assert needle in args, f"命令缺 {needle}: {args}"
        listing = call("GET", "/api/profiles")["profiles"]
        assert listing[0]["running"] is True, "运行状态不对"

        call("POST", f"/api/profiles/{p['id']}/stop", {})
        time.sleep(0.5)
        assert call("GET", "/api/profiles")["profiles"][0]["running"] is False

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
            "import json,socket,sys,time\n"
            "cfg=json.load(open(sys.argv[sys.argv.index('-c')+1]))\n"
            "port=cfg['inbounds'][0]['listen_port']\n"
            "s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
            "s.bind(('127.0.0.1',port));s.listen(1)\n"
            "open(sys.argv[sys.argv.index('-c')+1]+'.port','w').write(str(port))\n"
            "time.sleep(60)\n")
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
        assert f"--proxy-server=socks5://127.0.0.1:{core_port}" in args, f"浏览器没走本地核心:{args}"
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
        call("DELETE", f"/api/profiles/{np['id']}?wipe=1")

        # ---- 批量导入:2 条好 + 1 条坏
        imp = call("POST", "/api/profiles/import", {"links":
            FAKE_VLESS + "\ntrojan://fakepass@example.com:8443#日本节点\n不是链接"})
        assert imp["created"] == 2 and len(imp["errors"]) == 1, imp
        names = [x["name"] for x in call("GET", "/api/profiles")["profiles"]]
        assert names == ["美国节点", "日本节点"], names
        for x in call("GET", "/api/profiles")["profiles"]:
            call("DELETE", f"/api/profiles/{x['id']}?wipe=1")
        # 安全:无令牌 / 坏 Origin / 坏 Host 都必须 403(防任意网页跨站调用)
        import urllib.error
        def raw(headers):
            req = urllib.request.Request(f"http://127.0.0.1:{PORT}/api/profiles",
                                         method="POST", data=b"{}",
                                         headers={"Content-Type": "application/json", **headers})
            try:
                urllib.request.urlopen(req, timeout=5)
                return 200
            except urllib.error.HTTPError as e:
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
        except urllib.error.HTTPError as e:
            assert e.code == 403
        # 保存浏览器路径后列表回显种类
        call("POST", "/api/settings", {"browser_path": r"C:\Program Files\Google\Chrome\Application\chrome.exe"})
        assert call("GET", "/api/profiles")["browser_label"] == "Google Chrome"
        print("自检全部通过 ✔")
    finally:
        server.terminate()


if __name__ == "__main__":
    main()
