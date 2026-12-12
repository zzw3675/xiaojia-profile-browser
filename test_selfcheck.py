#!/usr/bin/env python3
"""自检:用临时数据目录 + 假浏览器脚本验证接口与启动命令拼接。
运行:python3 test_selfcheck.py"""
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


def main():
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

        call("PUT", f"/api/profiles/{p['id']}", {"name": "改名了"})
        assert call("GET", "/api/profiles")["profiles"][0]["name"] == "改名了"
        call("DELETE", f"/api/profiles/{p['id']}?wipe=1")
        assert call("GET", "/api/profiles")["profiles"] == []
        assert not (tmp / "data" / "profiles" / p["id"]).exists()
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
        print("自检全部通过 ✔")
    finally:
        server.terminate()


if __name__ == "__main__":
    main()
