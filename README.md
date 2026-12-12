# 小葭多账号隔离浏览器

本地运行的多账号隔离浏览器管理器:每个「环境」是一个独立的 Chrome / Edge
配置目录(`--user-data-dir`),Cookie、登录态、缓存互不干扰,可以同时登
多个同站账号,每环境还能绑各自的代理或节点。

代码全部透明,只用 Python 标准库,零依赖。**不存账号密码、不联网上报、
无遥测**,后端只监听 `127.0.0.1`,数据全在本机 `data/` 目录。

## 怎么运行

需要本机已装的 Chrome 或 Edge。

- **Windows 试用包(推荐)**:自带官方 embeddable Python 3.12(64 位,
  在 `python/` 目录),不用装 Python,解压双击 `start_windows.bat` 即可。
  启动顺序:优先包内 `python\python.exe`,其次 `py` 启动器,再次系统
  `python`。
- **Windows 源码运行**:需自备 Python 3.9+(python.org 安装时勾选
  "Add python.exe to PATH"),双击 `start_windows.bat`。
- **macOS**:双击 `start_mac.command`(首次可能要右键 → 打开)
- **Linux**:`./start_linux.sh`

启动后自动打开管理页 `http://127.0.0.1:18765/`。关掉那个黑窗口即退出
管理器(环境窗口与节点核心会一并关闭)。

## 功能

- 环境增删改、一键启动 / 关闭、运行状态显示
- 每环境可配:
  - 名称、起始网址、备注
  - 出口方式三选一:
    - **直连**
    - **手填代理** HTTP / SOCKS5(`--proxy-server`;走代理时自动加
      WebRTC 防泄漏参数)
    - **节点链接**:粘贴分享链接,启动环境时自动起本地核心转换成
      SOCKS5,每环境各走各的节点,关闭环境核心随之退出
  - 语言(`--lang`)、User-Agent(`--user-agent`)
  - 时区:通过 CDP `Emulation.setTimezoneOverride` 设置(启动后自动应用,
    已打开的页面刷新后生效;新标签页直接生效)
- **批量导入节点**:一行一个分享链接,链接备注名自动当环境名
- 自动探测 Chrome / Edge / Brave 路径(常见安装位置 + Windows 注册表),
  探测不到可在「设置」里点「选择…」选 exe 或桌面快捷方式(自动解析真实路径),不用手填粘贴
- 删除环境时可选连登录数据一起删

## 节点链接(v0.2.0 新增)

支持粘贴 **vless://、trojan://、ss://(含 SS2022)、hysteria2://**
分享链接(含 Reality、WS/gRPC/HTTPUpgrade 传输、hy2 的 salamander
混淆与端口跳跃)。Chrome 只认 HTTP/SOCKS5,所以需要一个转换核心:

1. 拿核心:**试用包已自带 sing-box 核心(官方 v1.14.9,放 `bin/`),开箱可用,不用下载。**
   源码仓库不含核心二进制。从源码运行时二选一:
   - **一键下载**:打开「设置」,点「一键下载 sing-box 核心」(试用包里保留作更新/修复用)。
     从 sing-box 官方 GitHub 下载固定版本,校验 SHA256 通过才解压到
     `bin/`;直连不通会自动试本机 2080 / 7890 代理端口。
   - 手动下载:[sing-box](https://github.com/SagerNet/sing-box/releases)
     (四种协议全支持,含 hysteria2)或
     [xray](https://github.com/XTLS/Xray-core/releases)
     (支持 vless / trojan / ss,不支持 hysteria2),把可执行文件放进
     本工具目录的 `bin/` 文件夹,或在「设置」里填核心路径。
   工具会自动探测 `bin/`、工具目录、`data/bin/` 和系统 PATH,
   优先 sing-box。
3. 新建环境时出口方式选「节点链接」粘贴链接,或用「批量导入节点」
   一次导入多个。启动环境即自动起核心(本地入站只听 127.0.0.1,
   端口动态分配),关环境核心自动退出。

注意:xhttp 传输只有 xray 支持,sing-box 不支持;这类节点请用 xray 核心。

## 数据在哪

```
data/
  profiles.json     环境列表配置(节点模式含节点链接,权限 600)
  profiles/<id>/    每个环境的浏览器配置目录(Cookie/登录态在这里)
  cores/<id>.json   节点核心临时配置(含密钥,600,关环境即删)
  cores/<id>.log    核心日志(排障用)
bin/                sing-box / xray 可执行文件(试用包自带 sing-box,不进仓库)
python/             (试用包自带)官方 embeddable Python,不进仓库
```

备份 / 换机:拷走整个 `data/` 目录即可(注意里面有节点链接,别外传)。

## 安全说明

- **不存账号密码**:这是故意的设计——没有密码保险库,就没有明文泄漏面。
  账号密码请用正规密码管理器。
- **节点链接含密钥**(UUID/密码),只存本机 `data/profiles.json`
  (POSIX 下权限 600;Windows 靠目录权限,建议放在自己账号目录下),
  界面只显示协议与备注名,接口不回显链接,浏览器启动参数里也不带密钥。
- 管理接口带每次启动随机生成的令牌并校验 Host/Origin,任意网页
  跨站调用本地接口会被挡(403);令牌只注入本机管理页,不落盘。
- 节点核心的本地入站只监听 127.0.0.1,外部连不进来。
- 手填代理若带账号密码,会以明文存进 `data/profiles.json`(界面上会打码
  显示);介意的话用无密码的本机代理入口。

## 限制(说实话)

- **IP 隔离靠自备代理/节点**:直连时所有环境共用同一个出口 IP,
  本工具不提供代理和节点。
- **防关联效果有限**:所有环境共用同一个浏览器内核,TLS/JA3、HTTP2
  等底层指纹相同;Canvas/WebGL 等硬件指纹未做伪装。它解决的是
  「多账号会话隔离」,不是商业指纹浏览器的深度伪装。平台若禁止
  一人多号,封号风险仍在,重要账号请谨慎。
- 时区靠 CDP 注入,个别网站用其他方式探测时区可能仍看到真实时区。
- 每个环境开一个远程调试端口(127.0.0.1),本机恶意软件理论上可借此
  接管会话——本机安全仍是前提。
- 节点连通性取决于节点本身;核心起不来时看 `data/cores/<id>.log`。

## 开发

```bash
python3 test_selfcheck.py   # 自检:节点解析/配置生成 + 接口 + 假浏览器/假核心联动
XPB_PORT=18765 python3 app.py
```

环境变量:`XPB_PORT` 改端口,`XPB_DATA_DIR` 改数据目录,
`XPB_CORE_PATH` 指定核心路径,`XPB_NO_BROWSER=1` 启动时不自动开管理页。

## 仓库说明

公开仓库,MIT 风格自用维护,欢迎提 issue。
