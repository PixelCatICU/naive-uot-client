# NaiveProxy + UoT 全平台客户端 (`naive-uot-client`)

[![Build & Release 4-Platform](https://github.com/PixelCatICU/naive-uot-client/actions/workflows/release.yml/badge.svg)](https://github.com/PixelCatICU/naive-uot-client/actions/workflows/release.yml)
[![Sync klzgrad/naiveproxy](https://github.com/PixelCatICU/naive-uot-client/actions/workflows/sync-naive.yml/badge.svg)](https://github.com/PixelCatICU/naive-uot-client/actions/workflows/sync-naive.yml)
[![License: GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

面向 **Android、macOS、Windows、Linux** 四大平台的轻量级原生客户端，专为配套服务端 **[`PixelCatICU/forwardproxy`](https://github.com/PixelCatICU/forwardproxy)**（Caddy NaïveProxy + SagerNet UoT v1/v2 + sing-quic BBRv1）打造。

**零 `sing-box`、零 WebView、极致省内存**：
- **底层核心**：100% 共享纯 Rust 引擎（`naive-core`）+ 官方全平台 [`klzgrad/naiveproxy`](https://github.com/klzgrad/naiveproxy)（Chromium 原生 TLS/HTTP2/HTTP3 + Padding）；
- **全 4 端统一原生 UI**：采用声明式保留模式渲染的 **Slint 1.x**（无 Electron / 无 WebView，静止 **0% CPU**，桌面端关闭窗口退至托盘常驻仅 **~8–15 MB 内存**），单一界面自适应宽屏桌面侧边栏与 Android 手机底栏。

---

## 界面预览

> 采用 **U60 工业硬件遥测** 视觉语言（暖黑曜石深色 + 暖哑光纸浅色双主题），集成 24×8 OLED 点阵实时速率波形、6 段 LED 信号条、28 段健康度仪表与等宽索引排版。

### 桌面端 · 首页与实时遥测（深色）
![Naive UoT 桌面端首页深色主题](docs/screenshots/desktop-home.png)

### 桌面端 · 实时遥测、三路诊断与日志（深色）
![Naive UoT 桌面端数据与日志](docs/screenshots/desktop-data.png)

### Android 移动端 · 三栏总览（深色）
![Naive UoT Android 移动端三栏展示](docs/screenshots/mobile-showcase.png)

### 桌面端 · 暖哑光纸浅色主题
![Naive UoT 桌面端浅色主题](docs/screenshots/desktop-light.png)

---

## 核心特性

| 模块 | 说明 |
| :--- | :--- |
| **整体总开关 + 系统托盘 / 快捷磁贴** | 桌面端配备原生系统托盘菜单（总开关 + 6 模式快切 + 关窗常驻极低内存）；Android 端配备免 Root `VpnService` 与下拉快捷开关磁贴 (`TileService`) |
| **零 `sing-box` 原生 UoT v2/v1** | 通过 `klzgrad/naiveproxy` 本地 SOCKS5 隧道直接封装 **SagerNet UoT v2 (`sp.v2.udp-over-tcp.arpa`) 与 UoT v1**，实现全平台 TCP + UDP 代理 |
| **系统代理 + 可选 TUN 双模式** | 桌面端默认 **系统代理（免提权开箱即用，退出自动还原）**，支持一键切换 **TUN 虚拟网卡**（macOS `utun` / Linux `tun` / Windows `Wintun`）；Android 端原生免 Root `VpnService` TUN（`addDisallowedApplication` 天然防环路） |
| **6 大分流模式** | **绕过大陆 (`bypass-cn`)**、**全局上网 (`global`)**、**仅代理外网 / GFWList (`proxy-foreign`)**、**仅绕过大陆 IP (`bypass-cn-ip`)**、**纯自定义规则 (`custom`)**、**仅本地代理端口 (`direct`)** |
| **8 套远程/本地黑白名单热更新** | 支持 `chinalist`、`chnroute`、`chnroute6`、`gfwlist`、`adblock` 与自定义远程白/黑/屏蔽订阅 URL + 本地多行编辑；防 HTML 污染校验、一键回滚与不断网热重载 |
| **双模式分流 DNS + 双栈 IPv6** | 默认 **Real-IP**（无污染远程解析 + 缓存），可切 **FakeIP (`198.18.0.0/15`)** 并严格反查防服务端 SSRF 拦截；默认 IPv4+IPv6 双栈代理，内置「禁用代理 AAAA」与「默认拦截代理 UDP 443 (QUIC)」开关 |
| **Android 分应用代理** | 支持勾选「绕过已选 App（如微信/支付宝/银行）」或「仅代理已选 App」 |
| **节点二维码互通 & 跨端 JSON 备份** | 纯 Rust 生成节点二维码供手机扫码导入，Android 支持调用摄像头扫码导入；支持导出/导入统一 JSON 备份文件，在桌面与 Android 之间一键迁移全部节点与黑白名单 |
| **单 `naive` 进程主备故障转移** | 单进程多端口映射主/备节点，主节点连续 3 次探活失败自动切备、恢复自动回切 |
| **自动同步 `klzgrad/naiveproxy`** | 每周自动同步上游 `klzgrad/naiveproxy` 至 [`NAIVE_VERSION`](NAIVE_VERSION)；桌面端支持 App 内热更新 `naive` 二进制，Android 单 APK 内嵌 `libnaive.so` 并支持 App 内一键 OTA 升级 |

---

## 下载与使用

前往 [Releases](https://github.com/PixelCatICU/naive-uot-client/releases) 下载对应平台安装包（均已内置对应平台官方 `klzgrad/naiveproxy` 二进制，开箱即用）：

- **macOS**：`naive-uot-client-*-macos-arm64.dmg` (Apple Silicon) / `macos-x64.dmg` (Intel)
- **Windows**：`naive-uot-client-*-windows-x64.zip`
- **Linux**：`naive-uot-client-*-linux-x64.tar.gz`
- **Android**：`naive-uot-client-*-android-arm64-v8a.apk`（或 `universal.apk`）

### 快速上手
1. 在 **黑白名单分流** 页点击 **一键更新全部** 拉取最新大陆白名单与 GFWList；
2. 在 **节点管理** 页手动填写或粘贴 [`PixelCatICU/forwardproxy`](https://github.com/PixelCatICU/forwardproxy) 导出的 `naive+https://...` 链接（Android 可直接点 **扫码导入**）；
3. 回到 **总览与开关** 页点击 **一键开启代理**，并可执行国内直连 / 外网 TCP / 外网 UDP (UoT) 三项连通性实测。

---

## 本地开发与构建

```bash
# 运行 Rust 核心单元与端到端集成测试
cargo test -p naive-core -- --nocapture

# 编译并运行当前平台桌面版（macOS / Windows / Linux）
cargo run --release -p naive-desktop
```

## 完整生态联动

- **VPS 服务端**：[`PixelCatICU/forwardproxy`](https://github.com/PixelCatICU/forwardproxy)（Caddy NaïveProxy + SagerNet UoT v1/v2 + sing-quic BBRv1 一键部署）
- **OpenWrt / ImmortalWrt 路由器插件**：[`PixelCatICU/openwrt-naive-uot`](https://github.com/PixelCatICU/openwrt-naive-uot)（同源纯 Rust 核心 + 现代 LuCI JS 界面 `.ipk`）
- **全平台客户端**：本仓库 `PixelCatICU/naive-uot-client`（Android / macOS / Windows / Linux）

## License

GNU General Public License v3.0 ([LICENSE](LICENSE))
