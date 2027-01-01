<p align="center">
  <img src="docs/ui/ipwatch.png" width="68" height="68" alt="哨点盾牌标志">
</p>

<h1 align="center">哨点 · IPWatch</h1>

<p align="center"><strong>查清异常来源，再决定是否封禁。</strong></p>

<p align="center">
  哨点是一个自托管日志面板，按公网 IPv4 汇总 Nginx、应用、SSH 和 UFW 日志。<br>
  用电脑或手机核对异常，手动封禁、解封，或自动拦截高风险来源。
</p>

<p align="center">
  <sub>控制台 2.7 · Windows 启动器 2.0 · 安卓验证器 2.0.6</sub>
</p>

<p align="center">
  <img src="docs/ui/runtime.png" width="330" alt="Linux 与 systemd，Python 3.10+，SQLite">
  <img src="docs/ui/security.png" width="321" alt="Nginx，iptables，TOTP 双因素认证">
</p>

<p align="center">
  <a href="#快速开始">快速开始</a> ·
  <a href="#界面预览">界面预览</a> ·
  <a href="#功能">功能</a> ·
  <a href="#封禁与解封">封禁与解封</a> ·
  <a href="#安卓验证器">Android&nbsp;APK</a> ·
  <a href="#部署前核对">部署与维护</a> ·
  <a href="#常见问题">常见问题</a>
</p>

<a name="界面预览"></a>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ui/dashboard-dark.png">
  <img src="docs/ui/dashboard-light.png" width="100%" alt="哨点控制台：近 24 小时的请求量、风险分布、自动封禁状态与异常 IP 列表">
</picture>

<p align="center">
  <sub>模拟数据 · 查看原图：<a href="docs/ui/dashboard-light.png">白天 · 鸢尾紫</a> / <a href="docs/ui/dashboard-dark.png">深色 · 深海蓝</a></sub>
</p>

## 快速开始

- **准备部署面板**：先按[部署清单](#部署前核对)替换示例配置，确认日志来源、管理地址和应急登录方式。仓库不是可直接覆盖运行目录的安装包。
- **已有运行中的服务**：通过已配对的 Windows 启动器或服务器终端[开通网页登录](使用与维护.md#网页版首次开通只需一次)，设置管理员密码并绑定验证器。没有默认账号或密码。
- **只需要动态验证码**：直接[下载安卓验证器](#安卓验证器)。它可以独立使用，生成验证码不依赖 IPWatch 服务。

### 在手机上排查一次 SSH 异常

在「异常 IP」搜索地址，点开「来源详情」，再到「封禁管理」查看规则和拦截次数。

| ① 搜索异常 IP | ② 核对认证记录 | ③ 查看拦截结果 |
| :---: | :---: | :---: |
| ![按 IP 筛选异常来源](docs/ui/mobile-risk.png) | ![查看 SSH 密码失败和无效用户名统计](docs/ui/mobile-detail.png) | ![查看内核丢包及站点拦截次数](docs/ui/mobile-blocks.png) |

图中有 **17 次 SSH 密码失败，其中 12 次针对 root**。这两项不能相加。失败记录说明有人尝试登录，是否登录成功要看「SSH 成功」和主机认证日志。

## 功能

| 要查什么 | 在哪里看 |
| --- | --- |
| 哪些来源值得优先排查？ | 在「异常 IP」选择 1 小时、24 小时或 7 天，组合「仅高风险」「仅未封禁」，按 SSH 失败次数排序。 |
| 同一个 IP 还做过什么？ | 在「全部来源」输入完整地址或前缀。点 IP 查看站点分布、登录异常、管理接口探测和最近事件。 |
| 请求来自哪里？ | 安装可选的离线城市库后，可查看国家或地区、省州和城市。登录记录分别显示访问来源和连接对端。 |
| 封禁是否生效？ | 在「封禁管理」核对规则状态。内核丢包按网络包计，站点拦截按 HTTP 请求计。 |
| 为什么被封禁？ | 在「操作记录」查看最近 250 条操作及原因。确认误封后，可在「封禁管理」手动解封。 |

控制台提供六种配色，均可搭配白天或深色模式。浏览器会记住选择。暂停列表刷新不影响服务器采集和自动防护。

## 封禁与解封

手动处理时，先在「来源详情」核对地址和保护状态，再点「封禁」。要撤销规则，请在「封禁管理」找到该地址，点「解封」并确认。

**高风险是排查线索，不等于立即封禁。** 开启自动封禁后，哨点只在收到新的可信异常时复核，不会一次性封禁列表中的历史来源。后台使用滚动 24 小时窗口，不受页面时间筛选影响。

| 同一公网 IPv4 的 SSH 记录 | 关注 | 高风险 |
| --- | :---: | :---: |
| 密码失败总数 | 3 次 | 5 次 |
| 其中针对 root 的密码失败 | — | 3 次 |
| 尝试登录的不同无效用户名 | — | 3 个 |

哨点跳过本机、管理地址和近期成功登录 SSH 的来源等保护对象。手动解封后，24 小时内不会自动重封。详见[可信来源、保护名单与限速规则](使用与维护.md#高风险自动封禁)。

> **封禁范围是该 IPv4 的全部入站流量，不只限于 SSH。** 首次部署请先关闭自动封禁，核对反向代理和共享出口，确认有独立的应急登录方式后再启用。

## 安卓验证器

**哨点验证器 2.0.6**　·　[下载 APK](https://github.com/Yangshengyi035717/ipwatch/releases/download/v2.0.6/ipwatch-authenticator-2.0.6.apk)　·　[发布说明](https://github.com/Yangshengyi035717/ipwatch/releases/tag/v2.0.6)　·　[SHA-256 校验](android-authenticator/releases/SHA256SUMS.txt)　·　[使用说明](android-authenticator/README.md)

首次绑定时，可扫描二维码、粘贴 `otpauth://` 链接或手动输入 Base32 密钥。验证器使用 Android Keystore 保护本机密钥，按 RFC 6238（HMAC-SHA1）每 30 秒离线生成一组 6 位验证码。检查和下载更新时需要联网，安装由系统提示确认。

如果无法从 Release 下载，也可以打开[仓库中的 APK 文件](android-authenticator/releases/哨点验证器-2.0.6.apk)。两处文件名不同，核对时请比较 SHA-256 摘要。

## 部署前核对

服务端使用 Linux、systemd、Python 3.10+、SQLite、iptables 和 Nginx。Python 依赖包括 `cryptography`、`qrcode` 和 Pillow。仓库提供面板源码、Windows 启动器源码及 Android 安装包，不包含生产配置、登录凭据、设备配对文件或真实日志。

1. **域名**：在 `webauth.py`、`app.js`、`index.html`、`Launcher.cs` 和 `events.py` 中替换管理域名 `ip.example.com` 和业务域名 `api.example.com`。
2. **地址与代理**：在 `origins.py`、`index.html` 和 `Launcher.cs` 中替换示例地址 `203.0.113.10`，核对代理网段和 SSH 隧道目标。
3. **日志接入**：检查 `events.py`、`edge-format.conf`、`edge.inc` 和 `edge-logrotate` 中的日志路径、来源验证和轮转设置。
4. **运行环境**：按 `ipwatch.service`、`server.py` 和 `firewall.py` 核对目录与权限。启动前准备设备验签公钥 `device.pub`、保护名单、策略库和站点标记目录。

### 验证与维护

在仓库根目录运行 `python3 -B geotest.py` 即可用模拟数据测试归属地功能，无需下载城市库。运行 `selftest.py`、`autotest.py` 和 `webtest.py` 时，请使用仅有回环网卡的独立 Linux 网络命名空间。

[服务器只读检查](使用与维护.md#服务器只读检查) · [隔离回归](使用与维护.md#隔离回归) · [完整使用与维护手册](使用与维护.md)

## 常见问题

**公网访问需要开放 18763 端口吗？**

不需要。管理服务只监听 `127.0.0.1:18763`。网页入口使用 HTTPS 反向代理，只信任已核对的代理及其转发头。已配对的 Windows 设备也可以通过 SSH 隧道访问。

**暂停自动封禁会解除已有规则吗？**

不会。暂停只阻止新的自动封禁。要恢复某个地址的访问，请在「封禁管理」中核对地址并确认解封。

**归属地会影响风险判断吗？**

不会。位置只代表网络出口的大致区域，查询在本机完成。没有城市库时，日志分析与封禁照常工作。

可选数据源为 [DB-IP IP to City Lite](https://db-ip.com/db/download/ip-to-city-lite)（[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)），部分地名已译为中文。仓库不分发数据库，安装与按月更新见[归属地库说明](使用与维护.md#归属地库安装与更新)。
