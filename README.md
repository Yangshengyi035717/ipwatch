# 哨点 · IPWatch

IPWatch 是一个服务器 IP 日志管理面板。它把 Nginx、应用、SSH 和 UFW 日志按公网 IPv4 汇总，展示异常依据，支持手动封禁、解封和按风险自动处置。

这是公开的源码示例，不含生产地址、登录凭据、设备配对文件、真实日志或预编译程序。**请先替换示例配置，不能把仓库直接覆盖到运行目录。**

## 界面预览

截图均使用模拟数据。查看桌面端原图：[深色 · 深海蓝](docs/ui/dashboard-dark.png) · [白天 · 鸢尾紫](docs/ui/dashboard-light.png)。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ui/dashboard-dark.png">
  <img src="docs/ui/dashboard-light.png" alt="哨点桌面控制台：近 24 小时的请求量、风险分布、自动封禁状态和异常 IP 列表" width="100%">
</picture>

**移动端**：搜索异常 IP，查看 SSH 认证失败的次数，再核对自动封禁是否生效。

| 异常 IP | 来源详情 | 封禁管理 |
| :---: | :---: | :---: |
| ![按 IP 搜索高风险来源](docs/ui/mobile-risk.png) | ![查看 SSH 密码失败、root 失败和无效用户名统计](docs/ui/mobile-detail.png) | ![核对封禁状态、内核丢包和站点拦截次数](docs/ui/mobile-blocks.png) |


## 安卓验证器

另提供一个独立、离线的哨点 TOTP 验证器 Android APK。它兼容 RFC 6238、HMAC-SHA1、6 位、30 秒周期；仅访问固定 HTTPS 更新清单，密钥使用 Android Keystore 加密保存在本机。

2.0.6 修复 PackageInstaller Files still open 安装错误；同时保留微信风格扫一扫界面、扫描框、扫描线、闪光灯和手动输入入口。


[下载哨点验证器 2.0.6 APK（GitHub Release）](https://github.com/Yangshengyi035717/ipwatch/releases/download/v2.0.6/ipwatch-authenticator-2.0.6.apk) · [仓库中的 APK 文件](android-authenticator/releases/%E5%93%A8%E7%82%B9%E9%AA%8C%E8%AF%81%E5%99%A8-2.0.6.apk) · [校验和与使用说明](android-authenticator/README.md)

APK 只支持粘贴首次绑定页面提供的 Base32 密钥或 otpauth URI，不包含签名私钥、密码或生产配置。

## 功能

- **离线 IP 归属地**：在异常 IP、全部来源、封禁管理和操作记录下查看国家或地区、城市，点 IP 展开省州及数据库月份。登录记录区分访问来源与连接对端。网络出口位置仅供参考，不参与防护决策，也不会向外部接口发送 IP。
- 在控制台侧栏点「主题配色」，登录页和手机端点右上角的调色盘。薄荷绿、深海蓝、鸢尾紫、落日橙、蔷薇粉和石墨灰可分别搭配白天或深色模式，浏览器会记住选择。
- 按 1 小时、24 小时或 7 天查看来源与最近事件。组合「仅高风险」「仅未封禁」并按 SSH 失败次数排序，筛选后再分页；审计记录显示最近 250 条操作。
- 详情可复制 IP，打开时重新核对托管和保护状态。可暂停列表自动刷新，不影响服务端采集和防护。
- 网页使用管理员密码和 TOTP；Windows 启动器使用当前用户的设备身份。管理服务仅监听本机回环地址。
- 自动处置使用固定的滚动 24 小时窗口。SSH 密码失败 3 次关注、5 次高风险；root 密码失败 3 次或尝试 3 个不同的无效用户名也会触发高风险。
- 只处理经复核的来源，跳过管理地址、近期成功登录的 SSH 来源等保护对象。手动解封后 24 小时内不自动重封。

封禁针对整个 IPv4 的入站流量，不限于 SSH。接入 Nginx 后，站点也会根据独立标记拒绝相应请求。建议先保持自动策略关闭，核对管理来源、共享出口、反代信任链及应急登录方式。

## 部署前核对

服务端面向 Linux、systemd、Python 3.10+、SQLite、iptables 和 Nginx。Python 依赖包括 cryptography、qrcode 和图像后端 Pillow。Windows 启动器源码为 Launcher.cs。

| 配置 | 对应文件 |
| --- | --- |
| 管理域名 ip.example.com、业务域名 api.example.com | webauth.py、app.js、index.html、Launcher.cs、events.py |
| 本机公网地址 203.0.113.10、SSH 隧道目标 | origins.py、index.html、Launcher.cs |
| 日志目录、站点来源验证、轮转 | events.py、edge-format.conf、edge.inc、edge-logrotate |
| 服务路径、权限与隔离 | ipwatch.service、firewall.py、server.py |
| 可选的离线城市库与读取组件 | geo.py、dbip-city-lite.mmdb、maxminddb |

归属地使用 [DB-IP IP to City Lite](https://db-ip.com/db/download/ip-to-city-lite) 的 MMDB 版（[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)），对部分地名作中文翻译。仓库不包含数据库，缺库时其余功能仍可使用。安装和按月更新方法见 [使用与维护](使用与维护.md#归属地库安装与更新)。

服务启动前还需要正确初始化保护名单和策略库、配置设备验签公钥及站点标记目录。只允许受信任的反向代理连接管理端口并设置转发头。不要把原始日志、设备密钥、数据库或真实主机配置纳入版本控制。

## 验证与维护

详见 [使用与维护](使用与维护.md)。geotest.py 使用模拟记录，不要求真实归属地库。测试脚本 selftest.py、autotest.py 和 webtest.py 需要在只含回环设备的独立 Linux 网络命名空间中执行，使用临时数据库和合成日志。测试中的公网格式地址仅为隔离样本，不需要连接这些地址。
