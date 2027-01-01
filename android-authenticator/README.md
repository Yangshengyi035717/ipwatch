# 哨点验证器（Android）

这是一个独立、离线的 Android TOTP 验证器，兼容哨点 IPWatch 的标准绑定格式：

- RFC 6238 / HMAC-SHA1
- 6 位验证码、30 秒周期
- 支持粘贴 otpauth://totp/... 绑定 URI 或手动输入 Base32 密钥
- 密钥使用 Android Keystore 生成的不可导出 AES-GCM 密钥加密保存在本机
- 仅使用 INTERNET 权限访问固定 HTTPS 更新清单，不上传账号、密钥或验证码
- 页面启用 FLAG_SECURE，避免截图和最近任务缩略图泄露

## 安装

在安卓手机上允许安装此本地 APK，然后打开 dist/哨点验证器-2.0.6.apk。首次添加账号时，粘贴正规首次绑定页面提供的密钥或完整 otpauth:// URI。旧的 IPWatch 绑定不会被新应用自动读取，也不会从服务器恢复。

## 构建

在 Windows PowerShell 中执行：

    python -X utf8 -B "./build.py"
    python -X utf8 -B "./tests/test_totp.py"

构建需要 ../android_env 和 D:/jdk17。本机没有 Android 模拟器或 adb，因此构建脚本会验证 APK 签名；权限和摘要可用以下命令复核，不能把静态检查冒充实机安装测试。

    & "../android_env/build-tools/android-14/aapt2.exe" dump permissions "./dist/哨点验证器-2.0.6.apk"
    Get-FileHash "./dist/哨点验证器-2.0.6.apk" -Algorithm SHA256

## 安全边界

应用只生成用户主动录入的本人账号验证码；不读取服务器密钥、不截取其他应用验证码、不绕过登录校验。删除账号前会二次确认，复制验证码后 30 秒若剪贴板仍是该验证码才会尝试清除。

2.0.6 支持扫码绑定、HTTPS 在线检查更新和用户确认后的重启安装；二维码只在本机解析。首版仍不包含生物识别锁，离线 TOTP 生成不受影响。

签名文件位于本项目的 signing/，仅用于本机更新，已经被 Git 忽略；请不要上传 release.jks 或 password.txt。
