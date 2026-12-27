# IPIN 安卓 APK

`ipin.apk`（约 107KB）：前台服务（specialUse）保活 + 授权向导三步 +
一键启动 node 上报阿里云 HQ `hq.example.com:8093`。

- 原生核心不重写：`../android/ipin-android-s`（arm64 静态）以
  `lib/arm64-v8a/libipin.so` 打进 APK，前台服务 exec 它跑
  `init` + `node`，心跳 30 秒，进程退出 10 秒自动重启，
  日志写应用 files/ipin.log，通知常驻显示最近状态。
- 向导三步：1 通知权限 2 电池优化白名单（系统对话框）
  3 自启动/后台运行引导（跳应用详情页；厂商开关无公开 API，
  三星在电池里选不受限制+永不休眠名单，其他品牌开自启动/后台运行）。
- 一键启动：点按钮即 init（名字=品牌-型号-apk）+ 上报 + 心跳。
- 开机自启：BootReceiver 尽力拉起前台服务；Android 12+ 可能拦截
  specialUse 从开机广播启动，失败需手动点一次（未验证，测试机不重启）。
- 构建：`build-apk.sh` 手工链 javac→d8→aapt2→zipalign→apksigner，
  不用 Gradle。工具链在 ~/workspace/tools（JDK17 + SDK34）。
  当前包 debuggable=true（方便 run-as 看日志），上架前去掉。
  签名是自签 debug 钥匙 ipin-debug.keystore。

## 未验证
魅族等其他品牌存活、开机自启、普通人真人试装、Play specialUse 审核。
