# IPIN 一键部署

## Windows（双击）
把 `ipin-deploy.bat` 和 `ipin.exe` 放在同一文件夹，双击 bat：
1. 自动 `init` 生成身份（`ipin-home\`，已存在不覆盖）
2. 建 `share\` 上报目录
3. 注册登录自启计划任务 `IPIN-Node`（`ipin-run.bat` 循环保活，断线 10 秒重连）
4. 立即启动 node 上报你自己的 HQ（第 2 参数传 `[hq:port]`，默认占位 `hq.example.com:8093` 不会连任何作者服务器），日志 `ipin-node.log`

卸载自启：`schtasks /Delete /TN "IPIN-Node" /F`，再结束 ipin.exe 进程。
可选参数：`ipin-deploy.bat /nopause [hq:port]`。

## 安卓（一键在 APK 内）
装 `shell/apk/ipin.apk`，打开后按向导三步授权（通知/电池白名单/自启动引导），
点「一键启动」即 init + 上报 HQ + 前台服务心跳保活，无需电脑。

## 其他设备
通用极小核心见 `shell/mini/`（同一源码适配 ESP32/路由器/旧手机/PC 等）。
