# FIT 466926 免密码刷法探查（2026-12-26 19:20-19:32 CST，PARTIAL）

实验 466926：m3-100/101 grenoble，19:01 开始 60 分钟，约 20:01 CST 到期。
固件：前端 ~/ipin-riot-app/bin/iotlab-m3/ipin-mini-m3.elf (1,695,152 B) / .bin (48,224 B)；已复制到前端 ~/shared/；本地副本 notes/fit-iotlab/ipin-mini-m3.elf/.bin，sha256 elf a73957c1…862、bin b82590cd…706。

## 实测
- SSH 前端通（catu@grenoble，密钥）。~/.iotlabrc 不存在，iotlab-node API 基本认证无密码 403。
- 节点网关端口（前端内测 m3-100/101）：仅 20000（串口）、30000 开；22/80/443/3333/4444/6666/8080/10000 关。
- 20000 串口发 help 无回复（idle 固件沉默）。
- 30000 对换行/help/HTTP/GDB RSP 全部沉默，疑似 debug 通道未激活（需 API --debug-start），前端无 openocd 二进制，无直连 JTAG。
- iotlab-ssh flash 只刷 Linux 节点协处理器且仍要 API 认证配置。
- 串口 bootloader 不可行：STM32 ROM bootloader 需 BOOT0+复位，网关控制、只能经 API，串口本身进不去。

## 可行免密码路线（按推荐）
1. A8-M3 路线（文档确认）：网页预约 1-2 个 archi=a8:at86rf231 grenoble → 前端 ssh root@node-a8-<id>（密钥，免密码）→ iotlab_flash ~/shared/ipin-mini-m3.elf（OpenOCD 刷协 M3，固件已放 shared，NFS 自动挂载）→ /dev/ttyA8_M3 500000 读串口。预约需父 agent 浏览器或涂涂；预约后我全自动。
2. 网页门户刷当前实验：父 agent 浏览器已登录，实验 466926 页节点动作若有 Flash/上传，用本地 elf 上传。门户是否有上传入口未验证；若只要固件 URL，不要公开托管（elf 含测试种子风险），优先上传。
3. 涂涂本人终端跑一次 iotlab-auth -u catu 输密码生成 .iotlabrc，之后 CLI 全自动。密码不进聊天。

未验证：门户 Flash 入口、A8 预约与 iotlab_flash 实刷、30000 真实协议。
