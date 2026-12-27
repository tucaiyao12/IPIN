# FIT IoT-LAB 真机申请材料（2026-12-26，PARTIAL）

状态：未注册、未跑真节点。卡点是注册需涂涂本人确认邮箱/密码与组织信息；子智能体无 live browser，不能代填提交。

## 官方条件（2026-12-26 查）
- 开放 testbed，免费，需账号；注册表全字段必填：First name / Last name / Email / Password / Confirm / User category / Organization / City / Country / Motivations；SSH key 可选可后加。
- 官方要求 academic or professional email；普通个人邮箱可能被拒（文档原文截断，未实测提交）。
- 提交后激活链接 24 小时有效，激活后再发登录信息；注册即接受 Terms of Service；自动订阅 users 邮件列表。
- 每站点 frontend 存储配额 2 GB；一年无实验账号会被停用活动清理。
- 来源：https://www.iot-lab.info/testbed/signup ；https://devwww.iot-lab.info/docs/getting-started/user-account/

## 需涂涂给/确认（合并一次）
1. 用哪个邮箱注册（最好学校/职业邮箱；没有就用个人邮箱试，被拒再想办法，不编造机构邮箱）
2. 密码走安全页面本人设，不进聊天
3. Organization / City / Country 怎么填（是否写学校由涂涂定；论文不写学校与注册表是两回事）
4. User category 选 student
5. Motivations 草稿（可直接用）：
   "Independent researcher developing IPIN, an open protocol for permissioned device data reporting and capability invocation. I want to validate a 31 KB C mini node (Ed25519 identity, signed reporting, level-2 read / level-3 owner-confirmed capability calls) on real STM32 M3 nodes, measure flash/RAM and signing latency, and test 802.15.4 reporting to a border router. Results will be reported honestly as partial if incomplete."

## 注册后跑真节点路径
1. 激活邮箱 → 拿 login → 加 SSH 公钥（瑶瑶生成专用密钥对，私钥只存本机）
2. ssh <login>@grenoble.iot-lab.info（或 saclay/lille），iotlab-auth
3. 预约 2 个 m3:at86rf231 节点 60 分钟：iotlab-experiment submit -n ipin-mini -d 60 -l 2,archi=m3:at86rf231+site=grenoble
4. M3 = STM32F103REY Cortex-M3 72MHz，64KB RAM，256KB ROM（官方页；部分论文写 512KB，以官方为准），AT86RF231 2.4GHz 802.15.4。mini small thumb 31,612B 本体可装，余量给 RIOT/Contiki 网络栈+平台代码。
5. 固件路线：RIOT 或 Contiki-NG 做 802.15.4/6LoWPAN，mini 回调接 UDP/TCP 到 border router/A8 节点，再转发 HQ；先串口 nc <node> 20000 验证签名/上报/能力，再联网。注意 M3 无 WiFi/以太网直连公网，不能直接 TCP 到阿里云 HQ，必须经 A8/frontend 桥。
6. 验收：真节点签名上报进 HQ 数据库 + 另一方查到 + 二级 status 通 + 三级无 proof 拒/物主 proof 通 + 陌生拒；缺一 PARTIAL。

## Wokwi 备选（模拟，非真机）
- 免费 Community：无限模拟，ESP32/S2/S3/C3/C6/H2，自定义 .bin/.elf 可载入，Wokwi-GUEST WiFi 出站 TCP/UDP 通（公共网关被监控，勿放真种子/令牌），入站不通（付费私有网关才行），蓝牙不模拟，CPU 约 8MHz 上限。
- 用法：ESP32 固件出站连 HQ 上报+心跳可测；被调用需 HQ 转发同一连接，与 mini 现设计兼容。结果只能写模拟，不能写真机。
