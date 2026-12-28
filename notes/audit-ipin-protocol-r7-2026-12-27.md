# IPIN 协议审计 R7 修复（2026-12-27）

IPIN by Tu Caiyao Ciallo~(∠・ω< )

依据 WorkBuddy 两份静态审计（3 中、11 低、1 提示），本地修复，未推 GitHub、未部署，整体 PARTIAL。

## 已修
- M-1：新增 `ipin_cap_decide3(owner_proof,pool_proof)`，HQ/pool proof 不能替代物主 proof；旧 decide2 共享池三级一律拒；Linux/Windows/mini 调用方迁移。
- M-2：新增 `ipin_unpack_encrypted3_at/_g_at(now)` 严格验会话窗，shell 改用；`_at` 的 now=0 改 fail-closed（init/pack/unpack）。
- M-3 缓解：加密 guard 改 16 发送方桶×16，单发送方灌满只挤自己桶。Sybil 碰桶、桶内环绕、无时间戳新鲜度仍是残余，未写 PASS。
- L-1：ge 解码拒 y>=p 与负零；`ipin_pub_from_id` 拒非曲线/小阶 ID。
- L-2：无 expected_issuer 旧封装改 fail-closed，测试迁 `_from`。
- L-3：type25/33 检查 AEAD 返回，失败擦输出。
- L-4：旧 join decide 对 reject 假设已批准，无确认拒。
- L-5：store deserialize 长未来尾字段流式忽略，已知字段过长仍整库拒。
- L-6：store_delete 验规范 ID。
- L-7：proof caller_id 验规范 ID；proof 字段拒 CR。
- L-8：cap args 全局拒 CR。
- 补充：key_exchange/sign 擦临时敏感数据；cap/session guard 导出拒损坏状态。
- 文档：FREEZE 共享池 proof 与 guard 口径更正。

## 残余 PARTIAL
- session guard 256 满 fail-closed（可用性边界，未改状态格式）。
- enc guard Sybil/环绕重放；无守卫旧入口仍保留兼容，shell 用守卫版。
- 常数时间、32 位真机、生产部署未验。

## 实测
- core 11 测试全过：cap 99/99、fs 62/62、join 68/68、attack 90/90、malformed_fuzz 14888/0，其余 exit 0。
- ASan/UBSan 11 测试全 exit 0。
- Linux/mini shell 语法检查过；Windows 由 gen_win.py 重生成与现文件一致，未做 Windows 真机编译。
