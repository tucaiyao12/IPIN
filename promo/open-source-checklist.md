# IPIN 开源包清单（备齐，不发布）

状态：**PARTIAL，未发布、未推公开仓代码。** 整理日期 2026-12-26。
署名：Tu Caiyao (涂财铫), Independent Researcher。
标识：`IPIN by Tu Caiyao Ciallo~(∠・ω< )`
许可证：Apache License 2.0 + NOTICE 署名（诚实开源、无专利，涂涂已定）。

## 本地 staging 核对（2026-12-26 实测）

本地 git staging 已在 `/tmp/ipin-open-staging` 组好并 `git add -A`（临时目录，发布日按本清单白名单重组，不直接拿临时目录当正式仓）：

| 项 | 值 |
|---|---|
| 文件数 | **168** |
| 总体积 | **2,086,299 B（约 2.0 MB，2026-12-26 清理后重组复扫）** |
| core/ | 42 文件（原生 C 基底源码+测试+DESIGN/FREEZE） |
| shell/ | 116 文件（系统/工具/样板/生态源码，见下） |
| docs/ | 4 文件 |
| 根目录 | README.md、STANDARD.md、LICENSE、NOTICE、PAPER.md、.gitignore |

shell/ 内含：android 1、apk 8（源码+构建脚本）、bridges 3、common 5、deploy 5、ecosystem 13、gateway 11、linux 3、macos 3、mesh 11、midlayer 5、mini 9、no-device 6、ota 2、sample 4、thirdparty 3、tool 8、wasm 6、windows 5，及根下测试脚本 5。

## 公开仓将上传内容（白名单）

| 内容 | 来源 | 说明 |
|---|---|---|
| `README.md` | `promo/README-promo-draft.md` | 宣发版；发布日删 “draft/not published” 字样、更新 24h 与普通人验证结果、填 DOI |
| `STANDARD.md` | `publish/STANDARD.md` | 现公开仓标准，与定版规格对齐后推 |
| `docs/SPEC.md` | `notes/spec-final-2026-12-26.md` | 定版规格 §1–§20 |
| `docs/STANDARD-v0.2.md` | `notes/standard-v0.2.md` | 标准 v0.2 |
| `docs/FAQ.md` | `promo/faq.md` | 与互联网区别/安全/权限/共享池/分层批准 |
| `docs/MEASURED-NUMBERS.md` | `promo/measured-numbers.md` | 唯一数字来源，发布日复核 |
| `LICENSE` | `publish/LICENSE` | Apache 2.0 全文，已核 |
| `NOTICE` | `publish/NOTICE` | Copyright 2026 Tu Caiyao (涂财铫) |
| `PAPER.md` | 新建占位 | 论文链接位：`Preprint DOI: TBD (Zenodo, after validation)`，发布日填真 DOI |
| `core/` | `core/*.c *.h *.md` | 基底：身份/帧/存储/分类/能力判定/分层批准/前向保密+全部测试源码；vendored Ed25519 不加标识冒充 |
| `shell/` 源码 | `shell/**` 白名单扩展名 `.c .h .py .md .sh .bat .java .xml .mjs .html .yml .txt` | 系统三层、网关+收集、中层、节点网、工具源码、样板、生态、bridges、mini、wasm、thirdparty 独立实现、no-device |
| `.gitignore` | 新建 | 挡构建产物/密钥/数据库/状态文件 |

发布资产（不进 git 仓，走 GitHub Release）：`ipin-tool.pyz`、APK、演示视频中英版。发布日用当时最新构建并附 SHA256。

## 剔除清单（绝不上传）

- 密钥/种子：`shell/apk/ipin-debug.keystore`（构建脚本引用它，发布日改成自备 keystore 说明）、任何 seed 文件、`store.txt/store.enc`、`*.state`、`.env*`、`*.db`（含根目录 `midlayer.db`）
- 私人数据：`research/`、`notes/` 内部笔记（规划/审计/论文数据/背书候选与邮件模板）、`paper/` 草稿与备份（只留 PAPER.md 链接位）、`ACCEPTANCE.md`、`一页纸.md`、`基底功能清单.md`、`NAMING.md`
- 宣发内部稿：`promo/outreach.md`、各渠道帖子草稿、演示脚本（视频进 Release 不进仓）
- 私有 CI：`private-ci-staging/`、`private-ci-paths*.bin`、快照同步 json
- 构建产物：全部二进制（exe/apk/pyz/wasm/o/pyc/class/dex/idsig/pdb）、`build/`、`build-opt/`、`dist/`、`__pycache__/`、apk 历史 backup 目录、mini build 目录
- 证据与测试标记：`shell/evidence-*.log`、`survival-*.log`、`mesh/probe/EVIDENCE-*.md`（已从 staging 移除）
- 原型与样本数据：`proto/`（含 sample-pc/sample-phone）、`products/`、`papers/`、`android/` 空壳

## 秘密扫描结果（2026-12-26，staging 全量 grep）

| 检查 | 结果 |
|---|---|
| 私钥块 / GitHub token / AWS key / Bearer 字面量 / 手机号 | **0** |
| keystore/db/store/state/env 文件 | **0**（文件名引用 6 处在构建脚本/README，发布日改说明） |
| Tailscale IP（100.x） | **0** |
| 64 位十六进制 | **2 处**：APK README 的 APK sha256 与签名证书指纹（公开指纹，可留）；probe 内嵌签名测试帧已删（见下） |
| probe 内嵌签名帧 | **0，已清理（2026-12-26）**：`bleak_gatt.py` 运行时用临时身份生成签名帧（`--self-test` 实测 len=378 verify=True，`--print-frame-hex` 供 Java 端）；`CentralActivity.java` 改 Intent `frame_hex` 运行时传入，源码无内嵌帧/发送者 id；probe 设备名改通用 `IPINprobe` |
| 作者 HQ 公网 IP | **0，已改占位（2026-12-26）**：tool `DEFAULT_HQ=hq.example.com:8093`（`IPIN_HQ` 环境变量/--hq 自填）、APK prefs `hq`（默认占位不连作者服务器）、Windows deploy bat 第 2 参数、ESP32 示例 TODO 占位；防滥用。收集端点 `ipin.yaoyaoai.top/collect` 为同意制公开端点，保留 |
| 秘密复扫结论 | 私钥/token/AWS/Bearer/手机号/Tailscale IP/作者 HQ IP/Azure IP/内嵌帧/secret 文件 **全 0**（staging 168 文件重组后全量 grep，2026-12-26） |
| 局域网 IP | 1 处（`tool/test_remote.py` 示例地址 192.168.1.9，非私人） |
| 设备名（meizu/samsung/matepad 等） | 38 处，多在 README/实测数字的诚实限制说明里，可留；源码内 2 处发布日改通用名 |
| 测试标记词 | 12 处，多为文档说明“唯一标记真上报”方法，可留；内嵌测试帧标记随 probe 一并处理 |
| 密码赋值字面量 | 源码 2 处为测试夹具 secret（test_keys/test_aead），非真凭证；发布日可改名 `test_secret` 免误报 |

结论：无真密钥/种子/私人数据进 staging；probe 内嵌帧与默认 HQ IP 两项发布前清理**已完成**。
注意：占位化后作者本人验证/自用须显式填 HQ——工具设 `IPIN_HQ=<作者HQ:8093>`，APK 设 prefs `hq`；Release 资产（tool pyz/APK）发布日须按新源码重打并附 SHA256，旧构建仍含旧默认 HQ 不得直接发。

## 明天发布清单（2026-12-27，顺序不可换）

1. **24h 到期**（11:03:46）：核魅族心跳段结果，如实写进 README/论文/实测数字；给魅族装最新 APK。
2. **涂涂普通人验证**：本人按工具菜单 2 一键装，卡点截图；不过先修工具，不硬发。
3. **论文补数据**：24h+普通人验证结果进中英稿，涂涂审中文稿。
4. **Zenodo DOI**：涂涂账号注册 ORCID+Zenodo，发预印本拿 DOI，填进 README 与 PAPER.md。
5. **发布前清理**：~~probe 内嵌帧、默认 HQ IP~~（2026-12-26 已清理复扫 0）；剩 README 删 draft 字样、数字复核、staging 按白名单重组复扫秘密、tool pyz/APK 按新源码重打。
6. **推代码**：公开仓 `tucaiyao12/IPIN` 推 staging 内容 + Release 资产（tool pyz/APK/演示视频+SHA256）；topics/分类此时才加。
7. **宣发**：GitHub→HN/Reddit/X→B站/抖音同日多点，文案用 promo 草稿改真结果；公司邮件等涂涂逐封看过再发，不群发。

任一步不过：停在该步如实标 PARTIAL，不跳步发布。
