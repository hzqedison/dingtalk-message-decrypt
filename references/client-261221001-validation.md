# 9.0.18.261221001 限定解密适配

2026-12-23 本机核验。新组件 SHA-256 为
`d1c30a6d086516fe0d1ed589a5e4a047cf09a66b3d190fa05f0f5ad7a6bc40d2`。
原失败停于 `unsupported_client_fingerprint`，尚未尝试密钥查找；不是缺密钥或认证失败。

## 静态边界

以已核验 `9.0.10.261117008` 组件为基准，使用本机 `pefile` 与 Capstone 5.0.7 x64
基于 PE 异常表（`.pdata`）完整函数边界做指令级归一化对照（屏蔽 RIP 相对位移与外部调用目标，
校验内部跳转与字段偏移）并复核 RTTI 虚表：

- `KeyManager`：`GetInstance`（`0x5FDF400`，57B）与 `KeyManager::ctor`（`0x5FCC010`，485B）
  归一化 `0` 差异，alloc 仍为 `0x1A8`、`key_slot_rva` 为 `0xA74E808`；全部 11 个引用 `key_slot_rva`
  的函数均一一对应（仅 3 个同尺寸查询函数链接序轮换及 2 处尾跳转目标差异）。
- `CryptoKit`：`materialHelper`（`0x6BBA910`，878B）与 `blackboxDecrypt`（`0x6BB9E50`，1,503B）
  归一化 `0` 差异，绑定 `material_table_rva = 0x8EBE1C1`；内存布尔校验 `+0x4D` 与 `+0x7F`
  异或材料与上一版本一致（不落盘或打印材料值）。
- `DTCurrentUser`：精确 RTTI `.?AVDTCurrentUser@biz@mj@@` 唯一绑定 `org_vtable_rva = 0x8B02AC0`；
  `GetInstance`（`0x388C070`，99B，alloc `0x2A38`）`0` 差异，定位 `org_slot_rva = 0xA73C5D8`。
  构造函数 `0x3884F80`（1,344B）至 `+0x2A30` 字段结构完全一致（仅末尾 `+0x2A28` 无关子对象分配从
  `0x228` 变为 `0x170` 1 处指令差异），`0xBB8`/`0xBC0`/`0x2630`/`0x2638` 相关访问器
  （`0x3893A00` 2,648B 与 `0x389FEF0` 3,344B）均 `0` 差异。
- `Conversation`：精确 RTTI `.?AVConversation@object@mj@@` 唯一绑定 `conversation_vtable_rva = 0x8B04D80`、
  首方法 `0x38AE770`（47B，`0` 差异）；全部 4 套 `Conversation::ctor` 均 `0` 差异，确认 `+0x70`、
  `+0x150` 与 `+0x3B0` 字段偏移未变。
- 消息对象/正文 RTTI（`.?AVMessage@object@mj@@` 等）虽在 `.rdata` 唯一匹配并登记于 `NativeLayout`，
  本版本仍刻意不启用驻留正文观察 `typed_messages`。

| 用途 | RVA |
| --- | --- |
| getter / key slot | `0x5FDF400` / `0xA74E808` |
| org slot / org vtable | `0xA73C5D8` / `0x8B02AC0` |
| material table | `0x8EBE1C1` |
| Conversation vtable / 首方法 | `0x8B04D80` / `0x38AE770` |

以上为本机离线 PE/Capstone 静态分析与 RTTI 证据；未执行 DLL、注入、调用目标函数或写进程。

## 运行边界

- 419 项单元测试通过（`python -B -m unittest discover`），保留未知指纹、无布局、错误现场虚表、
  进程身份变化、组织冲突与未启用能力的拒绝行为；仅启用 `ding_key_provider` 与 `conversation_identity`。
- 在目标 Windows 实机上使用空缓存对原失败的未缓存加密正文与加密引用样本各执行独立冒烟：
  均以 `exit=0` 结束，通过 `caller_checks.validate_result` 原文绑定与本地密码学解密验收，
  `unresolved_items=0`、`keys_written_to_disk=false`、`target_functions_called=false`。
- 固定 2026-12-23 00:00—12:00 原始快照 749 条实机复测，恢复非空密文正文 151/151、
  加密引用 36 条（另有缓存 2 条、引用回填 1 条，共 170 条引用可读），`native_conversation_provider`
  单遍完整扫描 3,652 个内存区（约 1.43 GB）解析 93/96 个目标会话（余 3 个群会话由候选拒绝策略拦截）；
  SafeChat 调用 151 次、服务端 `full` 0 次、密钥不落盘。余 11 条空正文加密图片、1 条指向空正文图片之引用及
  1 个策略受限保密群按规则保留缺口（`exit=2/partial`）。以上不代表未测历史时期或 `typed_messages` 可用。

源码和脱敏测试可保留；二进制、业务原文、原始输入及本机证据只存受忽略缓存。
