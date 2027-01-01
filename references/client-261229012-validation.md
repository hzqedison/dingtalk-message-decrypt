# 9.0.20.261229012 限定解密适配与 `_v3` 目录支持

2027-01-01 本机核验。新组件 SHA-256 为
`5964d1a0eefacbcc907f96c75306c2a96b398412c9fa7acc4632152fc31e0468`。
原失败停于 `unsupported_client_fingerprint`（同时本机客户端配置目录已从 `*_v2` 升级为 `*_v3`）。

## 静态边界

使用本机 `pefile` 与 Capstone 5.0.7 x64 基于 PE 异常表（`.pdata`，308,103 个函数）完整函数边界
做指令级静态核验并复核 MSVC x64 RTTI 虚表：

- `KeyManager`：`GetInstance`（`0x6246F10`，57B）与 `KeyManager::ctor`（`0x6233B20`，485B）
  结构一致，alloc 仍为 `0x1A8`、`key_slot_rva` 为 `0xAB02FE8`；11 个引用 `key_slot_rva` 的函数
  与上一版本一一对应，确认 `+0x0` 标志、`+0x98` 红黑树头及 `+0x20`/`+0x68`/`+0x70`/`0x60` 偏移未变。
- `CryptoKit`：`materialHelper`（`0x6E67A50`，878B）指令结构一致，绑定 `material_table_rva = 0x91C5431`；
  确认 `+0x4D` 与 `+0x7F` 长度 `0x24` 异或取料方式未变（不落盘或打印材料值）。
- `DTCurrentUser`：精确 RTTI `.?AVDTCurrentUser@biz@mj@@` 唯一绑定 `org_vtable_rva = 0x8DFC0D0`；
  `GetInstance`（`0x3A45220`，99B，alloc `0x2A38`）调用 `DTCurrentUser::ctor`（`0x3A3E0F0`，1,344B），
  定位 `org_slot_rva = 0xAAF08D8`。
- `Conversation`：精确 RTTI `.?AVConversation@object@mj@@` 唯一绑定 `conversation_vtable_rva = 0x8DFE3C0`、
  首方法 `0x3A679D0`（47B）；全部构造/析构函数确认 `+0x70`、`+0x150` 与 `+0x3B0` 偏移未变。
- 消息对象 RTTI（`.?AVMessage@object@mj@@` 等）已唯一匹配并登记于 `NativeLayout`，
  本版本仍刻意不启用驻留正文观察 `typed_messages`。

| 用途 | RVA |
| --- | --- |
| getter / key slot | `0x6246F10` / `0xAB02FE8` |
| org slot / org vtable | `0xAAF08D8` / `0x8DFC0D0` |
| material table | `0x91C5431` |
| Conversation vtable / 首方法 | `0x8DFE3C0` / `0x3A679D0` |

## `_v3` 本地缓存目录适配

`file_decrypt.py`（`SafetyFiles`）与 `image_cache.py`（`ImageFiles`）均由原先仅匹配 `*_v2`
扩展为正则 `^(.+)_v(\d+)$`（自动忽略 `*_v3_tmp` 等临时目录）：同一账号同时残留 `_v2` 与 `_v3` 时
按版本号选取最高版本目录；存在多个不同账号目录时仍严格 fail-closed 报错并要求显式指定。

## 运行边界

- 全部单元测试通过（`python -B -m unittest discover -s tests`），保留未知指纹、无布局、
  多账号歧义与未启用 `typed_messages` 的拒绝行为。
- 目标 Windows 实机验收：
  - `client_doctor.py` 返回 `status=recognized`、`profile_id=windows-x64-261229012`（exit 0）。
  - `file_decrypt.py` 无需手动传参自动发现 `*_v3/SafetyFiles`，完成 SafeChat + DING 双层加密 PDF 解密
    （`layers=["safechat", "ding_binary"]`、`detected_format="pdf"`、`integrity_warning=null`）。
  - `ConversationIdentityProvider` 单遍完整扫描 2,828 个内存区（约 0.81 GB），`scan_completed=true` 且目标会话解析成功。
  - `image_cache.py --from-unresolved` 无需手动传参自动发现 `*_v3/ImageFiles/<org_id>`（`api_identity_verified=false`）。
