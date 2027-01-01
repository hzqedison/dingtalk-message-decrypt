---
name: dingtalk-message-decrypt
description: 读取或整理钉钉聊天记录时使用：运行脚本批量读取并解密单聊、群聊和引用，输出可供 AI 分析的正文。适用于聊天总结、周报、待办、纪要和决策追溯；遇到 dws 加密占位符也使用此技能。
---

# 钉钉消息批量读取

按用户指定的会话和时间运行本技能的 `scripts/dws_decrypt.py`，先读输出的 `summary.json`，再分析 `messages.jsonl`，并说明未读到的内容。

脚本负责批量读取和解密，模型只分析结果。不要逐条调用模型解密，也不要把加密占位符当正文总结。

## 直接执行

以下 `<skill>` 指本 SKILL.md 所在目录。使用当前已认证 dws 账号；不要擅自切账号。为账号/任务使用独立输出目录和 `--scope` 标签。

已有底层 API JSON/JSONL：

```text
python <skill>/scripts/dws_decrypt.py --input <原始文件> --out <结果目录> --scope <账号标签>
```

读取已明确的会话和时间窗（CID 必须来自真实返回）：

```text
python <skill>/scripts/dws_decrypt.py --conversation-id <cid> --start "2026-10-01 00:00:00" --end "2026-10-15 23:59:59" --out <结果目录> --scope <账号标签>
```

跨会话批量读取可用 `--days 92 --kind all`；保持用户指定的时间和会话范围。恢复分页用同一 `--out`、`--scope` 加 `--resume`，不再指定 `--days`。

每次新建输出目录的持续采集，应传 `--read-policy-store <账号私有目录>/read-policy.sqlite3`，并使用经认证核验的账号 scope；它跨批次记住明确的保密群读取限制，直接跳过相关正文请求，保留 partial 和缺口说明。不同账号使用不同文件；不要清除记录来重试已知被禁止的路径。

已确认 `CRYPTO_DISABLED` 时，首次加 `--known-policy-disabled` 记录该事实，后续相同输出目录自动停止重试。纯离线处理加 `--server off --client off`。只有策略确实恢复才用 `--server retry`。

先读 `summary.json`；再按任务读取 `messages.jsonl`。退出码 2 表示保留了部分可用结果，不是脚本崩溃。引用、冲突、剩余密文见 `unresolved.jsonl`；原始记录保留于 `resolved.jsonl`。

跨设备失败先检查 `local_crypto.dependencies` 和 `python_executable`：`local_dependency_unavailable` 表示依赖不可用，按报告的 `install_command` 在同一解释器环境修复后重跑。`Crypto` 对应 `pycryptodome`；`cached_key_count=0` 不能证明客户端缺密钥。详细字段和来源核验见 [跨设备排查](references/automation.md#跨设备排查)。

客户端升级后若 `local_crypto.stop_reason=unsupported_client_fingerprint`，检查
`local_crypto.client_compatibility`；这是磁盘指纹校验失败，尚未进入密钥查找。
可运行 `python <skill>/scripts/client_doctor.py --dll "<实际 MainFrame.dll 路径>"` 生成无正文、无密钥的离线诊断。
已知指纹也不代表业务恢复；新版本接入与验收见 [客户端兼容性](references/client-compatibility.md)。
`261015001`、`261018001`、`261021001` 使用各自的布局，按 DLL 指纹自动选择，无需修改日报或支持项目。
`9.0.10.261117008`、`9.0.18.261221001`、`9.0.20.261229012` 分别启用已核验的密钥与会话身份布局，同样不启用 `typed_messages`；
核验边界见 [261117008 核验记录](references/client-261117008-validation.md)、[261221001 核验记录](references/client-261221001-validation.md) 与 [261229012 核验记录](references/client-261229012-validation.md)。
`9.0.5.261029005` 新增限定的密钥与会话身份布局；客户端驻留正文观察尚未启用。
本机原失败样本与批量恢复须单独验收，见 [261029005 核验记录](references/client-261029005-validation.md)。
`9.0.4.261021001` 已在维护端完成静态核验、真实进程初始化及一条保存正文的修复前后对照；
不代表 DELL 原失败样本、引用或整批恢复已通过。见 [261021001 核验记录](references/client-261021001-validation.md)。
`261018001` 当前标记 `adapter_validation=runtime_batch_reported`：
已收到 DELL 限定原始批次恢复通过的回执，证据文件尚未同步到维护端复核。
每个新批次仍须按实际结果验收，分别报告正文、引用父 ID、原始空字段、附件和策略限制，
不得仅凭已识别客户端或安装成功宣布修复。见 [新版核验记录](references/client-261018001-validation.md)。

## 必须保留的判断

- 单聊和群聊正文都可能加密。高层 `+chat-messages` / `+at-me` 可能只给占位符；需要底层 `chat message list` 的 `content`。脚本负责分页，不传 `--max-items`，不要再绕回 `list-all` / `+search-msg` 来恢复密文。
- 服务端用 `full`，要求 dws >=1.0.63，`--file` 必须是相对文件名（脚本设置 cwd）。`safechat` 中间结果 `1_1_<hex>` 不是明文；脚本的本地后端会继续完成 DING 层，不能单独将中间结果交给模型。不要试 `ding`、清空密钥缓存或升级来修复服务端策略关闭。
- `CRYPTO_DISABLED` 只停止服务端重试，不阻断已验证的本地后端。默认 `--client auto --local-crypto auto` 按消息企业/版本，从已登录且版本匹配的 Windows 客户端定向读取缓存 key，在内存中解包并完成 AES-CBC。key不落盘；不滚屏、不调用目标函数或写进程。另需 `pefile` 和 PyCryptodome。
- 消息有 `oid` 时优先映射，显式 `corpId` 必须一致；缺失时可查精确 CID 的群会话 `corpId`。单聊等缺企业字段时，脚本会一次扫描本批目标的原生会话对象，只有完整扫描、双读稳定、全部候选和两种组织选择分支一致时才采用组织归属。记录来源与时点，不猜当前登录主企业或遍历其他企业key试解。缺身份、缺企业/版本key或未知客户端版本均保留未解决；当前会话元数据不能独立证明全部历史的企业归属稳定。
- `--local-crypto off` 关闭密钥后端，保留已加载正文补充；`--client off` 同时关闭两者。纯离线处理仍用 `--server off --client off`。只有本地解密失败且仍有正文密文时才扫描已加载消息。
- `client_observed` 是客户端观察，不是独立密码学解密；无确切 API 身份的正文保存在单独补充文件，不按时间猜配。没有驻留消息时可得到 0，继续交付已有结果并如实列出缺口。
- 可读数、服务端解密数、客户端补充数、分页完整性分别报告。旧“100% 解密”结论混入过中间信封，不能沿用。

参数语义、恢复/缓存隔离、输出字段与当前验证边界见 [automation.md](references/automation.md)。

`resolved.jsonl` 是输出包装记录，不能直接作为原始 `--input`；误传时返回
`resolved_output_not_raw_input`，不生成零行完成摘要。应使用原始快照，或在独立输入文件中显式提取每条 `original`。

## 加密群文件附件解密（SafeChat + DING 双层）

对于通过 `dws chat +messages-resource-download` 或 `dws drive +download` 落盘、魔数为 `f6 f1` 的加密群文件/钉盘附件，可运行 `scripts/file_decrypt.py` 本地解包并解密：

```text
python <skill>/scripts/file_decrypt.py --input <加密文件> --output <明文输出路径> --corp-id <ding...>
```

- 需已登录且版本匹配的 Windows 钉钉客户端及本机 `SafetyFiles` 缓存（按 `corp_id` 与版本定向解密，不遍历猜企业 key）；密钥只在内存使用，不落盘、不打印。
- 如传入已是明文的文件（PDF/PNG/JPEG/GIF/WEBP/ZIP），会安全直通输出并标记 `status="already_plaintext"`；已存在目标默认不覆盖（需显式 `--overwrite`）。

## 加密聊天图片本机缓存定位（只读）

当 `dws_decrypt.py` 输出的 `unresolved.jsonl` 中出现 `messageType="encrypted"` 且 `content=""`（如 `mediaContent.type="image_ocr"`、`status="unavailable"`）的加密聊天图片、无 `mediaId`/`fileId` 可供下载时，可使用 `scripts/image_cache.py` 从本机 Windows 钉钉客户端缓存（`%APPDATA%\DingTalk\*_v2` / `*_v3\ImageFiles\<org_id>\`）中按时间窗定位已加载的明文原图候选：

```text
python <skill>/scripts/image_cache.py --around "2026-12-14 15:16:27" --window-seconds 120
python <skill>/scripts/image_cache.py --from-unresolved <dws_decrypt输出目录>
```

- 100% 纯磁盘只读（不打开进程、不读内存、不加载 DLL），默认跳过 `.webp` 缩略图并按需支持 `--query <关键词>`、`--space-id <数字空间ID>`、`--org-id <数字orgId>`、`--copy-to <目录>`。
- 仅能命中已在 Windows 钉钉 PC 客户端加载/查看过的图片；输出恒定标记 `api_identity_verified=false`，不自动回填 API 记录，需结合图片内容与群聊上下文复核归属。
- Windows 运行仓库单测建议使用 `python -B -m unittest ...`（禁止生成 `.pyc`），避免触发安全软件对测试字节码缓存的静态误报。

## 维护

调用方接入与解密适配统一在本仓库维护。出现模式日志不符、包装输出误作输入、
小样失败仍续跑或零条输入被当作业务完成时，先读
[调用层接入说明](references/caller-integration/README.md)，使用 `scripts/caller_checks.py`
及同目录迁移示例；不要在各业务项目复制并独立维护校验逻辑。
更新技能不会自动改写现有日报调用脚本，首次接入仍须移植并做合成测试。

源码在独立技能 Git 仓库。改源码后运行仓库的 `sync_to_agents.sh`，同步到 `~/.agents/skills/dingtalk-message-decrypt`，其余宿主通过符号链接跟随。

未来 agent 自动路由由调用方的 dws/chat 技能触发，可用 `scripts/install_routes.py --skill-file <聊天技能的SKILL.md>` 安装可逆路由。它只改指定文件中的标记块，先备份；上游重装覆盖该块后可重跑。不劫持 dws 命令或改其他能力路由。
