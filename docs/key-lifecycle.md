# Key Lifecycle and Rotation Plan

## English

This document describes a production-grade key distribution and rotation scheme for AuthMesh.

## Goals

- Keep long-term identity keys off the server where possible.
- Make server compromise insufficient to impersonate clients.
- Allow server-side revocation and rotation without redeploying clients.
- Support staged rotation with overlap so clients and servers can migrate safely.
- Preserve the current transport design: signed handshake, ephemeral X25519, HKDF-SHA256, and ChaCha20-Poly1305.

## Key Hierarchy

Use three distinct key classes.

- Root signing keys for the deployment or organization.
- Server long-term signing key used to authenticate the server handshake.
- Client long-term signing keys used only to authenticate client identity.

Recommended key types:

- Ed25519 for long-term identity and authentication.
- X25519 for per-connection ephemeral key agreement.

Recommended key identifiers:

- `key_id` for each server signing key.
- `identity` plus `key_id` for each client key entry.

## Trust Model

The server should never store client private keys.

The client should pin either:

- the server public key directly, or
- a small root of trust that signs the server public key.

For production, the second option is preferred because it enables rotation without shipping a new client binary for every server key change.

## Distribution Model

### Server-side

Store the following on the server:

- `server_signing_private_key` in a protected secret store.
- `server_signing_public_key` in config or metadata.
- a client allowlist containing `identity`, `client_public_key`, `status`, `not_before`, `not_after`, and optional `key_id`.

Never store client private keys on the server.

### Client-side

Store the following on each client:

- `client_private_key` in a local secret store or OS credential vault.
- the pinned server public key or root public key.
- optional `server_key_id` or certificate chain metadata.

## Provisioning Flow

### 1. Generate a root of trust

Create an offline root signing key pair.

- Keep the private key offline.
- Distribute only the public key into client bootstrap material.

### 2. Issue server keys

Generate a server Ed25519 key pair for each environment.

- Example environments: `dev`, `staging`, `prod`.
- Store the server private key in a secret manager or HSM-backed vault.
- Publish the server public key through a signed metadata record.

### 3. Issue client keys

Generate one client Ed25519 key pair per human user or device.

- Bind each key to exactly one identity.
- Require a unique `key_id` so rotation can overlap old and new keys.
- Never share the same client private key across multiple devices unless the operational model explicitly allows it.

### 4. Distribute bootstrap material

Client bootstrap should contain only:

- the root public key, or
- the server public key pinned for that environment.

It should not contain reusable shared secrets.

## Recommended On-Disk Format

Use separate files for secrets and public metadata.

Example server metadata:

```text
listen_addr=0.0.0.0:9991
subscription=vpn://example-subscription
reserved_info=Welcome to SG-Sub System. Authorized.
server_key_id=prod-2026-05
server_signing_public_key=hex...
client=alice:key_id=alice-2026-05:public_key=hex...:status=active:not_before=2026-05-01T00:00:00Z:not_after=2026-08-01T00:00:00Z
client=bob:key_id=bob-2026-05:public_key=hex...:status=active:not_before=2026-05-01T00:00:00Z:not_after=2026-08-01T00:00:00Z
```

Example client metadata:

```text
addr=127.0.0.1:9991
identity=alice
key_id=alice-2026-05
private_key=hex...
server_key_id=prod-2026-05
server_public_key=hex...
```

The current codebase does not yet parse these extended fields, but this is the target production shape.

## Rotation Policy

### Server signing key rotation

Rotate the server signing key on a fixed cadence.

- Recommended cadence: every 90 days.
- Keep the previous server public key valid during an overlap window.
- During overlap, sign new challenges with the new key, but accept the old key for clients that have not refreshed metadata.

### Client key rotation

Rotate client keys independently from server keys.

- Recommended cadence: every 90 to 180 days for human-operated devices.
- Use shorter windows for high-risk environments.
- Keep the old client public key active until the new key is confirmed working.

### Root key rotation

Rotate the root of trust rarely.

- Recommended cadence: years, not months.
- Require an explicit migration campaign because it affects client bootstrap trust.

## Rotation Workflow

### Server-side rotation steps

1. Generate a new server signing key.
2. Publish the new server public key with a new `server_key_id`.
3. Begin dual-signing or accepting both old and new metadata during overlap.
4. Update clients gradually.
5. Disable the old server key after the overlap window ends.

### Client-side rotation steps

1. Generate a new client key pair.
2. Register the new client public key with the server as `pending`.
3. Distribute the new client private key to the device securely.
4. Confirm the client can authenticate with the new key.
5. Mark the old key as `retiring`, then `revoked` after the overlap window.

## Revocation Policy

Revoke keys immediately in these cases:

- private key exposure
- device theft
- account deletion
- repeated authentication failure suggesting compromise

Recommended revocation behavior:

- server rejects revoked client keys immediately
- clients reject revoked server keys immediately if the trust anchor supports revocation metadata
- log the revocation event with timestamp, key identifier, and reason

If the client only pins a single server public key and has no revocation channel, server rotation must be handled by publishing a new client configuration bundle before cutover.

## Metadata Signing

All key distribution metadata should itself be signed.

- Sign server public key bundles with the root private key.
- Sign client enrollment records with an admin provisioning key.
- Include `key_id`, `not_before`, `not_after`, and `status` in the signed payload.

This prevents unauthorized key replacement in configuration files or provisioning systems.

## Secret Storage Requirements

Store private keys in one of the following:

- HSM or cloud KMS for servers
- OS secure storage for desktop clients
- encrypted files with strong local access controls for development only

Do not store production private keys in plain text config files.

If a development config must contain a private key, keep it only for local testing and never reuse it in staging or production.

## Audit Requirements

Log the following events:

- key generation
- key registration
- key activation
- key rotation
- key revocation
- authentication success and failure

Do not log private key material.

Log at least:

- `identity`
- `key_id`
- `server_key_id`
- timestamp
- outcome

## Recovery Plan

If a server signing key leaks:

1. Generate a replacement key immediately.
2. Mark the leaked key revoked.
3. Publish the new server public key bundle.
4. Force clients to refresh metadata.
5. Investigate access logs for misuse.

If a client key leaks:

1. Revoke the affected client key.
2. Generate a replacement key.
3. Re-enroll the client with the new key.
4. Review recent session logs for suspicious access.

If the root key leaks:

1. Treat the deployment trust chain as compromised.
2. Freeze new enrollments.
3. Re-issue a new root.
4. Re-bootstrap all clients.

## Migration Path From the Current Repo

The current repository already has the right transport primitives:

- signed challenge
- ephemeral X25519
- HKDF-SHA256
- ChaCha20-Poly1305

Recommended next steps:

1. Add `key_id`, `not_before`, `not_after`, and `status` to config parsing.
2. Move private keys out of plain `config.txt` for production builds.
3. Add support for signed server metadata bundles.
4. Add revocation checking at client startup.
5. Add key rotation tests that cover overlap and revocation.

## Suggested Operational Defaults

- Server signing key rotation: 90 days
- Client key rotation: 90 to 180 days
- Root key rotation: 1 to 3 years
- Overlap window: 7 to 30 days
- Revocation propagation: immediate for server-side checks, next-startup for client-pinned metadata

## Practical Rule of Thumb

Use public/private keys for identity.
Use ephemeral X25519 for session secrecy.
Use HKDF only to bind the handshake into a session key.
Use signed metadata and key identifiers for distribution and rotation.

## 中文

本文档旨在为 SG-Sub 提供生产级的密钥分发及轮换机制建议。

## 设计目标

*   **私钥最小化分布**：尽可能避免在服务端存储长期身份私钥。
*   **防冒充机制**：确保即使服务端被攻破，攻击者也无法伪造客户端身份。
*   **解耦部署**：支持在不重新发布客户端程序的情况下，完成服务端密钥的吊销与轮换。
*   **平滑迁移**：支持带“重叠窗口”的分阶段轮换，确保客户端与服务端安全过渡。
*   **兼容现有设计**：保留签名握手、临时 X25519、HKDF-SHA256 及 ChaCha20-Poly1305 等传输特性。

## 密钥分层架构

系统采用三层密钥体系：

1.  **根签名密钥 (Root Key)**：用于整个组织或部署环境的最高级签名。
2.  **服务端长期签名密钥 (Server Signing Key)**：用于在握手阶段验证服务端身份。
3.  **客户端长期签名密钥 (Client Signing Key)**：仅用于客户端身份认证。

**推荐算法：**
*   **长期认证**：使用 **Ed25519** 算法。
*   **会话协商**：使用 **X25519**（临时密钥对）。

**推荐标识符：**
*   服务端：使用 `key_id` 区分不同版本的签名密钥。
*   客户端：使用 `identity`（身份）+ `key_id`（密钥版本）组合标识。

## 信任模型

*   **服务端**：严禁存储任何客户端私钥。
*   **客户端**：必须采用以下两种 **固定 (Pinning)** 方式之一：
    *   直接固定服务端公钥（简单，但维护成本高）。
    *   **（推荐）** 固定一个小型**根信任锚 (Root of Trust)**。该根密钥负责签署服务端公钥，从而在无需更新客户端二进制文件的情况下实现服务端密钥轮换。

## 分发模型

### 服务端配置
在服务器上持久化以下内容：
*   **受保护存储**：`server_signing_private_key`（存放于加密库、KMS 或 HSM）。
*   **配置/元数据**：`server_signing_public_key`。
*   **客户端白名单**：包含 `identity`、`client_public_key`、`status`、`not_before`、`not_after` 及可选的 `key_id`。

### 客户端配置
在各客户端设备上持久化：
*   **本地安全存储**：`client_private_key`（存放于 OS 凭据库或加密存储）。
*   **信任根**：固定的服务端公钥或根公钥。
*   **元数据**：可选的 `server_key_id` 或证书链信息。

## 初始化与签发流程

1.  **构建信任根**：
    *   离线生成根签名密钥对。
    *   **私钥**必须冷存储（物理隔离）；**公钥**植入客户端初始安装包。

2.  **签发服务端密钥**：
    *   为各环境（如 `dev`, `prod`）生成独立的 Ed25519 密钥对。
    *   私钥存入秘钥管理器（Secret Manager）或硬件加密模块。
    *   通过带签名的元数据记录发布公钥。

3.  **签发客户端密钥**：
    *   为每个用户或设备生成唯一的 Ed25519 密钥对，并与 `identity` 绑定。
    *   分配唯一的 `key_id` 以支持新旧密钥重叠轮换。
    *   **严禁**在多设备间共用同一私钥（除非业务逻辑特殊允许）。

4.  **引导材料分发**：
    *   客户端引导包仅包含**根公钥**或针对特定环境固定的**服务端公钥**。
    *   禁止包含任何可重用的共享密钥（Shared Secrets）。

## 推荐的磁盘存储格式

建议将敏感私钥与公开元数据分开存放。

**服务端元数据示例 (Metadata):**
```text
listen_addr=0.0.0.0:9991
subscription=vpn://example-subscription
reserved_info=Welcome to SG-Sub System. Authorized.
server_key_id=prod-2026-05
server_signing_public_key=hex...
client=alice:key_id=alice-2026-05:public_key=hex...:status=active:not_before=2026-05-01T00:00:00Z:not_after=2026-08-01T00:00:00Z
```

**客户端配置示例:**
```text
addr=127.0.0.1:9991
identity=alice
key_id=alice-2026-05
private_key=hex...
server_key_id=prod-2026-05
server_public_key=hex...
```

## 轮换策略

### 1. 服务端签名密钥轮换
*   **周期**：建议每 **90 天** 一次。
*   **兼容性**：在重叠期内，旧公钥保持有效。
*   **逻辑**：服务端使用新密钥签署 Challenge，但仍接受尚未更新元数据的客户端使用旧密钥建立连接。

### 2. 客户端密钥轮换
*   **周期**：人工操作设备建议 **90 至 180 天**；高风险环境缩短周期。
*   **平滑切换**：在新密钥确认可用前，保留旧公钥的激活状态。

### 3. 根密钥轮换
*   **周期**：以**年**为单位。
*   **影响**：由于涉及客户端引导信任根的变更，需配合专门的迁移计划。

## 轮换工作流

### 服务端轮换步骤
1.  生成新密钥对并分配新 `server_key_id`。
2.  发布新公钥。
3.  **双向期**：服务端同时接受新旧元数据。
4.  逐步引导客户端更新配置。
5.  重叠窗口结束后，彻底禁用旧密钥。

### 客户端轮换步骤
1.  客户端生成新密钥对。
2.  向服务端注册新公钥，状态标记为 `pending`（待定）。
3.  安全下发新私钥至客户端设备。
4.  验证客户端能否使用新密钥成功认证。
5.  将旧密钥标记为 `retiring`（退役），过渡期后改为 `revoked`（吊销）。

## 吊销策略

**出现以下情况必须立即吊销密钥：**
*   私钥泄露、设备丢失或被盗。
*   账号被注销。
*   出现异常的连续认证失败（疑似爆破或攻击）。

**吊销行为规范：**
*   **服务端响应**：立即拒绝已吊销的客户端密钥。
*   **客户端响应**：若信任根支持吊销列表，客户端应立即拒绝失效的服务端密钥。
*   **审计记录**：记录吊销时间、密钥 ID 及原因。

## 元数据签名保护

所有分发的元数据本身必须经过签名，以防篡改：
*   **服务端公钥包**：由根私钥签名。
*   **客户端注册记录**：由管理员或签发系统签名。
*   **载荷内容**：必须包含 `key_id`、有效期（`not_before`/`not_after`）和 `status`。

## 私钥存储合规要求

*   **服务端**：强制使用 HSM、云 KMS 或受保护的 Secret Store。
*   **桌面客户端**：使用操作系统级的安全存储（如 Keychain, DPAPI）。
*   **开发环境**：仅限本地测试使用加密文件，**严禁**将开发环境密钥用于生产。
*   **配置文件**：生产环境下配置中不得出现明文私钥。

## 审计要求

必须记录以下关键事件（**严禁记录私钥内容**）：
*   密钥的生成、注册、激活、轮换及吊销。
*   身份认证的成功与失败。
*   **必记录字段**：`identity`、`key_id`、`server_key_id`、时间戳、操作结果。

## 应急恢复预案

*   **服务端密钥泄露**：立即签发替换密钥，吊销旧密钥，强制客户端刷新元数据，并审查异常访问日志。
*   **客户端密钥泄露**：吊销该客户端，重新执行入网流程（Re-enrollment）。
*   **根密钥泄露**：**最高级安全事故**。停止所有新用户入网，重新生成根密钥，并对所有客户端进行重新引导（Re-bootstrap）。

## 迁移路线图 (从当前版本)

1.  **扩展配置解析**：增加对 `key_id`、有效期和状态字段的支持。
2.  **秘钥脱敏**：生产构建中将私钥从明文 `config.txt` 移至安全存储。
3.  **引入元数据包**：实现对已签名的服务端元数据包的解析。
4.  **增加吊销校验**：在客户端启动阶段加入吊销状态检查。
5.  **自动化测试**：编写覆盖密钥重叠、平滑轮换及吊销场景的测试用例。

## 建议运营参数

*   **服务端轮换周期**：90 天
*   **客户端轮换周期**：90 - 180 天
*   **重叠窗口 (Overlap)**：7 - 30 天
*   **根密钥寿命**：1 - 3 年
*   **吊销传播速度**：服务端即时生效；客户端在下次启动或刷新时生效。