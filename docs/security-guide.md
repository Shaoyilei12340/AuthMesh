# Security and Handshake Guide / 安全与握手指南

## English

This document provides a simplified explanation of the security mechanisms used in AuthMesh, along with instructions for key management.

### 1. How it Works (Simplified)

The protocol ensures that only authorized users can connect, and all data remains private and tamper-proof.

1.  **The "Who are you?" Challenge**: When a client connects, the Server sends a random number (Challenge) and its temporary "handshake key". It signs this with its master private key to prove it's the real server.
2.  **The "I am Alice" Response**: The Client checks the server's signature. If valid, it sends back its identity, its own temporary "handshake key", and a signature proving it owns that identity.
3.  **The Secret Handshake**: Both sides combine their temporary keys to create a **Session Key**. Thanks to the math behind X25519, they arrive at the same secret without ever sending it over the wire.
4.  **Locked Box**: All further messages are encrypted with **ChaCha20-Poly1305**. Every message is in a "locked box" that only the holder of the Session Key can open.

### 2. Key Generation (How to get keys)

We provide a built-in tool to generate secure keys.

**Run the tool:**
```powershell
cd server
go run -tags keygen keygen.go
```

**What to do with the output:**
-   **Server Master Key**: Put the `Private Key (Seed)` into `server/config.txt` as `server_signing_seed`.
-   **Server Identity**: Give the `Public Key` to your clients; they need it to verify the server.
-   **Client Keys**: Every user needs their own pair. Put the user's `Public Key` in the server's `user=` list, and give the `Private Key (Seed)` to the user for their client config.

### 3. Key Rotation (Staying Safe)

To maintain long-term security, replace keys periodically (e.g., every 90 days).
1.  Generate new keys using the tool above.
2.  Update the `config.txt` files.
3.  Restart the services.

---

## 中文 (Chinese)

本文档以通俗易懂的方式介绍了 AuthMesh 的安全机制及密钥管理方法。

### 1. 安全流程（通俗版）

本协议确保只有授权用户才能连接，且所有传输内容都经过加密，无法被窃听或篡改。

1.  **“我是谁？”（服务端证明）**：客户端连上来后，服务端先发出一串随机数（挑战值）和一把临时“握手钥匙”。服务端会用自己的“大师私钥”给这些内容盖个章（签名），证明自己是正牌服务器。
2.  **“我是张三”（客户端响应）**：客户端先检查服务端的“印章”。如果是真的，客户端回传自己的身份（如：张三）、它自己的临时“握手钥匙”，以及一个证明自己确实是张三的签名。
3.  **“暗号对接”**：双方把各自的临时钥匙组合在一起，算出本次通话的**会话密钥**。得益于 X25519 算法，双方能在不直接发送密钥的情况下达成一致。
4.  **加密信封**：之后所有的消息都装进 **ChaCha20-Poly1305** “加密信封”里。每个信封都有防拆封条，只有持有会话密钥的人才能打开。

### 2. 生成密钥（如何获取钥匙）

我们提供了一个内置工具来生成安全的密钥。

**运行工具：**
```powershell
cd server
go run -tags keygen keygen.go
```

**结果如何使用：**
-   **服务端大师私钥**：将 `Private Key (Seed)` 填入 `server/config.txt` 的 `server_signing_seed`。
-   **服务端公钥**：这是服务端的“名片”，分发给客户端，填入客户端配置的 `server_public_key`。
-   **客户端密钥**：每个用户一套。把用户的 `Public Key` 存到服务端的 `user=` 列表里，把 `Private Key (Seed)` 交给用户填入客户端配置。

### 3. 密钥更新（保持安全）

为了长期安全，建议定期（如每 90 天）更换密钥：
1.  使用上面的工具生成新密钥。
2.  更新对应的 `config.txt` 配置文件。
3.  重启程序。
