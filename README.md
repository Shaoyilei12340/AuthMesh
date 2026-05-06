# AuthMesh

AuthMesh is a lightweight authenticated TCP client/server pair for delivering subscription data and chat traffic over an encrypted custom protocol.

## English

### Project Layout

- `server/` - Go TCP server
- `client_rs/` - Rust CLI client
- `.github/copilot-instructions.md` - workspace instructions for Copilot

### Protocol

- After TCP connect, the server sends a signed challenge packet.
- The packet carries a 32-byte random challenge, a 32-byte ephemeral X25519 public key, and an Ed25519 signature from the server's long-term signing key.
- The client verifies the server signature, creates its own ephemeral X25519 key pair, and signs the handshake transcript with its Ed25519 private key.
- Both sides derive the session key from the X25519 shared secret with HKDF-SHA256.
- Application packets use ChaCha20-Poly1305 with the wire format:
  - `[4-byte big-endian length][12-byte packet nonce][ciphertext + tag]`
- The encrypted plaintext begins with a 1-byte message type followed by the command or response bytes.

### Configuration

Each binary reads a local `config.txt` from its own directory.

Production key distribution and rotation guidance is documented in [docs/key-lifecycle.md](docs/key-lifecycle.md).
Security and handshake overview: [docs/security-guide.md](docs/security-guide.md).

Server config fields:

- `listen_addr` - TCP listen address
- `subscription` - subscription text returned for `get`
- `reserved_info` - welcome text sent after authentication
- `server_signing_seed` - 32-byte Ed25519 private seed in hex
- `user` - valid identity and client public key, written as `identity:public_key_hex`

Multi-user setup:

- Repeat `user=` on multiple lines, one account per line.
- Example: `user=alice:...` and `user=bob:...`

Client config fields:

- `addr` - server address
- `identity` - client identity
- `private_key` - 32-byte Ed25519 private seed in hex
- `server_public_key` - server Ed25519 public key in hex

### Build

```bash
cd server
go build ./...

cd client_rs
cargo build
```

### Run

```bash
cd server
go run .

cd client_rs
cargo run
```

### Quick Start (Windows PowerShell)

1. Check tools:

```powershell
Get-Command cargo -ErrorAction SilentlyContinue
Get-Command go -ErrorAction SilentlyContinue

cargo --version
go version
```

If needed, install Rust from https://rustup.rs and Go from https://go.dev/dl.

2. Prepare config files:

```powershell
Copy-Item server\config.example.txt server\config.txt
Copy-Item client_rs\config.example.txt client_rs\config.txt
```

Edit the files so the client identity and private key match one `user=` entry on the server, and copy the server public key into the client config.

3. Start the server:

```powershell
cd server
go run .
```

4. Start the client in another terminal:

```powershell
cd client_rs
cargo run
```

5. Try the REPL commands:

```text
get
help
chat
quit
```

Chat mode:
- Type `chat` to enter the shared lobby.
- Type messages to broadcast to all authenticated clients.
- Use `/leave` (or `leave`) to exit chat mode.

Notes:
- Run server and client in separate terminals.
- On non-Windows shells, replace `Copy-Item` with `cp`.

## 中文

### 项目结构

- `server/`：Go 编写的 TCP 服务端
- `client_rs/`：Rust 编写的命令行客户端
- `.github/copilot-instructions.md`：工作区说明

### 协议说明

- 客户端连接后，服务端先发送带签名的握手包。
- 握手包包含 32 字节随机挑战值、32 字节临时 X25519 公钥，以及服务端长期 Ed25519 签名。
- 客户端先验签服务端握手包，再生成自己的临时 X25519 密钥对，并用 Ed25519 私钥对握手转录签名。
- 双方通过 X25519 共享密钥，再结合 HKDF-SHA256 派生会话密钥。
- 后续业务消息使用 ChaCha20-Poly1305 加密，帧格式为：
  - `[4 字节大端长度][12 字节 packet nonce][ciphertext + tag]`
- 解密后的明文第 1 个字节表示消息类型，后面是命令或响应内容。

### 配置说明

各二进制程序都从自身目录读取本地 `config.txt`。

生产级密钥分发与轮换方案见 [docs/key-lifecycle.md](docs/key-lifecycle.md)。
安全与握手流程说明见 [docs/security-guide.md](docs/security-guide.md)。

服务端配置字段：

- `listen_addr`：TCP 监听地址
- `subscription`：执行 `get` 时返回的订阅文本
- `reserved_info`：认证成功后发送的欢迎信息
- `server_signing_seed`：服务端 Ed25519 私钥种子，hex 编码，32 字节
- `user`：合法用户列表，每项写成 `identity:public_key_hex`

多用户配置方式：

- 直接重复写多行 `user=`，每行对应一个用户。
- 例如：`user=alice:...`、`user=bob:...`

客户端配置字段：

- `addr`：服务端地址
- `identity`：客户端身份
- `private_key`：客户端 Ed25519 私钥种子，hex 编码，32 字节
- `server_public_key`：服务端 Ed25519 公钥，hex 编码，32 字节

### 构建

```bash
cd server
go build ./...

cd client_rs
cargo build
```

### 运行

```bash
cd server
go run .

cd client_rs
cargo run
```

### Windows PowerShell 快速开始

1. 检查工具：

```powershell
Get-Command cargo -ErrorAction SilentlyContinue
Get-Command go -ErrorAction SilentlyContinue

cargo --version
go version
```

如果未安装，请先安装 Rust 和 Go。

2. 准备配置文件：

```powershell
Copy-Item server\config.example.txt server\config.txt
Copy-Item client_rs\config.example.txt client_rs\config.txt
```

编辑配置文件，使客户端的 `identity` 和 `private_key` 与服务端某一条 `user=` 记录匹配，并把服务端公钥写入客户端配置。

3. 启动服务端：

```powershell
cd server
go run .
```

4. 在另一个终端启动客户端：

```powershell
cd client_rs
cargo run
```

5. 在客户端里尝试命令：

```text
get
help
chat
quit
```

聊天室模式：
- 输入 `chat` 进入大厅。
- 直接输入内容即可广播给所有已认证客户端。
- 输入 `/leave`（或 `leave`）退出聊天室。

说明：
- 服务端和客户端建议分开终端运行。
- 非 Windows 环境下把 `Copy-Item` 换成 `cp` 即可。
