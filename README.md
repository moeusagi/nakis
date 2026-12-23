# Nakis 🍓

> **小窝在这里 →** [Telegram](https://t.me/nakis_proxy)

---

### 🧰 服务端一键脚本

```sh
curl -fsSL https://raw.githubusercontent.com/n-yarvex/nakis/main/nakis-install.sh -o nakis-install.sh && bash nakis-install.sh
```

脚本默认使用 **TCP + TLS**。安全层可以选 `tls` 或 `enc`（自定义统一密钥加密层，无需证书，搭建时自动配置校时服务）：在向导弹出「安全层」时选择，或者无人值守安装：

```sh
NAKIS_SECURITY=enc NAKIS_YES=1 bash nakis-install.sh
```

安装完成后运行 `nakisctl` 进入中文管理菜单；常用命令：

```sh
nakisctl link
nakisctl detail
nakisctl check
nakisctl security enc
nakisctl security tls
nakisctl key
nakisctl timesync
nakisctl decode 'nakis://...' [client.json]
nakisctl nodes [sub.txt|URL] [-n 序号]
nakisctl help
```

`NAKIS_ADVANCED=1` 可在安装/配置向导中展开全部高级参数；`nakisctl config` 也可随时调整。高级参数既可用交互向导设置，也可用 `NAKIS_*` 环境变量无人值守指定（见 `nakisctl help`）。切换安全层后会自动重建链接，客户端需要重新导入新链接。

---

### 🔑 统一密钥

TLS 认证与 ENC 共用同一把 32 字节随机密钥。配置里只写 `"key"`：

- 生成：`nakis key`，或 `nakis key -out paw.key`；输出可直接贴进服务端/客户端的 JSON。
- 格式：32 字节随机数的 base64；生成器输出 43 字符无填充 base64url，带填充的标准 base64 或 base64url 也接受并会规范化。全零密钥会被拒绝。
- 服务端安装脚本把密钥保存在 `$CONF/paw.key`（权限 600），并自动写入 `server.json` 和分享链接。
- 轮换：`nakisctl key` 重新生成密钥；旧链接和旧会话立刻失效。
- 分享链接把密钥放在 `nakis://` 的 userinfo 中，不另设独立参数；链接不带版本号（最新版就是第一版）。解析时兼容多种 base64 输入形式并统一规范化。

生成密钥：

```sh
nakis key
nakis key -out paw.key
```

服务端 `server.json`（TLS）：

```json
{
  "listen": "0.0.0.0:8443",
  "key": "<32-byte-base64-key>",
  "security": "tls",
  "tls_cert": "/etc/nakis/cert.pem",
  "tls_key": "/etc/nakis/key.pem"
}
```

服务端 `server.json`（ENC）：

```json
{
  "listen": "0.0.0.0:8443",
  "key": "<32-byte-base64-key>",
  "security": "enc"
}
```

客户端 `client.json`（TLS）：

```json
{
  "listen": "127.0.0.1:1080",
  "server": "1.2.3.4:8443",
  "key": "<32-byte-base64-key>",
  "security": "tls",
  "sni": "example.com",
  "tls_pins": ["<self-signed-cert-sha256>"]
}
```

客户端 `client.json`（ENC）：

```json
{
  "listen": "127.0.0.1:1080",
  "server": "1.2.3.4:8443",
  "key": "<32-byte-base64-key>",
  "security": "enc"
}
```

`security` 默认 `tls`，只能填 `tls` 或 `enc`。TLS 模式下还可用 `sni`、`tls_pins`、`ech_config` 等 TLS 字段；ENC 模式不接受任何 TLS 字段（SNI / 证书 / pin / ECH 等），服务端也不会出现 `tls_cert`、`tls_key`、`ech_keys`。两种安全层都直接跑在 TCP 上，不复用上下行双连接。

分享链接格式：

```sh
nakis://<key>@1.2.3.4:8443?sni=example.com&pin=<sha256hex>#nakis
nakis://<key>@1.2.3.4:8443?security=enc#nakis
```

链接只接受 `security`、`sni`、`pin`、`ech`、`alt` 这些参数；TLS 是默认安全层，链接里省略 `security`，ENC 才写 `security=enc`。多个地址用 `alt`，节点名放在 `#` 后；多余或未知参数会被拒绝。

---

### 🚀 安全层

Nakis 在 TCP 上承载一套复用层，复用层里同时跑流与 datagram；安全层二选一，切换后 SOCKS5 和 UDP 转发语义保持一致：

| `security` | 说明 |
| --- | --- |
| `tls`（默认） | TCP 上跑标准 TLS 1.3 + HMAC 绑定认证，支持证书指纹、系统 CA 与 ECH；提供前向保密 |
| `enc` | 自定义「海豹」握手与帧格式，统一密钥双向认证 + ChaCha20-Poly1305，密钥每 2 分钟轮换；不启用证书、ECH、SNI |

ENC 说明：

- 握手使用统一密钥做 3 消息双向认证；每次连接开头是随机 8 字节 magic 和随机 nonce，没有固定明文标识，握手与数据包都带随机填充。
- 防重放基于时间与序号：握手和数据密钥都绑定 2 分钟 epoch，服务端在时间窗口内缓存已用会话 ID；每方向严格递增序号，密钥随 epoch 自动轮换，重放或乱序注入会直接断开。
- ENC 没有 TLS，因此不提供前向保密；请像密码一样保管密钥并及时轮换。
- ENC 依赖服务端时钟准确；`nakis-install.sh` 会在配置 ENC 时自动启用并检查校时服务（chrony / systemd-timesyncd），也可手动运行 `nakisctl timesync`。
- `send_pack`、`send_tail`、`shape_up` 在 TLS 与 ENC 下都生效；`max_carriers`、`window`、`max_window` 等复用层参数同样共用。

### 📦 UDP 转发

SOCKS5 `UDP ASSOCIATE` 使用复用层的独立 datagram 关联，不把 UDP 伪装成流；TLS 与 ENC 两种安全层下语义相同：

- 客户端为每个本地 UDP 关联建立一条 datagram 会话；每个 SOCKS UDP 报文自带目标地址（域名或 IP 与端口），服务端按每个报文独立解析和发送。
- 服务端以实际解析出的目标 `IP:端口` 维护回包映射；只有当回包来自该映射时才转发，未请求的来源会被丢弃。回包保留客户端请求时的 FQDN 身份，不会变成裸 IP。
- 复用层严格区分流与 datagram，防止用流帧或错误长度破坏关联；UDP 报文载荷上限为 16 KiB，超出会被拒绝。
- 两种安全层最终都只使用 TCP：防火墙 / 云安全组放行 TCP 端口即可，不需要放行 UDP。

---

### 📚 文档在这里
https://nakis.nyarvex.top/

### 📄 许可证

本项目使用标准 [MIT License](LICENSE)。
