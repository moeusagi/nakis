# Nakis 🍓

> **小窝在这里 →** [Telegram](https://t.me/nakis_proxy)

---

### 🧰 服务端一键脚本

```sh
curl -fsSL https://raw.githubusercontent.com/n-yarvex/nakis/main/nakis-install.sh -o nakis-install.sh && bash nakis-install.sh
```

脚本默认使用 **TCP + TLS**。需要走 NUDP（UDP over TCP，统一密钥认证，搭建时自动配置校时服务）时，可在向导里选择传输方式，或无人值守安装：

```sh
NAKIS_TRANSPORT=nudp NAKIS_YES=1 bash nakis-install.sh
```

安装完成后运行 `nakisctl` 进入中文管理菜单；常用命令：

```sh
nakisctl link
nakisctl detail
nakisctl check
nakisctl transport nudp
nakisctl key
nakisctl timesync
nakisctl decode 'nakis://...' [client.json]
nakisctl nodes [sub.txt|URL] [-n 序号]
nakisctl help
```

`NAKIS_ADVANCED=1` 可在安装/配置向导中展开全部高级参数；`nakisctl config` 也可随时调整。高级参数既可用交互向导设置，也可用 `NAKIS_*` 环境变量无人值守指定（见 `nakisctl help`）。

---

### 🔑 统一密钥

TCP 认证与 NUDP 共用同一把 32 字节随机密钥。配置里只写 `"key"`：

- 生成：`nakis key`，或 `nakis key -out paw.key`；输出可直接贴进服务端/客户端的 JSON。
- 格式：32 字节随机数的 base64；生成器输出 43 字符无填充 base64url，带填充的标准 base64 或 base64url 也接受并会规范化。全零密钥会被拒绝。
- 服务端安装脚本把密钥保存在 `$CONF/paw.key`（权限 600），并自动写入 `server.json` 和分享链接。
- 轮换：`nakisctl key` 重新生成密钥；旧链接和旧会话立刻失效。
- 分享链接把密钥放在 `nakis://` 的 userinfo 中（链接格式版本 `v=4`），不另设独立参数；解析时兼容多种 base64 输入形式并统一规范化。

生成密钥：

```sh
nakis key
nakis key -out paw.key
```

服务端 `server.json`（TCP 或 NUDP 都只需同一把密钥）：

```json
{
  "listen": "0.0.0.0:8443",
  "key": "<32-byte-base64-key>",
  "transport": "tcp",
  "tls_cert": "/etc/nakis-server/cert.pem",
  "tls_key": "/etc/nakis-server/key.pem"
}
```

客户端 `client.json`：

```json
{
  "listen": "127.0.0.1:1080",
  "server": "1.2.3.4:8443",
  "key": "<32-byte-base64-key>",
  "transport": "tcp",
  "tls_pins": ["<self-signed-cert-sha256>"]
}
```

NUDP 时把 `transport` 改成 `nudp`，去掉 TLS 字段即可；`nudp_split: true` 会让客户端用两条 TCP 连接分别承载上行和下行（同一会话配对）。NUDP 与 TCP 服务端可以使用同一个监听端口，但同一份配置只能选择一种传输方式。

---

### 🚀 传输方式

Nakis 支持两种可切换的 carrier 传输，复用层、SOCKS5 和 UDP 转发语义保持一致：

| `transport` | 说明 |
| --- | --- |
| `tcp`（默认） | TCP 上跑 TLS 1.3 + HMAC 绑定认证，支持证书指纹、系统 CA 与 ECH |
| `nudp` | 自定义 UDP-over-TCP 帧格式，统一密钥双向认证 + ChaCha20-Poly1305，密钥每 2 分钟轮换；不启用证书与 ECH |

NUDP 说明：

- 握手使用统一密钥做 3 消息双向认证；每次连接开头是随机 8 字节 magic 和随机 nonce，没有固定明文标识，握手与数据包都带随机填充。
- 防重放基于时间与序号：握手和密钥绑定 2 分钟 epoch，服务端在时间窗口内缓存已用会话 ID；每方向严格递增序号，数据密钥随 epoch 自动轮换，重放或乱序注入会直接断开。
- NUDP 没有 TLS，因此不提供前向保密；请像密码一样保管密钥并及时轮换。
- NUDP 依赖服务端时钟准确；`nakis-install.sh` 会在配置 NUDP 时自动启用并检查校时服务（chrony / systemd-timesyncd），也可手动运行 `nakisctl timesync`。
- NUDP 模式下 `max_carriers` 固定为 1（split 仍是一条逻辑 carrier），`send_pack`/`send_tail`/`shape_up` 不生效。
- NUDP 分享链接带查询参数 `transport=nudp` 与可选的 `nudp_split=1`，不会带 `sni`、`pin` 或 `ech`。

### 📦 UDP 转发

SOCKS5 `UDP ASSOCIATE` 使用复用层的独立 datagram 关联，不把 UDP 伪装成流：

- 客户端为每个本地 UDP 关联建立一条 datagram 会话；每个 SOCKS UDP 报文自带目标地址（域名或 IP 与端口），服务端按每个报文独立解析和发送。
- 服务端以实际解析出的目标 `IP:端口` 维护回包映射；只有当回包来自该映射时才转发，未请求的来源会被丢弃。回包保留客户端请求时的 FQDN 身份，不会变成裸 IP。
- 复用层严格区分流与 datagram，防止用流帧或错误长度破坏关联；UDP 报文载荷上限为 16 KiB，超出会被拒绝。

---

### 📚 文档在这里
https://nakis.nyarvex.top/

### 📄 许可证

本项目使用标准 [MIT License](LICENSE)。
