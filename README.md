# Nakis 🍓

> **小窝在这里 →** [Telegram](https://t.me/nakis_proxy)

---

### 🧰 服务端一键脚本

```sh
curl -fsSL https://raw.githubusercontent.com/n-yarvex/nakis/main/nakis-install.sh -o nakis-install.sh && bash nakis-install.sh
```

脚本默认使用 **TCP + TLS**。需要走 NUDP（UDP over TCP，PSK 认证，搭建时自动配置校时服务）时，可在向导里选择传输方式，或无人值守安装：

```sh
NAKIS_TRANSPORT=nudp NAKIS_YES=1 bash nakis-install.sh
```

安装完成后运行 `nakisctl` 进入中文管理菜单；常用命令：

```sh
nakisctl link          # 重新生成并显示分享链接与订阅
nakisctl detail        # 查看文件、证书/密钥、传输与流控参数等细节
nakisctl check         # 完整体检：配置、端口、证书/密钥、防火墙、BBR
nakisctl transport nudp   # TCP 与 NUDP 互切（NUDP 会自动生成新密钥并配置校时）
nakisctl rotate-key    # 轮换 NUDP 密钥
nakisctl timesync      # 检查并配置系统校时服务（NUDP 依赖服务端时钟）
nakisctl decode 'nakis://...' [client.json]  # 解码链接或生成客户端配置
nakisctl nodes [sub.txt|URL] [-n 序号]       # 查看/导出订阅节点
nakisctl help          # 查看全部命令
```

`NAKIS_ADVANCED=1` 可在安装/配置向导中展开全部高级参数；`nakisctl config` 也可随时调整。高级参数既可用交互向导设置，也可用 `NAKIS_*` 环境变量无人值守指定（见 `nakisctl help`）。

---

### 🚀 传输方式

Nakis 支持两种可切换的 carrier 传输，复用层、SOCKS5、UoT（UDP over TCP）和流控逻辑保持一致：

| `transport` | 说明 |
| --- | --- |
| `tcp`（默认） | TCP 上跑 TLS 1.3 + HMAC 绑定认证，支持证书指纹、系统 CA 与 ECH |
| `nudp` | UoT 帧格式封装在 TCP 上，PSK 双向认证 + ChaCha20-Poly1305，密钥每 2 分钟轮换；不启用 TLS、证书、ECH |

NUDP 说明：

- 握手使用 32 字节随机预共享密钥（base64），没有 TLS，因此不提供前向保密；请像密码一样保管密钥并及时轮换。
- 每次连接使用新的随机 nonce 做 3 消息双向认证；连接开头是每个连接重新随机的 8 字节 magic，握手消息不再有固定明文标识，所有握手消息和每个数据包都带随机填充，因此没有可识别的固定长度或固定明文特征。
- 防重放基于时间：握手和密钥都绑定 2 分钟一个的 epoch，接收端只接受与本地时钟相差 1 个 epoch 以内的握手/数据包，服务端还会在时间窗口内缓存已用过的会话 ID，拒绝重复握手。时钟偏差超过约 2 分钟会握手失败。
- 数据密钥由握手会话密钥和 epoch 派生，长连接每 2 分钟自动换一次密钥，不需要额外消息；每个方向仍然严格递增序号，重放或乱序注入会直接断开。
- NUDP 依赖服务端时钟准确；`nakis-install.sh` 在配置 NUDP 时会自动启用并检查校时服务（chrony / systemd-timesyncd），也可手动运行 `nakisctl timesync`。
- `nudp_key` 必须是 32 字节随机数的 base64（44 个字符）；全零密钥会被拒绝。
- 客户端可选 `nudp_split`：使用两条 TCP 连接分别承载上行和下行（同一个会话 ID 配对），对只看单条 TCP 流的网络环境更友好。
- NUDP 模式下 `max_carriers` 固定为 1（split 仍是一条逻辑 carrier），`send_pack`/`send_tail`/`shape_up` 等合包和整形参数不再生效，配置文件中也不要填写非默认值。
- 分享链接新增查询参数：`transport=nudp`、`nudp_key=...`、`nudp_split=1`；NUDP 链接不会带 `sni`、`pin` 或 `ech`。

生成 NUDP 密钥：

```sh
nakis key                     # 打印 server/client 配置片段
nakis key -out nudp.key       # 写入 0600 文件（内容为 base64）
```

服务端 `server.json`（NUDP）：

```json
{
  "listen": "0.0.0.0:8443",
  "uuid": "00000000-0000-0000-0000-000000000001",
  "transport": "nudp",
  "nudp_key": "<base64-32-byte-key>"
}
```

客户端 `client.json`（NUDP）：

```json
{
  "listen": "127.0.0.1:1080",
  "server": "1.2.3.4:8443",
  "uuid": "00000000-0000-0000-0000-000000000001",
  "transport": "nudp",
  "nudp_key": "<base64-32-byte-key>",
  "nudp_split": false
}
```

TCP 模式配置保持原样；`transport` 省略时为 `tcp`。NUDP 与 TCP 服务端使用同一个监听端口，但同一份配置只能选择一种传输方式。

---

### 📚 文档在这里
https://nakis.nyarvex.top/

### 📄 许可证

本项目使用标准 [MIT License](LICENSE)。
