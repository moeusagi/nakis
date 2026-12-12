# Nakis 🍓

> **小窝在这里 →** [Telegram](https://t.me/nakis_proxy)

> **首个支持Nakis协议的客户端 →** [Sakurabox](https://github.com/xingmingname/SakuraBoxForAndroid/releases/tag/v1.0.3-beta.2)

> **singbox模块 →** [sing-nakis](https://github.com/n-yarvex/sing-nakis)

---

### 🧰 服务端一键脚本

```sh
curl -fsSL https://raw.githubusercontent.com/n-yarvex/nakis/main/nakis-install.sh -o nakis-install.sh && bash nakis-install.sh
```

---

### 🚀 三种传输

- `tcp`：原来的单隧道 + 连接池；UDP 自动切到 NUDP。
- `ws`：WebSocket（WSS）承载 tsumux，一条连接跑多路 TCP/UDP。
- `nudp`：原生数据报语义的 tsumux 传输，可选 `tls` 或 `enc`。

安全层 `enc` 只用于 `nudp`；`ws + uuid` 用于 Cloudflare Workers 这类终止 TLS 的 WSS 服务端，Proof 不绑定 TLS exporter。详细字段、帧格式、UDP 映射和版权声明见 [文档](docs/index.html)。

---

## ☁️ Cloudflare Workers

`cfworker/` 是一个可直接部署的 Cloudflare Worker 版 nakis 服务端：WSS 终止在边缘，Worker 内做 `uuid` Proof 认证、tsumux 和 TCP 出站。客户端用 `transport:"ws" + security:"uuid"`，不支持 UDP。细节见 [cfworker/README.md](cfworker/README.md)。

---

## 📚 文档在这里
https://nakis.nyarvex.top/
