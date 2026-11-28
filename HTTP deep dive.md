# HTTP 协议全栈架构与实战实验指南

> 从底层网络传输、TLS 密码学、协议演进，到抓包实验与高并发架构排错。

## 文档导航

1. [一、网络底层基石](#一网络底层基石)
2. [二、TLS 安全传输](#二tls-安全传输)
3. [三、HTTP 报文与协议演进](#三http-报文与协议演进)
4. [四、状态管理、认证与授权](#四状态管理认证与授权)
5. [五、浏览器安全模型](#五浏览器安全模型)
6. [六、缓存与 CDN 分发](#六缓存与-cdn-分发)
7. [七、网关与实时通信](#七网关与实时通信)
8. [八、动手实验：基础篇](#八动手实验基础篇)
9. [九、动手实验：缓存与流式传输](#九动手实验缓存与流式传输)
10. [十、本地 Python HTTP 实验环境](#十本地-python-http-实验环境)
11. [十一、Wireshark TCP 抓包实验](#十一wireshark-tcp-抓包实验)
12. [十二、架构与面试问题](#十二架构与面试问题)
13. [十三、生产环境排查速查](#十三生产环境排查速查)
14. [十四、HTTP 完整知识补充与速查](#十四http-完整知识补充与速查)

## 全链路概览

```mermaid
flowchart LR
    A[浏览器 / curl] --> B[DNS 寻址]
    B --> C[TCP / QUIC 建连]
    C --> D[TLS 认证与密钥协商]
    D --> E[HTTP 请求]
    E --> F[CDN / 网关]
    F --> G[应用服务]
    G --> H[(数据库 / 缓存 / RPC)]
    H --> G
    G --> F
    F --> E
    E --> A
```

学习时应同时关注：

- 请求经过了哪些协议层。
- 状态码和响应头表示什么。
- 延迟发生在 DNS、连接、TLS、后端或下载阶段。
- 缓存、代理和应用是否改变了原始请求或响应。

---

## 一、网络底层基石

HTTP 不直接负责可靠传输、路由或加密，而是运行在多个网络协议之上。

### 1.1 DNS 域名解析

DNS 将域名转换为可路由的 IP 地址：

```mermaid
flowchart TD
    A[浏览器缓存] --> B[操作系统缓存 / hosts]
    B --> C[本地递归 DNS]
    C --> D[根域名服务器]
    D --> E[顶级域名服务器]
    E --> F[权威 DNS]
    F --> G[A / AAAA / CNAME 记录]
```

- `A` 记录返回 IPv4 地址。
- `AAAA` 记录返回 IPv6 地址。
- `CNAME` 表示域名别名。
- `TTL` 控制解析结果的缓存时间。
- DoH 与 DoT 可以保护 DNS 查询内容，但不会改变最终域名解析流程。
- CDN 通常结合 Anycast 或 GSLB，根据用户位置返回最近的边缘节点。

冷启动和热缓存的 DNS 耗时可能差异很大，排查时应先确认是否命中浏览器或递归 DNS 缓存。

### 1.2 TCP 传输控制

TCP 为字节流提供可靠、有序、双向传输：

```mermaid
sequenceDiagram
    participant C as 客户端
    participant S as 服务端
    C->>S: SYN, Seq=x
    S->>C: SYN + ACK, Seq=y, Ack=x+1
    C->>S: ACK, Ack=y+1
    Note over C,S: ESTABLISHED：开始传输数据
```

三次握手主要完成：

1. 同步双方初始序列号。
2. 确认双方具备发送和接收能力。
3. 建立 TCP 连接状态以支持重传、流量控制和拥塞控制。

完整关闭需要两方向分别发送 FIN 和 ACK：

```mermaid
sequenceDiagram
    participant A as 主动关闭方
    participant P as 被动关闭方
    A->>P: FIN
    P->>A: ACK
    P->>A: FIN
    A->>P: ACK
    Note over A: 进入 TIME_WAIT
```

`Seq` 表示发送字节位置，`Ack` 表示期望收到的下一字节位置。TCP 是字节流，不保证应用层报文边界；报文边界由 HTTP 的 `Content-Length` 或分块编码规则决定。

### 1.3 UDP 与 QUIC

UDP 不建立连接，也不保证可靠、有序传输。QUIC 在 UDP 上实现：

- 独立流控与丢包重传。
- 集成 TLS 1.3 握手。
- 基于 Connection ID 的连接迁移。
- 单个流丢包不会阻塞其他流。

| 维度 | TCP | QUIC |
| --- | --- | --- |
| 建连 | TCP 握手后再进行 TLS 握手 | UDP 上组合传输和 TLS 握手 |
| 可靠性 | 单连接字节流重传 | 按流独立重传 |
| 队头阻塞 | 一个连接丢包可能阻塞全部数据 | 独立流互不阻塞 |
| 网络切换 | 通常依赖重新建立连接 | Connection ID 可保持连接上下文 |

### 1.4 IP、ARP 与 MTU

- IP 地址用于跨网络寻址。
- MAC 地址用于下一跳的链路层转发。
- 网关负责将包转发到其他网络。
- ARP 将下一跳 IP 地址解析为 MAC 地址。
- MTU 过大可能导致分片或丢包。
- 以太网常见 MTU 为 1500 字节，TCP 会通过 MSS 协商减少 IP 分片。

---

## 二、TLS 安全传输

HTTPS = HTTP + TLS。

HTTPS 的主要目标是防止窃听、篡改和中间人冒充。

### 2.1 混合加密体系

| 加密类型 | 常见算法 | 主要用途 |
| --- | --- | --- |
| 密钥协商与验签 | ECDHE、ECDSA、RSA | 身份验证和会话密钥协商 |
| 对称加密 | AES-GCM、ChaCha20-Poly1305 | 加密业务数据并校验完整性 |
| 数字证书 | X.509 | 将域名与公钥绑定并建立可信链 |

ECDHE 使用临时密钥协商会话密钥，具备前向安全性。

### 2.2 PKI 证书链

```mermaid
flowchart TD
    A[Root CA] --> B[Intermediate CA]
    B --> C[Leaf Certificate]
    C --> D[example.com 公钥与域名]
```

客户端校验包括：

- 根证书是否受系统或浏览器信任。
- 证书签名链是否完整且有效。
- SAN 是否匹配当前域名。
- 证书是否在有效期内且用途正确。
- 证书是否处于吊销状态。

OCSP Stapling 由服务器主动缓存证书状态并随握手下发，减少客户端额外查询。

### 2.3 TLS 1.3 握手

TLS 1.3 通常采用 1-RTT 握手：

```mermaid
sequenceDiagram
    participant C as 客户端
    participant S as 服务端
    C->>S: ClientHello + Key Share
    S->>C: ServerHello + Key Share + Certificate
    S->>C: Finished
    C->>S: Finished
    C->>S: 加密 HTTP 请求
```

握手分工：

1. 双方交换密钥参数并协商密码套件。
2. 服务端证明证书和公钥身份。
3. 双方计算相同的会话密钥。
4. 后续 HTTP 报文使用 AEAD 算法加密。

0-RTT 会话复用可以缩短首次数据传输时间，但存在重放风险，只适合幂等或可接受重放的业务。

### 2.4 TLS 1.0、1.1、1.2 与 1.3 对比

| 版本 | 发布时间 | 握手特征 | 密钥与加密特征 | 当前建议 |
| --- | --- | --- | --- | --- |
| TLS 1.0 | 1999 | 两往返的完整 RSA/DHE 握手；基于 SSL 3.0 演进 | CBC 和弱 MAC 组合较多；缺少现代 AEAD | IETF 已将 RFC 2246 移至 Historic，应禁用 |
| TLS 1.1 | 2006 | 基本握手流程与 TLS 1.0 相近 | CBC 使用显式 IV；改进部分填充错误处理 | IETF 已将 RFC 4346 移至 Historic，应禁用 |
| TLS 1.2 | 2008 | 完整握手通常为 2-RTT；支持现代扩展 | 引入更灵活的签名和 PRF 协商；支持 AES-GCM 等 AEAD | 当前兼容基线，但应优先协商 1.3 |
| TLS 1.3 | 2018 | 主要握手为 1-RTT；首次重连可有 0-RTT | 移除静态 RSA 和旧对称套件；仅保留 AEAD；完整握手强制 (EC)DHE | 推荐；启用前需评估 0-RTT 重放风险 |

#### TLS 1.0

TLS 1.0 来源于 SSL 3.0，并保留了较早的 CBC、HMAC-SHA1 和静态 RSA 等实现选项。其安全性受到 BEAST、弱密码套件、SHA-1 依赖等后续发现的影响。

现代部署不应为了兼容而启用 TLS 1.0。RFC 8996 明确将 TLS 1.0 和 TLS 1.1 废弃，并把其规范状态调整为 Historic。

#### TLS 1.1

TLS 1.1 在 TLS 1.0 的基础上主要修正 CBC 初始化向量和填充错误处理：

- 将隐式 CBC IV 改为显式 IV。
- 将部分填充错误统一为 bad_record_mac，降低信息泄露。
- 仍缺少 TLS 1.2 引入的现代密码套件灵活性。
- 没有原生支持当前推荐的 AEAD（如 AES-GCM、ChaCha20-Poly1305）。

TLS 1.1 仍依赖许多过时密码与散列实现，因此不能作为现代安全基线。

#### TLS 1.2

TLS 1.2 是过渡到现代密码体系的关键版本：

- PRF 从旧版 MD5/SHA-1 组合扩展为密码套件指定的伪随机函数。
- 签名算法由独立字段明确协商。
- 支持 AES-GCM 等 AEAD 密码套件。
- 可采用 ECDHE 实现前向安全。
- 不同实现支持范围差异很大，静态 RSA、CBC、RC4、SHA-1 等仍可能出现在遗留配置中。

安全配置应明确拒绝：

```text
静态 RSA key exchange
RC4
DES / 3DES
匿名密码套件
NULL 加密
MD5 / SHA-1 签名或 MAC
仅 CBC 且无现代参数的遗留套件
```

TLS 1.2 前向安全通常需要使用 ECDHE_RSA 或 ECDHE_ECDSA，而不是 TLS_RSA_*。仅提高“版本号到 1.2”并不能保证当前密码强度。

#### TLS 1.3

TLS 1.3 的主要变化：

1. 全握手通常只需 1-RTT，支持的实现和网络情况下可采用 0-RTT。
2. 移除静态 RSA 密钥交换、旧 CBC 模式、压缩和不安全的密码套件协商。
3. 完整握手强制使用临时 (EC)DHE 或 PSK-DHE。
4. 握手消息在 Hello 后逐步加密，证书和部分扩展不再明文传输。
5. 使用 HKDF 派生握手密钥、应用流量密钥和更新密钥。
6. 使用 AEAD 保护记录。
7. 内置更强的降级保护，包括 ServerHello.Random 中的哨兵机制。

TLS 1.3 的三种常见握手形态：

```mermaid
sequenceDiagram
    participant C as 客户端
    participant S as 服务端
    C->>S: TLS 1.2 ClientHello
    S->>C: ServerHello
    C->>S: Certificate / Key Exchange / Finished
    S->>C: Finished
    Note over C,S: TLS 1.2：完整握手通常需要 2-RTT
```

```mermaid
sequenceDiagram
    participant C as 客户端
    participant S as 服务端
    C->>S: TLS 1.3 ClientHello + Key Share
    S->>C: ServerHello + Key Share + Certificate
    S->>C: Finished
    C->>S: Finished
    C->>S: 加密 HTTP 请求
    Note over C,S: TLS 1.3：完整握手通常为 1-RTT
```

```mermaid
sequenceDiagram
    participant C as 客户端
    participant S as 服务端
    C->>S: PSK / Ticket + 0-RTT Early Data
    alt 服务端接受早期数据
        S->>C: ServerHello + 继续握手
    else 服务端拒绝早期数据
        S-->>C: 不接受 0-RTT，并继续正常握手
    end
```

#### 密码套件的理解

密码套件并非只有一个“加密算法”，通常包含：

- 密钥交换算法：ECDHE、DHE 或 PSK。
- 认证算法：RSA、ECDSA、EdDSA 或预共享密钥。
- 对称算法：AES-GCM、ChaCha20-Poly1305。
- 完整性机制：TLS 1.3 由 AEAD 提供；旧版本使用 MAC 或 AEAD。
- PRF 或密钥派生算法。

现代部署建议优先：

```text
TLS 1.3
  TLS_AES_128_GCM_SHA256
  TLS_AES_256_GCM_SHA384
  TLS_CHACHA20_POLY1305_SHA256

TLS 1.2 兼容基线
  ECDHE + AES-GCM + SHA-256/384
  或 ECDHE + CHACHA20-POLY1305
```

实际可用套件受证书签名算法、服务端实现、客户端硬件和企业策略影响。

### 2.5 TLS 会话恢复与前向安全

TLS 1.2 和 TLS 1.3 都可通过会话恢复减少握手成本，但机制不同：

| 特性 | TLS 1.2 会话恢复 | TLS 1.3 |
| --- | --- | --- |
| 会话票据 | SessionTicket 常见 | 新的 post-handshake ticket |
| 服务器状态 | 可以是缓存或票据 | PSK 与票据驱动 |
| 前向安全 | 取决于恢复模式和密钥交换 | (EC)DHE 或 PSK-(EC)DHE |
| 0-RTT | 不属于标准的 TLS 1.2 0-RTT 机制 | 基于 PSK 的 0-RTT |

前向安全是密钥协商特性，不等于“证书私钥泄露永远不会影响任何流量”。只有历史会话密钥没有被长期密钥保护时，泄露长期私钥才不会恢复历史会话。

---

## 三、HTTP 报文与协议演进

### 3.1 报文结构

```text
请求行:  METHOD SP Request-Target SP HTTP-Version CRLF
请求头:  Header-Name ": " Header-Value CRLF
空行:    CRLF
请求体:  Optional octets
```

```text
HTTP/1.1 200 OK\r\n
Content-Type: application/json\r\n
Content-Length: 24\r\n
\r\n
{"page":2,"result":[]}
```

### 3.2 方法与幂等性

| 方法 | 安全读操作 | 幂等 | 常见用途 |
| --- | --- | --- | --- |
| GET | 是 | 是 | 查询资源 |
| HEAD | 是 | 是 | 获取响应头 |
| PUT | 否 | 是 | 覆盖指定资源 |
| DELETE | 否 | 是 | 删除指定资源 |
| POST | 否 | 通常否 | 创建资源或提交动作 |

幂等表示重复执行不会改变目标结果，并不保证网络传输只执行一次。支付和写操作应使用幂等键或服务端去重。

### 3.3 状态码分类

- `2xx`：请求成功接收并处理。
- `3xx`：需要继续重定向或缓存校验。
- `4xx`：请求侧参数、认证或权限错误。
- `5xx`：服务端或网关处理失败。

不建议在接口中使用 `200` 包裹所有业务错误，应通过状态码表达请求结果，并保留稳定的业务错误码。

### 3.4 内容协商

```mermaid
sequenceDiagram
    participant C as 客户端
    participant S as 服务端
    C->>S: Accept: application/json
    C->>S: Accept-Encoding: gzip, br
    S->>C: Content-Type: application/json
    S->>C: Content-Encoding: br
    S->>C: Vary: Accept-Encoding
```

`Vary` 告诉共享缓存：响应是否可复用取决于哪些请求头。

### 3.5 分块传输与断点续传

能够预先计算长度时使用 `Content-Length`：

```text
Content-Length: 1234
```

无法预先计算长度时使用分块传输：

```text
Transfer-Encoding: chunked

<十六进制长度>\r\n
<数据>\r\n
0\r\n\r\n
```

断点续传使用 Range：

```text
Range: bytes=0-99

HTTP/1.1 206 Partial Content
Content-Range: bytes 0-99/1256
Content-Length: 100
```

合并分片前应校验字节范围、资源版本和完整性。

### 3.6 HTTP/1.1、HTTP/2 与 HTTP/3

| 核心维度 | HTTP/1.1 | HTTP/2 | HTTP/3 |
| --- | --- | --- | --- |
| 底层协议 | TCP | TCP | UDP / QUIC |
| 编码 | 文本报文 | 二进制分帧 | QUIC 加密帧 |
| 并发 | 长连接串行或多连接 | 单连接多流 | 独立流多路复用 |
| 头部压缩 | 无压缩 | HPACK | QPACK |
| 队头阻塞 | 应用层和传输层均存在 | TCP 丢包仍阻塞连接 | 流之间相互隔离 |

---

## 四、状态管理、认证与授权

### 4.1 Cookie 与 Session

Session 模式：

```mermaid
sequenceDiagram
    participant B as 浏览器
    participant S as 服务端
    participant R as Redis
    B->>S: 登录请求
    S->>R: 创建随机 sid 和会话
    S->>B: Set-Cookie: sid=随机值
    B->>S: 后续请求携带 sid
    S->>R: 根据 sid 查询会话
    R->>S: 返回用户状态
```

Cookie 安全属性：

- `HttpOnly`：禁止 JavaScript读取，但不阻止浏览器自动携带。
- `Secure`：仅通过 HTTPS传输。
- `SameSite=Strict`：跨站请求通常不携带 Cookie。
- `SameSite=Lax`：允许部分安全的顶级导航携带。
- `SameSite=None`：允许跨站携带，通常需配合 Secure。
- `Domain` 和 `Path` 控制回传范围。

### 4.2 JWT

JWT 由三部分组成：

```text
Header.Payload.Signature
```

它适合微服务和短生命周期 API，但需要处理：

- 签名算法和密钥轮换。
- `exp`、`iss`、`aud` 等声明校验。
- 令牌泄露和撤销。
- Header 数量和令牌体积。

Session 更易主动失效；JWT 更容易在服务间传播。

### 4.3 OAuth 2.0 授权码流程

```mermaid
sequenceDiagram
    participant U as 用户
    participant C as 客户端
    participant A as 授权服务器
    participant R as 资源服务器
    U->>C: 发起登录
    C->>A: redirect_uri + state + scope
    U->>A: 登录并授权
    A->>C: 一次性授权码
    C->>A: 授权码兑换 Token
    A->>C: Access Token + Refresh Token
    C->>R: Bearer Access Token
```

PKCE 防授权码被截获后兑换，`state` 防登录状态被伪造或混淆。

---

## 五、浏览器安全模型

### 5.1 同源策略

协议、域名和端口都相同时才是同源。任一维度不同都会触发跨域限制。

### 5.2 CORS

简单请求可直接发送；复杂请求通常先发送 OPTIONS 预检：

```mermaid
sequenceDiagram
    participant B as 浏览器
    participant S as 服务端
    B->>S: OPTIONS 预检
    S->>B: Allow-Origin / Allow-Methods / Allow-Headers
    B->>S: 发送真实请求
    S->>B: 返回响应
    Note over B: 浏览器检查是否允许读取响应
```

CORS 主要限制脚本读取响应，不能替代服务端认证、授权、速率限制和参数校验。

### 5.3 XSS、CSRF 与 HSTS

- 使用 CSP 限制脚本、样式和外链来源。
- 使用 HttpOnly Cookie 降低 XSS 对 Cookie 的读取风险。
- 使用 `SameSite`、Origin 校验和 CSRF Token 防御跨站请求伪造。
- 使用 `X-Frame-Options` 或 CSP frame-ancestors 防点击劫持。
- 使用 HSTS 强制浏览器访问 HTTPS。

---

## 六、缓存与 CDN 分发

### 6.1 强缓存

```mermaid
flowchart TD
    A[收到资源请求] --> B{强缓存是否未过期}
    B -->|是| C[直接返回本地副本]
    C --> D[通常不发网络请求]
    B -->|否| E[进入协商缓存校验]
```

常用字段：

- `Cache-Control: max-age=31536000, immutable`
- `Cache-Control: no-cache`
- `Cache-Control: no-store`
- `Cache-Control: private`
- `Cache-Control: public`

`no-cache` 不是禁止缓存，而是使用前需要重新校验。

### 6.2 协商缓存

```mermaid
sequenceDiagram
    participant B as 浏览器
    participant S as 服务端
    B->>S: If-None-Match: ETag
    B->>S: If-Modified-Since: Last-Modified
    alt 资源未变化
        S->>B: 304 Not Modified
    else 资源已变化
        S->>B: 200 OK + 新内容
    end
```

### 6.3 CDN 命中与回源

```mermaid
flowchart TD
    A[用户] --> B[就近 CDN 边缘节点]
    B -->|HIT| C[直接返回缓存]
    B -->|MISS| D[回源请求源站]
    D --> E[源站返回资源]
    E --> F[边缘节点缓存并返回]
```

部署静态资源时可使用内容 Hash，并为 HTML 设置较短缓存或禁用缓存。

---

## 七、网关与实时通信

### 7.1 反向代理与 API 网关

网关集中处理：

- SSL 卸载。
- 路由与负载均衡。
- 认证、限流和熔断。
- 灰度发布。
- 全链路 `X-Request-ID`。

### 7.2 实时通信方式

| 方式 | 方向 | 连接形态 | 主要场景 |
| --- | --- | --- | --- |
| 短轮询 | 客户端主动请求 | 短请求或复用连接 | 数据变化频率低 |
| 长轮询 | 服务端挂起响应 | 一个请求占用一个连接槽 | 通知型接口 |
| SSE | 服务端到客户端 | HTTP 长连接 | 日志、进度、大模型文本流 |
| WebSocket | 双向全双工 | Upgrade 后帧通信 | 聊天、协作、实时游戏 |
| gRPC | 双向或流式 | HTTP/2 + Protobuf | 微服务内部通信 |

#### 7.2.1 长轮询

```mermaid
sequenceDiagram
    participant C as 客户端
    participant S as 服务端
    C->>S: GET /updates
    Note over S: 等待新数据或超时
    S-->>C: 200 或 204
    C->>S: 立即发起下一次 GET
```

长轮询减少空轮询，但仍会占用连接和工作线程；超时、重连、重复通知和失序恢复都需要显式设计。

#### 7.2.2 SSE

SSE 是基于 HTTP 的单向文本流，适合服务端持续推送。

```mermaid
sequenceDiagram
    participant C as 浏览器
    participant S as 服务端
    C->>S: GET /events\nAccept: text/event-stream
    S-->>C: 200 OK\nContent-Type: text/event-stream
    loop 持续推送
        S-->>C: id: 42\nevent: update\ndata: {"ok":true}\n\n
    end
    C->>S: 断线后携带 Last-Event-ID
```

SSE 字段：

| 字段 | 含义 |
| --- | --- |
| `data` | 事件数据，可跨行合并 |
| `event` | 事件类型，不提供时默认为 `message` |
| `id` | 最后事件 ID，用于断线恢复 |
| `retry` | 浏览器重连等待毫秒数 |

特点：

- 浏览器原生 API 为 `EventSource`。
- 只能服务端向客户端推送文本。
- HTTP/1.1 下可能占用同域连接槽。
- HTTP/2 可复用连接，但代理、缓存和超时仍需支持流式响应。
- 代理必须关闭响应缓冲，并设置足够的读写超时。
- 如需二进制、双向通信或低延迟控制帧，应优先使用 WebSocket。

#### 7.2.3 WebSocket

WebSocket 先通过 HTTP 完成升级，再在同一 TCP 连接上交换独立帧：

```mermaid
sequenceDiagram
    participant C as 浏览器
    participant S as 服务端
    C->>S: GET /chat\nConnection: Upgrade\nUpgrade: websocket\nSec-WebSocket-Key
    S-->>C: 101 Switching Protocols\nUpgrade: websocket\nSec-WebSocket-Accept
    Note over C,S: 升级后使用 WebSocket 帧通信
    C<<->>S: 文本帧 / 二进制帧 / Ping / Pong / Close
```

升级请求关键点：

- 必须使用 `GET`。
- 必须包含 `Connection: Upgrade` 和 `Upgrade: websocket`。
- 必须携带随机的 `Sec-WebSocket-Key`。
- 服务端通过 RFC 定义的算法计算 `Sec-WebSocket-Accept`。
- 升级成功返回 `101 Switching Protocols`。
- WebSocket 帧数据不等同于 HTTP Content-Length 报文。

生产使用还需考虑：

- 身份认证应在升级握手前完成，或使用一次性握手凭据。
- CSRF、Origin 检查、访问控制和速率限制仍然必要。
- 代理和负载均衡需要支持 WebSocket Upgrade 与长连接。
- 心跳应区分应用消息、Ping/Pong 和 TCP Keep-Alive。
- 必须处理断线、重连、乱序、幂等操作和重复消息。
- TLS 环境下使用 `wss://`；不要把敏感数据放在可记录的 URL 参数中。

#### 7.2.4 SSE 与 WebSocket 如何选择

| 需求 | 推荐 |
| --- | --- |
| 服务端持续推送文本 | SSE |
| 断线自动重连和 Last-Event-ID | SSE |
| 浏览器到服务端实时双向通信 | WebSocket |
| 二进制消息、低延迟帧或聊天协议 | WebSocket |
| 内部微服务调用 | gRPC |
| 通用代理兼容性和最小改动 | SSE 或长轮询 |

---

## 八、动手实验：基础篇

### 8.1 DNS、TCP 与 TLS 耗时

```bash
curl -v -o /dev/null -s \
  -w "DNS:%{time_namelookup}s TCP:%{time_connect}s \
TLS:%{time_appconnect}s TTFB:%{time_starttransfer}s\n" \
  https://www.cloudflare.com
```

- `time_namelookup`：DNS 阶段。
- `time_connect`：TCP 建连完成。
- `time_appconnect`：TLS 建连完成。
- `time_starttransfer`：首字节到达时间。

### 8.2 对比 HTTP/1.1 与 HTTP/2

```bash
curl -I --http1.1 https://www.google.com
curl -I --http2 https://www.google.com
```

在 Chrome DevTools 中勾选 `Protocol` 和 `Connection ID`，观察多个资源是否复用相同连接。

### 8.3 Cookie 下发与回传

```bash
curl -i -L -c cookies.txt \
  "https://httpbin.org/cookies/set?session_token=abc987"

curl -s -b cookies.txt "https://httpbin.org/cookies"
```

应观察到 `Set-Cookie` 响应头以及后续请求自动携带 Cookie。

### 8.4 CORS 预检

在任意网页的 Chrome Console 中执行：

```javascript
fetch("https://httpbin.org/post", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "X-Auth": "token"
  },
  body: JSON.stringify({ action: "test" })
});
```

Network 面板应先看到 OPTIONS 预检，再看到真实 POST。

---

## 九、动手实验：缓存与流式传输

### 9.1 强缓存与协商缓存

```bash
curl -I -H 'If-None-Match: "3147526947"' https://www.example.com
```

- 强缓存命中通常显示 `200 (from memory/disk cache)`。
- 协商缓存未变化时应返回 `304 Not Modified`。
- 协商缓存通常携带 `If-None-Match` 或 `If-Modified-Since`。

### 9.2 CDN 命中

```bash
curl -I https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js
```

重点观测：

- `cf-cache-status: HIT`
- `age`
- `cf-ray`

### 9.3 断点续传

```bash
curl -i -H "Range: bytes=0-99" https://www.example.com
```

预期状态码为 `206 Partial Content`，并包含：

```text
Content-Range: bytes 0-99/1256
Content-Length: 100
```

### 9.4 SSE 流式推送

```bash
curl -N -H "Accept: text/event-stream" \
  https://stream.wikimedia.org/v2/stream/recentchange
```

SSE 报文使用双换行分隔事件：

```text
data: {"type":"edit"}

```

---

## 十、本地 Python HTTP 实验环境

保存为 `http_lab.py`：

```python
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class LabHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/login":
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=lab_9527; HttpOnly; SameSite=Lax")
            self.end_headers()
            self.wfile.write(b"Login success! Cookie set.")
        elif self.path == "/502":
            self.send_response(502)
            self.end_headers()
            self.wfile.write(b"502 Bad Gateway: Upstream refused.")
        elif self.path == "/504":
            time.sleep(5)
            self.send_response(504)
            self.end_headers()
            self.wfile.write(b"504 Gateway Timeout.")
        elif self.path == "/sse":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for i in range(1, 5):
                self.wfile.write(f"data: chunk #{i}\n\n".encode())
                self.wfile.flush()
                time.sleep(1)


ThreadingHTTPServer(("127.0.0.1", 8080), LabHandler).serve_forever()
```

运行：

```bash
python3 http_lab.py
```

### 10.1 本地验证命令

| 实验 | 命令 |
| --- | --- |
| Cookie 下发 | `curl -i -c c.txt http://127.0.0.1:8080/login` |
| Cookie 回传 | `curl -i -b c.txt http://127.0.0.1:8080/login` |
| 模拟 502 | `curl -i -w '耗时:%{time_total}s\n' http://127.0.0.1:8080/502` |
| 模拟 504 | `curl -i -w '耗时:%{time_total}s\n' http://127.0.0.1:8080/504` |
| SSE 流 | `curl -i -N http://127.0.0.1:8080/sse` |

该实验中的 502 和 504 是直接由 Python 服务端生成，并未真实经过网关和上游；生产排障时应结合网关日志和上游日志分析。

---

## 十一、Wireshark TCP 抓包实验

### 11.1 抓包步骤

1. 选择本地回环网卡。
2. 使用显示过滤器 `tcp.port == 8080`。
3. 执行：

```bash
curl -H "Connection: close" http://127.0.0.1:8080/login
```

### 11.2 常见 TCP 包序列

| 包序号 | 标志位 | 含义 |
| --- | --- | --- |
| 1 | SYN | 客户端发起建连 |
| 2 | SYN, ACK | 服务端确认并返回自身序列号 |
| 3 | ACK | 握手完成 |
| 4 | PSH, ACK | 发送 HTTP 请求 |
| 5 | PSH, ACK | 返回 HTTP 响应 |
| 6–7 | FIN, ACK / ACK | 一方关闭发送方向 |
| 8–9 | FIN, ACK / ACK | 对方关闭发送方向并确认 |

### 11.3 常用过滤器

```text
tcp.port == 8080
tcp.flags.syn == 1 && tcp.flags.ack == 0
tcp.flags.fin == 1
http.request.uri contains "/login"
tcp.analysis.retransmission
tcp.analysis.fast_retransmission
tcp.analysis.zero_window
```

抓包时应结合 TCP 序列号、ACK、重传标记、窗口状态和 HTTP 解码器综合判断。

---

## 十二、架构与面试问题

### 12.1 502 与 504

- 502：网关无法获得有效上游响应，常见于端口拒绝、进程退出、畸形响应或网络不通。
- 504：请求已到达上游或已建立连接，但上游处理超过网关超时。

排查顺序：

```mermaid
flowchart TD
    A[收到 502 / 504] --> B{响应何时出现}
    B -->|瞬间失败| C[检查监听、DNS、连接拒绝、RST 和畸形响应]
    B -->|达到超时| D[检查慢查询、锁、外部 RPC 和网关超时配置]
    C --> E[保留 X-Request-ID 并串联日志]
    D --> E
```

### 12.2 TIME_WAIT

大量 TIME_WAIT 通常与主动关闭短连接有关。优先考虑：

1. 网关与上游开启 keepalive。
2. 使用连接池复用。
3. 检查是否存在不必要的短连接。
4. 容量测试后再谨慎调整内核参数。

### 12.3 为什么需要 HTTP/3

HTTP/2 消除了应用层队头阻塞，但仍共享一条 TCP 连接。TCP 丢包可能阻塞整条连接中的所有流。

HTTP/3 基于 QUIC，提供独立流重传、弱网恢复和连接迁移。因此 HTTP/3 在丢包率高或网络频繁切换时优势更明显。

### 12.4 为什么 HTTPS 使用混合加密

- ECDHE 用于身份验证和安全协商临时会话密钥。
- 对称加密用于高效加密大量业务数据。
- AEAD 算法同时提供机密性和完整性校验。

---

## 十三、生产环境排查速查

### 13.1 DevTools 瀑布流

| 阶段 | 常见问题 |
| --- | --- |
| Queueing | HTTP/1.1 并发限制或网关排队 |
| Initial Connection / SSL | 未复用连接、TLS 握手慢或证书问题 |
| TTFB | 后端、数据库、外部 RPC 或网关处理慢 |
| Download | 响应体过大、压缩不足或带宽受限 |

### 13.2 状态码速查

| 状态码 | 含义 |
| --- | --- |
| 301 | 永久重定向，可能被长期缓存 |
| 302 | 临时重定向 |
| 401 | 未认证或凭据无效 |
| 403 | 已认证但权限不足或策略拒绝 |
| 499 | 客户端主动断开，常见于 Nginx |
| 502 | 网关无法获得有效上游响应 |
| 504 | 网关等待上游超过超时 |

### 13.3 全链路排障模型

```mermaid
flowchart TD
    A[浏览器瀑布流] --> B[DNS / TCP / TLS / TTFB / Download]
    B --> C[网络慢：DNS、握手、重传、代理、CDN]
    B --> D[TTFB 慢：网关、应用、数据库、RPC]
    B --> E[Download 慢：响应体、压缩、带宽、代理]
```

排障时应关联以下信息：

1. `X-Request-ID`。
2. 客户端和服务端时间戳。
3. 协议版本与状态码。
4. 缓存、灰度版本和最近部署。
5. 网关、应用、数据库和下游日志。

### 13.4 高并发优化优先级

1. 缓存静态资源并合理压缩。
2. 限流、去重和幂等。
3. 复用连接和连接池。
4. 异步化慢任务。
5. 优化数据库、索引和外部 RPC。
6. 最后再考虑横向扩容。

---

## 十四、HTTP 完整知识补充与速查

本章集中补充此前章节未展开的 HTTP 通用语义、报文字段、认证机制、代理行为和安全边界。

### 14.1 HTTP 请求目标

#### HTTP 协议版本演进

| 版本 | 时间形态 | 核心特点 | 局限 |
| --- | --- | --- | --- |
| HTTP/0.9 | 1991 前后 | 简单的 ASCII GET 请求与纯文本文档响应 | 无版本号、状态码、请求头和方法扩展 |
| HTTP/1.0 | 1996 正式化为文档 | 引入方法、报头、状态码和媒体类型 | 短连接为常见模型，多次资源需要多连接 |
| HTTP/1.1 | 1997 起广泛部署 | 持久连接、Host、分块传输、缓存、Range、管道化语义和内容协商 | 文本头部重复、同域连接受限、传输层队头阻塞 |
| HTTP/2 | 2015 标准化 | 二进制帧、流多路复用、HPACK 和流量控制 | TCP 丢包仍可能阻塞整条连接 |
| HTTP/3 | 2022 标准化 | 基于 QUIC / UDP、QPACK、独立流重传和连接迁移 | 部分网络、代理和防火墙对 UDP 或 QUIC 支持不足 |

HTTP/0.9 是早期的简化版本，并不包含现代 HTTP 的完整报文结构。HTTP/1.0 和 HTTP/1.1 仍具有相同核心语义，但协议版本决定报文与连接处理语法。

常见 URI 形式：

| 名称 | 示例 | 使用场景 |
| --- | --- | --- |
| origin-form | `/users/42?tab=profile` | 普通源服务器请求 |
| absolute-form | `http://example.com/users/42` | 正向代理 |
| authority-form | `example.com:443` | CONNECT 建立隧道 |
| asterisk-form | `OPTIONS *` | 查询服务器整体能力 |

URI 分解：

```text
https://user@example.com:8443/api/items?x=1#frag
 \__/  \___/ \________/  \___/  \_________/  \__/
 scheme  user   host      port     path       query
                                                fragment 不发送到服务器
```

URL 和 URI 的相对、绝对形式、字符转义、主机规范化都可能影响路由、缓存键和安全校验。代理和应用应统一解析规则，防止不同组件对同一请求产生歧义。

### 14.2 完整方法语义

| 方法 | 安全 | 幂等 | 可缓存 | 常见用途 |
| --- | --- | --- | --- | --- |
| GET | 是 | 是 | 是 | 获取表示 |
| HEAD | 是 | 是 | 是 | 获取与 GET 相同的响应头 |
| POST | 否 | 通常否 | 有条件 | 创建、提交、动作或转换 |
| PUT | 否 | 是 | 否 | 使用指定 URI 创建或完整替换表示 |
| PATCH | 否 | 通常是取决于补丁语义 | 否 | 部分修改 |
| DELETE | 否 | 是 | 否 | 删除目标资源 |
| OPTIONS | 是 | 是 | 通常否 | 查询支持的方法和服务器能力 |
| TRACE | 是 | 是 | 否 | 回显请求，常因信息泄露风险禁用 |
| CONNECT | 否 | 否 | 否 | 建立代理隧道 |

安全不等于无副作用；幂等不等于只执行一次。业务接口应额外使用幂等键、版本字段和冲突检测。

### 14.3 状态码完整分类

#### 1xx：信息性响应

| 状态码 | 含义 | 说明 |
| --- | --- | --- |
| 100 Continue | 继续发送正文 | 常用于较大的请求体 |
| 101 Switching Protocols | 协议升级成功 | WebSocket、其他 Upgrade 协议 |
| 103 Early Hints | 提前提示可预加载资源 | 正文正式响应之前发送 |

#### 100 Continue 与 Expect

当请求体较大或服务端可能提前拒绝时，客户端可发送：

```text
Expect: 100-continue
Content-Length: 100000
```

服务端确认接收后，应返回：

```text
HTTP/1.1 100 Continue
```

然后客户端才发送请求体；若拒绝，则可直接返回 `413`、`401`、`403`、`417` 或其他适当状态码，不应继续上传。

- `100 Continue` 是临时响应，不是最终响应。
- 中间代理应支持转发或在目标拒绝时停止上传。
- 客户端不应永远等待，可以设置超时后直接发送正文。
- 文件上传和服务端预认证场景常使用该机制，但现代许多实现会直接发送小请求体。

#### 421 和 425 的精确定义

- `421 Misdirected Request`：请求被路由到一个不为该目标 Host 提供响应的连接或服务。
- `425 Too Early`：服务端不愿处理可能在 TLS 0-RTT 中重放的早期数据；客户端应重试或重新建立连接。

#### 2xx：成功

| 状态码 | 含义 | 说明 |
| --- | --- | --- |
| 200 OK | 请求成功 | 最通用的成功响应 |
| 201 Created | 已创建资源 | 通常提供 `Location` |
| 202 Accepted | 已接收但未完成处理 | 异步任务常用 |
| 204 No Content | 成功且无正文 | 不应包含 Body |
| 206 Partial Content | 返回部分资源 | 配合 `Range` |

#### 3xx：重定向

| 状态码 | 含义 | 说明 |
| --- | --- | --- |
| 301 Moved Permanently | 永久重定向 | 可被长期缓存 |
| 302 Found | 临时重定向 | 历史上常改变 POST 方法 |
| 303 See Other | 获取另一个资源 | 通常将动作后的请求重定向为 GET |
| 304 Not Modified | 协商缓存命中 | 不包含资源正文 |
| 307 Temporary Redirect | 临时重定向 | 保持原方法 |
| 308 Permanent Redirect | 永久重定向 | 保持原方法 |

#### 4xx：客户端侧错误

| 状态码 | 含义 |
| --- | --- |
| 400 | 请求语法或语义无效 |
| 401 | 未认证或凭据无效 |
| 403 | 已认证但无权限或策略拒绝 |
| 404 | 资源不存在或故意隐藏 |
| 405 | 方法不允许 |
| 406 | 无可接受的表示 |
| 408 | 服务端等待请求超时 |
| 409 | 当前资源状态冲突 |
| 410 | 资源已永久删除 |
| 411 | 缺少必要的 `Content-Length` |
| 412 | 前置条件失败 |
| 413 | 请求体或 URI 过大 |
| 414 | URI 过长 |
| 415 | 不支持的媒体类型 |
| 421 | 请求被路由到无法处理该 Host 的服务 |
| 422 | 语义错误或不可处理的实体 |
| 423 | 资源已锁定 |
| 425 | 请求过早，服务端拒绝可能重放的早期数据 |
| 426 | 需要协议升级 |
| 429 | 超过速率限制 |
| 451 | 因法律原因不可用 |

#### 5xx：服务端或网关错误

| 状态码 | 含义 |
| --- | --- |
| 500 | 未分类的服务端错误 |
| 501 | 方法或能力未实现 |
| 502 | 网关无法获得有效上游响应 |
| 503 | 服务暂时不可用或过载 |
| 504 | 网关等待上游超过超时 |
| 505 | 不支持的 HTTP 版本 |
| 506 | 内容协商产生循环 |
| 507 | 存储或服务器容量不足 |
| 508 | 检测到循环 |
| 511 | 网络访问需要认证 |

### 14.4 通用请求头与响应头

#### 身份和主机

- `Host`：目标主机名和端口，是 HTTP/1.1 必需头部。
- `Authorization`：认证凭据，如 `Bearer` 或 `Basic`。
- `Proxy-Authorization`：向代理提供凭据。
- `Origin`：请求来源的协议、主机和端口。
- `Referer`：来源页面地址，可能受 Referrer-Policy 限制。

#### 资源表示

- `Accept`：可接受的媒体类型。
- `Accept-Encoding`：可接受的编码。
- `Accept-Language`：可接受的语言。
- `Content-Type`：请求或响应表示的媒体类型。
- `Content-Encoding`：内容的压缩编码。
- `Content-Language`：内容语言。
- `Content-Length`：正文的字节长度。
- `Transfer-Encoding`：分块等传输编码。
- `Trailer`：声明分块传输结束后可出现的字段。

#### 缓存与校验

- `Cache-Control`：缓存策略。
- `Age`：对象在共享缓存中已缓存的秒数。
- `Expires`：绝对过期时间。
- `ETag`：资源版本标识。
- `Last-Modified`：最近修改时间。
- `If-None-Match`：ETag 条件请求。
- `If-Modified-Since`：时间条件请求。
- `If-Match`：仅资源版本匹配时修改。
- `If-Unmodified-Since`：仅资源未修改时执行。
- `Vary`：影响缓存键的请求头。

#### 路由、代理和可观测性

- `Forwarded`：代理标准化转发信息。
- `X-Forwarded-For`：常用但不安全的原始客户端链。
- `X-Forwarded-Proto`：原始协议。
- `X-Forwarded-Host`：原始 Host。
- `X-Request-ID`：关联全链路日志。
- `Via`：经过的代理。
- `Server`：服务端实现信息，生产环境可避免过度暴露。
- `Date`：服务器生成响应的时间。

代理头中的客户端地址应来自受信代理，否则可能被伪造。

#### 连接与升级

- `Connection`：连接级选项，不应被代理盲目转发。
- `Keep-Alive`：保持连接参数，HTTP/1.1 非核心机制。
- `Upgrade`：请求切换协议。
- `Sec-WebSocket-Key`：WebSocket 握手随机值。
- `Sec-WebSocket-Accept`：WebSocket 握手响应值。

### 14.5 HTTP 认证

常见认证方式：

| 机制 | 特点 | 注意事项 |
| --- | --- | --- |
| Basic | Base64 编码用户名密码 | 仅作为理解概念，必须配合 HTTPS |
| Bearer | 携带访问令牌 | 防泄露、校验受众和过期时间 |
| Digest | 挑战应答，避免明文密码 | 已较少使用，通常优先 Bearer/OAuth |
| API Key | 简单的服务凭据 | 不应放在日志、前端公开代码或 URL 中 |
| OAuth 2.0 | 授权标准 | 区分认证、授权和令牌管理 |

`401` 表示认证缺失或失败；`403` 表示身份有效但没有权限。

### 14.6 条件请求与并发冲突

读操作通常使用：

```text
If-None-Match: "v1"
If-Modified-Since: Wed, 21 Oct 2015 07:28:00 GMT
```

写操作应使用：

```text
If-Match: "v1"
If-Unmodified-Since: Wed, 21 Oct 2015 07:28:00 GMT
```

如果 ETag 不匹配，服务端应返回 `412 Precondition Failed`。乐观锁应使用版本或强 ETag，避免多个客户端覆盖同一资源。

### 14.7 内容编码与压缩

```text
客户端 Accept-Encoding: br, zstd, gzip
服务端 Content-Encoding: br
服务端 Vary: Accept-Encoding
```

文本和 JSON 可压缩；已压缩图片、视频和音频通常不应再次压缩。代理应保留并正确处理 `Vary`、`Range` 和已压缩响应。

常见压缩顺序应由服务器决定：

1. 根据资源类型选择是否压缩。
2. 根据客户端能力选择算法。
3. 缓存不同编码的表示。
4. 不对已经压缩的媒体重复压缩。

### 14.8 分块传输与 Trailer

分块传输适合动态生成且无法预知长度的响应：

```text
Transfer-Encoding: chunked

5\r\nHello\r\n
5\r\nWorld\r\n
0\r\n
Trailer: Digest
\r\n
Digest: sha-256=...
\r\n
```

分块报文不能同时设置 `Transfer-Encoding: chunked` 和有效的 `Content-Length`；正常情况下代理应正确保留或重组两种长度语义。

### 14.9 Multipart 与文件上传

常见上传格式：

```text
Content-Type: multipart/form-data; boundary=...
```

正文中的 boundary 不应随机在文件内容中出现。接收端应限制：

- 单个文件大小。
- 整个请求体大小。
- 文件数量。
- 文件类型和扩展名。
- 文件名长度和路径字符。
- 解压后的体积。

还可以使用分块上传、预签名 URL、对象存储直传或 `Expect: 100-continue`。

### 14.10 HTTP、代理和隧道

正向代理代表客户端访问外部资源；反向代理代表服务端提供入口。

```mermaid
flowchart LR
    C[客户端] --> P[正向代理]
    P --> S[(外部服务器)]
```

```mermaid
flowchart LR
    C[客户端] --> R[反向代理 / 网关]
    R --> A[应用实例]
    R --> O[(对象存储)]
    R --> D[(数据库)]
```

反向代理应分清连接边界：

| 位置 | 典型职责 |
| --- | --- |
| 客户端到代理 | TLS、请求路由、限流、认证 |
| 代理到上游 | 内网 TLS 或 HTTP、连接池、健康检查 |
| 代理到缓存 | 缓存键、私有/共享策略、过期校验 |

`CONNECT` 常用于代理建立隧道：

```text
CONNECT example.com:443 HTTP/1.1
Host: example.com:443
```

完整流程：

```mermaid
sequenceDiagram
    participant C as 客户端
    participant P as HTTP 代理
    participant T as 目标服务器
    C->>P: CONNECT example.com:443 HTTP/1.1
    C->>P: Host: example.com:443
    P->>P: 校验用户、目标、端口与策略
    P->>T: 建立 TCP 连接
    alt 连接成功
        P-->>C: 200 Connection Established
        Note over C,P: HTTP CONNECT 阶段结束
        C->>P: 隧道内数据：TLS ClientHello
        P->>T: 原样转发字节流
        T-->>P: 隧道内数据：TLS ServerHello
        P-->>C: 原样转发字节流
        Note over C,T: 隧道内通常运行 TLS、HTTP/2 或其他协议
    else 连接失败
        P-->>C: 403/502/504 等代理响应
    end
```

#### CONNECT 的规范语义

- CONNECT 是用于代理建立隧道的特殊方法。
- 请求目标使用 authority-form，例如 `example.com:443`。
- 成功响应的状态码为 `2xx`；代理成功建立隧道后常返回 `200 Connection Established`。
- `200` 表示代理到目标的通道已建立，不表示代理已校验目标应用的身份。
- 隧道建立后，代理不再解析其中的应用协议，通常只转发字节流。
- 若代理拒绝目标地址、端口或用户权限，应返回非 `2xx` 响应，不应建立隧道。
- CONNECT 请求通常只允许代理处理；普通源服务器通常不应把它当作普通资源操作。

#### CONNECT 安全边界

代理应至少限制：

- 可访问的目标主机名、IP 和端口范围。
- 私有地址、回环地址、链路本地地址和云元数据地址。
- DNS 重绑定与目标地址解析前后的地址变化。
- 用户、租户或会话权限。
- 每用户并发隧道数、带宽和空闲超时。
- 请求体大小；CONNECT 不应该携带普通请求体。

HTTPS 代理模式中，代理通常看不到隧道内的 HTTP 报文，但可以观察目标地址、流量时长和流量大小。客户端到目标端的 TLS 证书校验仍由客户端完成，代理不能替代目标身份认证。

| 场景 | `CONNECT` 的作用 | 代理可见内容 |
| --- | --- | --- |
| HTTPS 正向代理 | 建立到目标服务器的字节通道 | 目标地址、连接时长、流量特征 |
| HTTP 正向代理 | 使用 absolute-form 请求，不一定使用 CONNECT | 完整 HTTP 报文 |
| 反向代理 | 通常不暴露客户端 CONNECT，而直接路由上游 | 看应用协议和请求 |
| WebSocket / WSS | HTTPS 隧道内升级 WebSocket；代理需同时支持 Upgrade | 明文或加密后取决于代理角色 |

### 14.11 HTTP/2 与 HTTP/3 核心机制

HTTP/2：

- 一条 TCP 连接承载多个流。
- 二进制帧包括 HEADERS、DATA、PRIORITY、RST_STREAM 和 SETTINGS。
- HPACK 压缩请求和响应头。
- 流量控制和服务端压力控制独立于 TCP。
- 客户端可取消流；服务端可发送 `RST_STREAM`。
- 服务端推送已被多数现代浏览器和应用弃用。

HTTP/3：

- 基于 QUIC 和 UDP。
- 使用流级重传和数据报约束。
- 使用 QPACK 压缩头部。
- 连接迁移使用 Connection ID。
- 中间设备对 UDP 和 QUIC 支持差异较大。

协商机制通常通过 ALPN：

- HTTP/1.1：`http/1.1`
- HTTP/2：`h2`
- HTTP/3：`h3`

应用层协议协商时应以实际协议列为准，而不是仅看浏览器地址栏。

### 14.12 HTTP 重定向、重试和幂等

重试前应判断：

```mermaid
flowchart TD
    A[请求是否幂等] -->|是| B[可受限重试]
    A -->|否| C[先检查幂等键或业务状态]
    B --> D[只重试可证明安全的错误]
    C --> E[避免重复扣款、重复创建或重复消息]
```

重定向规则：

- `301/302/303/307/308` 都需要遵循 `Location`。
- 除 `303` 外不要将临时重定向简单理解为永远改变方法。
- `307/308` 保持原方法和正文。
- `303` 通常将 POST 动作重定向为 GET。
- 重定向应限制跳转次数并校验目标安全性。

### 14.13 HTTP 连接管理

HTTP/1.1 默认复用连接；关闭连接可用：

```text
Connection: close
```

连接池应处理：

- 连接上限和并发上限。
- 空闲超时和读写超时。
- 失败重试和断连。
- HTTP/1.1 的流水线和响应顺序。
- HTTP/2 和 HTTP/3 的流并发。
- 上游地址变化、健康检查和慢启动。

### 14.14 HTTP 安全头部与浏览器策略

常见安全头：

| 头部 | 用途 |
| --- | --- |
| `Content-Security-Policy` | 限制脚本、样式、图片和连接来源 |
| `HSTS` | 强制 HTTPS |
| `X-Content-Type-Options: nosniff` | 禁止 MIME 嗅探 |
| `X-Frame-Options` | 降低页面被 iframe 嵌入风险 |
| `Referrer-Policy` | 控制 Referer 信息 |
| `Permissions-Policy` | 限制浏览器功能 |
| `Cross-Origin-Opener-Policy` | 隔离浏览上下文 |
| `Cross-Origin-Embedder-Policy` | 控制跨源嵌入资源 |
| `Cross-Origin-Resource-Policy` | 限制其他站点读取资源 |

安全头应按业务风险组合，不能代替输入验证、输出编码、认证、授权和 CSRF 防护。

### 14.15 常见漏掉的 HTTP 知识清单

定期复习以下主题：

- URI、Host、Origin、Referer 和 CORS 的区别。
- 方法安全性、幂等性和可缓存性。
- 状态码的语义，不把所有错误都写成 200。
- 表示头、实体头、通用头和连接头的区别。
- 强缓存、协商缓存和共享缓存分层。
- Cookie、Session、JWT、Bearer 和 OAuth 的适用范围。
- 内容协商、Vary、ETag 和 Range。
- 分块传输、Trailer、Multipart 和大文件上传。
- HTTP/1.1 Keep-Alive、HTTP/2 流和 HTTP/3 QUIC。
- 连接升级、WebSocket、SSE 和 gRPC。
- 正向代理、反向代理、CONNECT 和隧道。
- OPTIONS、TRACE、CONNECT 和 Upgrade 的安全边界。
- 重定向、重试、幂等键和乐观锁。
- CSP、HSTS、CORS、SameSite 和 CSRF 防护。
- 302、307、308 的方法保持差异。
- 401、403、404 的语义差异。
- 502、503、504 的排查差异。
- 499 在 Nginx 环境中的客户端断开含义。
- 0-RTT、1-RTT、HEAD、OPTIONS 和 103 Early Hints。
- CDN 回源、边缘缓存和源站一致性。
- 日志脱敏、凭据泄露、代理头伪造和缓存投毒。

### 14.16 权威规范与进一步阅读

以下资料来自 IETF、WHATWG 和 MDN，可用于核对协议细节：

| 主题 | 权威来源 |
| --- | --- |
| HTTP 核心语义 | [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html) |
| HTTP/1.1 报文与路由 | [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112.html) |
| HTTP 缓存 | [RFC 9111 — HTTP Caching](https://www.rfc-editor.org/rfc/rfc9111.html) |
| HTTP/2 | [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html) |
| HTTP/3 与 QUIC | [RFC 9114 — HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html) |
| TLS 1.0 | [RFC 2246 — TLS 1.0](https://www.rfc-editor.org/rfc/rfc2246.html) |
| TLS 1.1 | [RFC 4346 — TLS 1.1](https://www.rfc-editor.org/rfc/rfc4346.html) |
| TLS 1.2 | [RFC 5246 — TLS 1.2](https://www.rfc-editor.org/rfc/rfc5246.html) |
| TLS 1.3 | [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html) |
| 废弃 TLS 1.0/1.1 | [RFC 8996 — Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996.html) |
| WebSocket 握手与帧 | [RFC 6455 — The WebSocket Protocol](https://www.rfc-editor.org/rfc/rfc6455.html) |
| WebSocket 安全模型 | [RFC 6455 Section 10 — Security Considerations](https://www.rfc-editor.org/rfc/rfc6455.html#section-10) |
| SSE 浏览器模型 | [WHATWG HTML Standard — Server-Sent Events](https://html.spec.whatwg.org/multipage/server-sent-events.html) |
| 浏览器 TLS 使用 | [MDN — Transport Layer Security](https://developer.mozilla.org/docs/Web/Security/Transport_Layer_Security) |
| 浏览器混合内容和 HTTPS | [MDN — Mixed content](https://developer.mozilla.org/docs/Web/Security/Mixed_content) |
| 状态码索引 | [IANA — HTTP Status Code Registry](https://www.iana.org/assignments/http-status-codes/http-status-codes.xhtml) |
| HTTP 头部索引 | [IANA — HTTP Field Name Registry](https://www.iana.org/assignments/http-fields/http-fields.xhtml) |

### 14.17 推荐复习顺序

1. 从 URI、方法、状态码和报文结构理解 HTTP 语义。
2. 再理解 TCP、TLS 和不同 HTTP 协议版本如何承载这些语义。
3. 理解缓存、条件请求、内容协商和表示选择。
4. 理解认证、Cookie、CSRF、CORS、CSP 和代理信任边界。
5. 理解 CDN、网关、连接池、流式推送和实时通信。
6. 最后结合抓包、DevTools 和日志完成端到端排障。
