# HTTP 协议全栈架构、工程实践与安全参考

> 覆盖网络传输、TLS、HTTP 语义与演进、浏览器与服务端安全、生产排障及实验验证。

## 文档导航

1. [一、网络底层基石](#一网络底层基石)
2. [二、TLS 安全传输](#二tls-安全传输)
3. [三、HTTP 报文与协议演进](#三http-报文与协议演进)
4. [四、状态管理、认证与授权](#四状态管理认证与授权)
5. [五、浏览器、HTTP 安全与隐私](#五浏览器http-安全与隐私)
6. [六、缓存与 CDN 分发](#六缓存与-cdn-分发)
7. [七、网关与实时通信](#七网关与实时通信)
8. [八、HTTP 协议机制与实务参考](#八http-协议机制与实务参考)
9. [九、架构与常见故障分析](#九架构与常见故障分析)
10. [十、生产环境排查速查](#十生产环境排查速查)
11. [十一、动手实验：基础篇](#十一动手实验基础篇)
12. [十二、动手实验：缓存与流式传输](#十二动手实验缓存与流式传输)
13. [十三、本地 Python HTTP 实验环境](#十三本地-python-http-实验环境)
14. [十四、Wireshark TCP 抓包实验](#十四wireshark-tcp-抓包实验)
15. [附录 A：权威规范与进一步阅读](#附录-a权威规范与进一步阅读)
16. [附录 B：核心技术词汇中英对照](#附录-b核心技术词汇中英对照)

## 全链路概览

```mermaid
sequenceDiagram
    autonumber
    participant C as 客户端（浏览器 / curl）
    participant OS as 操作系统名称解析器
    participant R as 网络配置的递归 DNS 解析器
    participant Root as 根 DNS
    participant TLD as 顶级域 DNS
    participant Auth as 权威 DNS
    participant E as CDN 边缘节点 / TLS 入口
    participant G as 源站网关 / 应用
    participant B as 数据库 / 缓存 / 下游服务

    Note over C,OS: 浏览器有自身缓存时，未命中后才调用操作系统；curl 等通常直接调用操作系统解析接口
    C->>OS: 请求解析主机名
    OS->>OS: 检查 hosts 与系统 DNS 缓存
    alt hosts 或系统 DNS 缓存命中
        OS-->>C: 返回本地解析结果
    else 本地无结果
        OS->>R: 发送递归查询
        alt 递归解析器缓存命中
            R-->>OS: 返回缓存的 DNS 答案
        else 递归解析器缓存未命中
            Note over R,Auth: 以下委派查询仅在所需记录或委派信息未缓存时发生
            R->>Root: 迭代查询域名
            Root-->>R: 返回顶级域 DNS 的委派信息
            R->>TLD: 查询域名
            TLD-->>R: 返回权威 DNS 的委派信息
            R->>Auth: 查询 A / AAAA 等记录
            Auth-->>R: 返回权威答案（可能包含 CNAME）
            R->>R: 按 TTL 缓存答案
            R-->>OS: 返回最终 DNS 答案
        end
        OS-->>C: 返回目标 IP
    end

    C->>E: 建立 TCP 或 QUIC 连接
    C->>E: TLS 握手（HTTPS）
    Note over C,E: TLS 终止后协商 HTTP/1.1、HTTP/2 或 HTTP/3
    C->>E: HTTP 请求
    E->>E: 检查边缘缓存

    alt 缓存命中（HIT）
        E-->>C: 返回缓存的 HTTP 响应
    else 缓存未命中（MISS）
        E->>G: 转发请求 / 回源
        G->>B: 查询或写入数据
        B-->>G: 返回下游结果
        G-->>E: 返回源站 HTTP 响应
        E->>E: 按缓存策略保存响应（若允许）
        E-->>C: 返回 HTTP 响应
    end
```

学习时应同时关注：

- 请求经过了哪些协议层。
- 状态码 (Status Code)和响应头 (Response Header)表示什么。
- 延迟发生在 DNS、连接、TLS、后端或下载阶段。
- 缓存、代理 (Proxy)和应用是否改变了原始请求或响应。

---

## 一、网络底层基石

HTTP 不直接负责可靠传输、路由或加密，而是运行在多个网络协议之上。

### 1.1 TCP/IP 分层模型与 HTTP 的位置

网络协议按职责分层：上层使用下层提供的服务，而不必直接处理下层的传输细节。常见的 TCP/IP 四层模型与 OSI 七层模型是两种观察和教学网络的视角，并非所有协议都能严格一一对应。

| TCP/IP 层 | 对应的 OSI 层（近似） | 主要职责 | 常见协议或技术 |
| --- | --- | --- | --- |
| 应用层 (Application Layer) | 应用层、表示层、会话层 | 定义应用间交换的数据和语义 | HTTP、DNS、SMTP |
| 传输层 (Transport Layer) | 传输层 | 进程间传输、端口复用；TCP 提供可靠有序字节流，UDP 提供数据报 | TCP、UDP；QUIC 运行在 UDP 之上 |
| 网际层 (Internet Layer) | 网络层 | IP 寻址与跨网络路由 | IPv4、IPv6、ICMP |
| 链路层 (Link Layer) | 数据链路层、物理层 | 同一链路上的帧传输和物理信号 | Ethernet、Wi-Fi、MAC；ARP 辅助 IPv4 下一跳寻址 |

经典 TCP/IP 四层结构如下；该图展示逻辑分层，具体协议封装路径见下图。

```mermaid
flowchart TB
    APP["应用层（Application）：HTTP、DNS、SMTP"]
    TRANS["传输层（Transport）：TCP、UDP（QUIC 运行于 UDP 之上）"]
    INTERNET["网际层（Internet）：IPv4、IPv6、ICMP"]
    ACCESS["网络接口层（Network Access）：Ethernet、Wi-Fi"]
    APP --> TRANS --> INTERNET --> ACCESS
```

HTTP 属于应用层协议。客户端先通过 DNS 等机制找到服务地址，再由下层协议逐层承载 HTTP 数据。TLS 不是 TCP/IP 模型中独立的一层；理解 HTTPS 时，通常把 TLS 看作位于 HTTP 与 TCP 之间的安全层。HTTP/3 则通过 QUIC 运行在 UDP 上，QUIC 集成 TLS 1.3 握手与密钥协商。

```mermaid
flowchart TD
    H["应用层：HTTP 语义与请求/响应"]
    H --> H12["HTTP/1.1 或 HTTP/2"]
    H --> H3["HTTP/3"]
    H12 -->|HTTPS| TLS["TLS：加密与完整性保护"]
    H12 -->|明文 HTTP| TCP["TCP：可靠、有序的字节流"]
    TLS --> TCP
    H3 --> Q["QUIC：多路复用；集成 TLS 1.3"]
    Q --> UDP["UDP：数据报传输"]
    TCP --> IP["网际层：IP 寻址与路由"]
    UDP --> IP
    IP --> LINK["链路层：Ethernet / Wi-Fi 帧"]
    LINK --> PHY["物理介质：电、光或无线信号"]
```

图中展示的是常见承载路径：HTTP/1.1 和 HTTP/2 可以明文运行，也常通过 TLS 提供 HTTPS；HTTP/3 使用 QUIC/UDP。为突出物理信号，图中将物理介质单独画出；传统 TCP/IP 四层模型通常把它并入链路层。具体实现中，网络设备可能会分片、合并或重传数据，各层边界不一定与应用消息边界一一对应。

### 1.2 数据封装与解封装

发送端从应用层向下传递数据时，各层会加入自己的控制信息；接收端则反向逐层解析。这个过程分别称为封装 (Encapsulation) 和解封装 (Decapsulation)。

下面的框线表示包含关系：外层数据单元包住内层负载。每层按“左侧首部、中间负载、右侧尾部（若有）”排列；图中的布局连接不可见，不表示数据流向。接收端从最外层开始逐层解析。

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontSize": "20px"}}}%%
flowchart LR
    subgraph TCP_FRAME["以太网帧：HTTP/1.1、HTTP/2 over TLS/TCP"]
        direction LR
        ETH_HEADER["帧头<br/>目的/源 MAC"]
        subgraph TCP_IP["IP 包"]
            direction LR
            IP_HEADER["IP 首部<br/>源/目的 IP · TTL/Hop Limit · 协议号"]
            subgraph TCP_SEGMENT["TCP 段"]
                direction LR
                TCP_HEADER["TCP 首部<br/>端口 · Seq/Ack · 标志位 · 窗口 · 校验和"]
                subgraph TLS_RECORD["TLS 记录（HTTPS 时）"]
                    direction LR
                    TLS_HEADER["TLS 记录头"]
                    HTTP_DATA["加密保护的 HTTP 数据"]
                end
            end
        end
        ETH_FCS["帧尾：FCS"]
        ETH_HEADER ~~~ TCP_IP ~~~ ETH_FCS
        IP_HEADER ~~~ TCP_SEGMENT
        TCP_HEADER ~~~ TLS_RECORD
        TLS_HEADER ~~~ HTTP_DATA
    end

    subgraph QUIC_FRAME["以太网帧：HTTP/3 over QUIC/UDP"]
        direction LR
        ETH_HEADER_3["帧头<br/>目的/源 MAC"]
        subgraph QUIC_IP["IP 包"]
            direction LR
            IP_HEADER_3["IP 首部<br/>源/目的 IP · TTL/Hop Limit · 协议号"]
            subgraph UDP_DATAGRAM["UDP 数据报"]
                direction LR
                UDP_HEADER["UDP 首部<br/>端口 · 长度 · 校验和"]
                subgraph QUIC_PACKET["QUIC 包"]
                    direction LR
                    QUIC_HEADER["QUIC 头<br/>连接 ID 等"]
                    HTTP3_DATA["加密保护的 HTTP/3 数据"]
                end
            end
        end
        ETH_FCS_3["帧尾：FCS"]
        ETH_HEADER_3 ~~~ QUIC_IP ~~~ ETH_FCS_3
        IP_HEADER_3 ~~~ UDP_DATAGRAM
        UDP_HEADER ~~~ QUIC_PACKET
        QUIC_HEADER ~~~ HTTP3_DATA
    end
```

- 源/目的端口用于区分主机上的传输层通信端点；IP 地址用于标识网络层通信双方。NAT、代理或隧道等中间设备可能改写或封装这些信息。
- 源/目的 MAC 地址用于当前链路上的帧转发，通常标识本链路的发送方和下一跳；经过路由器时，链路层帧会被重新封装，MAC 地址通常随每一跳改变，而 IP 地址一般保持端到端（NAT 等情况除外）。
- HTTP/1.1 明文传输时不经过 TLS 记录，HTTP 数据直接作为 TCP 负载；物理层再把链路层帧编码为比特和信号，本身通常不添加类似 IP/TCP 的首部。
- 图中字段是常见首部信息的概览，不同协议版本、选项和实现会有所不同；网卡卸载等机制也可能让抓包看不到某些链路层字段。

- 普通 HTTP/1.1 不使用 TLS 时，数据直接进入 TCP；HTTP/1.1 和 HTTP/2 使用 HTTPS 时，TLS 记录由 TCP 承载。
- HTTP/3 帧通过 QUIC 流传输，QUIC 包由 UDP 数据报承载；QUIC 使用 TLS 1.3 的握手和密钥派生机制，但应用数据由 QUIC 加密，不是传统 TLS 记录。
- TCP 段、IP 包和链路层帧的大小与边界由传输和网络条件决定，不对应单个 HTTP 请求或响应。
- 接收端逐层解封装后，HTTP 实现才处理方法、请求目标、头部、状态码和消息体。

### 1.3 DNS 域名解析

DNS 把域名映射到 IP 地址。先区分两类常被混为一谈的组件：

- **操作系统名称解析器**（stub resolver，存根解析器）：接收浏览器或应用的本机查询，按操作系统配置检查 `hosts`、系统 DNS 缓存及其他名称服务；命中本地结果时无需发出 DNS 网络查询。不同操作系统、VPN 和名称服务配置可能改变检查顺序。
- **递归 DNS 解析器**（recursive DNS resolver，也常称 recursive caching resolver）：由网络配置提供，常见于企业/ISP DNS、家庭路由器或公共 DNS 服务。它代表客户端取得最终答案，通常会缓存结果；家庭路由器等设备也可能只负责把查询转发给上游递归解析器。浏览器通常不会直接查询根 DNS。

常见解析流程如下。图中的根、顶级域和权威 DNS 查询只在递归解析器及其上游缓存未命中时发生：

```mermaid
flowchart TD
    A["应用需要解析域名"] --> B{"浏览器 DNS 缓存命中？"}
    B -->|是| Z["应用获得地址"]
    B -->|否| C["调用操作系统名称解析器"]
    C --> D["检查 hosts 与系统 DNS 缓存（顺序因平台而异）"]
    D --> E{"本地已有结果？"}
    E -->|是| Z
    E -->|否| F["向配置的递归 DNS 解析器发送递归查询"]
    F --> G{"递归解析服务链已有缓存答案？"}
    G -->|是| R["递归解析器返回缓存答案"]
    G -->|否| H["递归解析器（或其上游）向根 DNS 查询"]
    H --> I["根 DNS 返回顶级域 DNS 的委派信息"]
    I --> J["向顶级域 DNS 查询"]
    J --> K["顶级域 DNS 返回权威 DNS 的委派信息"]
    K --> L["向权威 DNS 查询 A / AAAA 等记录"]
    L --> M["权威 DNS 返回记录（可能是 CNAME）"]
    M --> N["递归解析器按 TTL 缓存答案"]
    N --> R
    R --> O["操作系统名称解析器返回答案"]
    O --> Z
```

- 浏览器 DNS 缓存命中时，通常直接使用缓存结果；未命中时，浏览器调用操作系统名称解析接口。部分浏览器启用 DoH 后会改用其配置的 DNS 服务，因此实际路径可能不同。
- `hosts` 是本机名称映射，不是 DNS 服务器或 DNS 缓存。操作系统解析器可能先查 `hosts`，再查系统缓存或发出 DNS 查询；具体顺序依平台而异。
- 操作系统通常向配置的递归解析器发出**递归查询**；递归解析器若无缓存，则通过根 DNS、顶级域 DNS 到权威 DNS 逐级进行**迭代查询**。根 DNS 和顶级域 DNS 通常返回的是下一层服务器的委派信息，而不是目标主机的最终 IP。
- 权威 DNS 返回请求的记录；若返回 `CNAME`，递归解析器还需解析别名目标，才能得到后续记录。最终答案会按各记录的 `TTL` 缓存，再返回给操作系统和应用。
- `A` 记录返回 IPv4 地址。
- `AAAA` 记录返回 IPv6 地址。
- `CNAME` 表示域名别名。
- `TTL` 控制解析结果的缓存时间。
- DoH 与 DoT 加密客户端到 DNS 服务的查询传输，但不会改变递归解析器按委派关系取得答案的基本流程。
- CDN 通常结合 Anycast 或 GSLB，根据用户位置返回最近的边缘节点 (Edge Node)。

冷启动和热缓存的 DNS 耗时可能差异很大；排查时应分别确认浏览器、操作系统和递归解析器的缓存是否命中。

### 1.4 TCP 传输控制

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

TCP 连接状态会随握手、数据传输和关闭过程变化。下图展示常见的主动/被动打开与正常关闭路径；为便于学习，未列出 RST、超时和重传等异常处理路径。

```mermaid
stateDiagram-v2
    state "SYN-SENT" as SYN_SENT
    state "SYN-RECEIVED" as SYN_RECEIVED
    state "ESTABLISHED" as ESTABLISHED
    state "FIN-WAIT-1" as FIN_WAIT_1
    state "FIN-WAIT-2" as FIN_WAIT_2
    state "CLOSE-WAIT" as CLOSE_WAIT
    state "CLOSING" as CLOSING
    state "LAST-ACK" as LAST_ACK
    state "TIME-WAIT" as TIME_WAIT

    [*] --> CLOSED
    CLOSED --> LISTEN: 被动打开（listen）
    CLOSED --> SYN_SENT: 主动打开，发送 SYN
    LISTEN --> SYN_RECEIVED: 收到 SYN，发送 SYN+ACK
    LISTEN --> SYN_SENT: 主动打开，发送 SYN
    SYN_SENT --> ESTABLISHED: 收到 SYN+ACK，发送 ACK
    SYN_SENT --> SYN_RECEIVED: 同时打开，收到 SYN，发送 SYN+ACK
    SYN_RECEIVED --> ESTABLISHED: 收到 ACK
    ESTABLISHED --> FIN_WAIT_1: 主动关闭，发送 FIN
    ESTABLISHED --> CLOSE_WAIT: 收到 FIN，发送 ACK
    FIN_WAIT_1 --> FIN_WAIT_2: 收到 ACK，确认本端 FIN
    FIN_WAIT_1 --> CLOSING: 收到 FIN，发送 ACK
    FIN_WAIT_1 --> TIME_WAIT: 收到 FIN+ACK，发送 ACK
    FIN_WAIT_2 --> TIME_WAIT: 收到 FIN，发送 ACK
    CLOSE_WAIT --> LAST_ACK: 应用关闭，发送 FIN
    CLOSING --> TIME_WAIT: 收到 ACK，确认本端 FIN
    LAST_ACK --> CLOSED: 收到 ACK
    TIME_WAIT --> CLOSED: 等待 2MSL 超时
```

`TIME-WAIT` 通常由主动关闭方进入，用于确保对端收到最终 ACK，并让旧连接中的延迟报文过期。实际 TCP 状态转换还会受到复位、超时、重传等事件影响。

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

### 1.5 UDP 与 QUIC

UDP 不建立连接，也不保证可靠、有序传输。QUIC 在 UDP 上实现：

- 独立流控与丢包重传。
- 集成 TLS 1.3 握手。
- 基于 Connection ID 的连接迁移。
- 单个流丢包不会阻塞其他流。

| 维度 | TCP | QUIC |
| --- | --- | --- |
| 建连 | TCP 握手后再进行 TLS 握手 | UDP 上组合传输和 TLS 握手 |
| 可靠性 | 单连接字节流重传 | 按流独立重传 |
| 队头阻塞 (Head-of-Line Blocking) | 一个连接丢包可能阻塞全部数据 | 独立流互不阻塞 |
| 网络切换 | 通常依赖重新建立连接 | Connection ID 可保持连接上下文 |

### 1.6 IP、ARP 与 MTU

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
| 密钥协商 (Key Exchange)与验签 | ECDHE、ECDSA、RSA | 身份验证和会话密钥协商 (Key Exchange) |
| 对称加密 | AES-GCM、ChaCha20-Poly1305 | 加密业务数据并校验完整性 |
| 数字证书 (Digital Certificate) | X.509 | 将域名与公钥绑定并建立可信链 |

ECDHE 使用临时密钥协商 (Key Exchange)会话密钥，具备前向安全性 (Forward Secrecy)。

### 2.2 PKI 证书链 (Certificate Chain)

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
- 认证算法：RSA、ECDSA、EdDSA 或预共享密钥 (Pre-Shared Key, PSK)。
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
| 会话票据 (Session Ticket) | SessionTicket 常见 | 新的 post-handshake ticket |
| 服务器状态 | 可以是缓存或票据 | PSK 与票据驱动 |
| 前向安全 | 取决于恢复模式和密钥交换 | (EC)DHE 或 PSK-(EC)DHE |
| 0-RTT | 不属于标准的 TLS 1.2 0-RTT 机制 | 基于 PSK 的 0-RTT |

前向安全是密钥协商 (Key Exchange)特性，不等于“证书私钥泄露永远不会影响任何流量”。只有历史会话密钥没有被长期密钥保护时，泄露长期私钥才不会恢复历史会话。

---

## 三、HTTP 报文与协议演进

HTTP 使用请求—响应 (Request–Response) 模型。HTTP/1.1 在线路上采用文本起始行和头部字段；HTTP/2 与 HTTP/3 保留大部分 HTTP 语义，但改用二进制帧和伪头部传递信息。因此，下文的逐行报文示例专指 HTTP/1.1。

### 3.1 HTTP 请求报文 (HTTP Request Message)

HTTP/1.1 请求报文的基本结构是：请求行、零个或多个头部字段、一个空行，以及可选的消息体 (Message Body)。

起始行和每个头部字段行以 CRLF (`\r\n`) 结束；头部结束后还要有一个空行（另一个 CRLF）。消息体如果存在，紧接在空行之后。

```text
POST /v1/items HTTP/1.1
Host: api.example.test
Accept: application/json
Content-Type: application/json
Content-Length: 11

{"ok":true}
```

示例消息体 `{"ok":true}` 是 11 个 ASCII 字节；围栏代码块末尾的排版换行不属于消息体。

请求行由方法 (Method)、请求目标 (Request Target) 和协议版本组成，三者以空格分隔。请求目标的 origin-form、absolute-form、authority-form 和 asterisk-form 见第 8.1 节。

- **方法 (Method)** 表达客户端希望执行的语义，例如读取、创建或删除；方法语义不等于具体实现方式。
- **请求目标 (Request Target)** 标识要访问的资源或代理目标。HTTP/1.1 的 `Host` 字段标识目标主机，且是必需字段。
- **头部字段 (Header Field)** 携带内容类型、协商偏好、认证信息、缓存条件等元数据。字段名大小写不敏感；重复字段只有在对应字段定义允许时才能按逗号列表合并。
- **空行**用于分隔头部与消息体。消息体可以不存在，也可以承载 JSON、表单、文件或其他表示数据。
- `Content-Type` 描述消息体媒体类型；消息体长度和分帧由 `Content-Length` 或 HTTP/1.1 的传输编码等规则确定。不要同时发送互相冲突的长度信息；解析歧义可能导致请求走私，见第 5.5 节。

GET 请求通常没有消息体，读取请求数据应通过目标 URI 和查询参数等方式表达；其他方法是否允许消息体及其含义，应按方法和具体规范判断。

### 3.2 HTTP 响应报文 (HTTP Response Message)

HTTP/1.1 响应报文由状态行、零个或多个头部字段、一个空行，以及可选的消息体组成：

```text
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 11
Cache-Control: no-store

{"ok":true}
```

示例响应的 JSON 消息体同样是 11 个 ASCII 字节；围栏代码块末尾的排版换行不属于消息体。

- **状态行**包含协议版本、三位状态码 (Status Code) 和可选的原因短语 (Reason Phrase)。客户端应根据状态码和响应头判断结果，不应依赖原因短语的具体文字。
- **响应头部**可描述内容类型、内容编码、缓存策略、验证器、重定向目标及其他元数据。字段名大小写不敏感；重复字段应按其定义解释，多个 `Set-Cookie` 字段不能合并成一个逗号分隔字段。
- **响应消息体**通常承载返回的表示数据，但是否存在及如何解释，取决于请求方法和状态码。
- 对 `HEAD` 请求的响应、所有 `1xx` 响应、`204 No Content` 和 `304 Not Modified` 响应，不包含普通消息体。成功的 `CONNECT` 响应会转入隧道模式，而不是返回普通资源表示。
- 在 HTTP/2 和 HTTP/3 中，状态码通过 `:status` 伪头部传递；没有 HTTP/1.1 格式的状态行或原因短语。

`Content-Type` 描述媒体类型，`Content-Encoding` 描述表示数据的内容编码，`Content-Length` 以字节数描述消息内容长度。它们含义不同，不能相互替代。响应中的 `Content-Length` 描述消息内容的长度；例如 HEAD 响应可带有与对应 GET 表示长度相同的 `Content-Length`，但仍不发送消息体。

### 3.3 常见报文体格式与媒体类型 (Message Body Formats and Media Types)

`Content-Type` 的基本形式是 `type/subtype; parameter=value`，用于说明当前请求或响应消息体应按什么媒体类型 (Media Type)解释。它不表示传输编码，也不决定 HTTP 消息边界。

| 格式 / 场景 | 常见 `Content-Type` | 说明 |
| --- | --- | --- |
| JSON API | `application/json` | 结构化数据；互操作时使用 UTF-8。通常不需要 `charset` 参数。 |
| 纯文本 (Plain Text) | `text/plain; charset=utf-8` | 人类可读文本；明确字符集，避免不同端采用不同默认值。 |
| HTML 页面 (HTML Document) | `text/html; charset=utf-8` | HTML 文档；浏览器会按 HTML 规则处理。 |
| URL 编码表单 (URL-Encoded Form) | `application/x-www-form-urlencoded` | 字段以 `&` 分隔，名称和值以 `=` 分隔；空格常编码为 `+`，其他字节使用百分号编码 (Percent-Encoding)。 |
| 多部分表单 (Multipart Form) | `multipart/form-data; boundary=abc123` | 多个字段和文件组成多个 part；每部分有自己的头部和内容，分隔符由 boundary 定义。 |
| 原始二进制 (Raw Binary) | `application/octet-stream` | 通用字节流，不声明内部格式；常用于原始文件上传或下载。 |
| CSV / XML / PDF / 图片 | `text/csv; charset=utf-8`、`application/xml`、`application/pdf`、`image/png` 等 | 按具体表示格式选择注册的媒体类型；不要仅凭文件名推断真实内容类型。 |
| SSE 事件流 (Server-Sent Events Stream) | `text/event-stream` | UTF-8 文本事件流，事件以空行分隔；不是普通 JSON 文档，详见第 7.2 节。 |
| 换行分隔 JSON (Newline Delimited JSON, NDJSON) | 常见约定 `application/x-ndjson` | 每行一个独立 JSON 值，适合逐条处理；它不同于一个整体 JSON 数组，媒体类型使用需与 API 约定一致。 |

URL 编码表单 (URL-Encoded Form) 示例：

```text
name=Alice+Smith&language=C%2B%2B&tag=HTTP%2F3&city=%E4%B8%AD%E6%96%87
```

表单数据应按 UTF-8 字节进行百分号编码；字面量 `+` 编码为 `%2B`，空格编码为 `+`。同名字段可以重复出现，服务端应使用框架提供的表单解析器，而不是自行按字符串拆分。这种格式不适合直接承载任意二进制文件。

多部分表单适用于同一请求中同时包含普通字段和文件；边界和每部分头部的完整报文示例见第 8.9 节。若只有一个文件且接口约定收取原始字节流，也可直接发送 `application/octet-stream`。

下载文件时，响应可使用 `Content-Disposition: attachment` 提示浏览器按附件处理；文件名和类型仍应按不可信输入处理。

`Accept` 表示客户端可接受的响应媒体类型，`Content-Type` 表示实际发送的消息体类型；例如客户端可请求 JSON，而服务端按协商结果返回 JSON 或其他格式。`Content-Encoding` 描述对表示数据施加的内容编码（如 `gzip`），通常不改变其 `Content-Type`；例如压缩 JSON 仍可声明 `Content-Type: application/json`。

解析前不能信任客户端提交的 `Content-Type`。服务端仍应验证文件内容、大小和业务字段；浏览器输出 HTML 时还需正确编码并配置合适的安全策略，避免把不可信内容作为可执行内容处理。

### 3.4 方法与幂等性 (Idempotency)

| 方法 | 安全读操作 | 幂等 | 常见用途 |
| --- | --- | --- | --- |
| GET | 是 | 是 | 查询资源 |
| HEAD | 是 | 是 | 获取响应头 (Response Header) |
| PUT | 否 | 是 | 覆盖指定资源 |
| DELETE | 否 | 是 | 删除指定资源 |
| POST | 否 | 通常否 | 创建资源或提交动作 |

幂等表示重复执行不会改变目标结果，并不保证网络传输只执行一次。支付和写操作应使用幂等键或服务端去重。

### 3.5 状态码 (Status Code)分类

- `2xx`：请求成功；具体完成程度取决于状态码，例如 `202 Accepted` 表示已接受处理，不表示处理已完成。
- `3xx`：需要继续重定向或缓存校验。
- `4xx`：请求侧参数、认证或权限错误。
- `5xx`：服务端或网关处理失败。

不建议在接口中使用 `200` 包裹所有业务错误，应通过状态码 (Status Code)表达请求结果，并保留稳定的业务错误码。

### 3.6 内容协商 (Content Negotiation)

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

`Vary` 告诉共享缓存：响应是否可复用取决于哪些请求头 (Request Header)。

### 3.7 消息体分帧、分块传输与断点续传

- **`Content-Length`** 表示消息内容的字节长度，可预先确定内容长度时使用。
- **`Transfer-Encoding: chunked`** 是 HTTP/1.1 的消息分帧机制，适用于发送端无法预先确定总长度的场景。它不等于 `Content-Encoding`，也不是 HTTP/2 或 HTTP/3 的分帧方式。

```text
Transfer-Encoding: chunked

<十六进制长度>\r\n
<数据>\r\n
0\r\n\r\n
```

分块传输编码的块边界用于界定 HTTP/1.1 消息内容；接收端解码后，应用获得的是拼接后的内容。HTTP/1.1 发送方不得在同一消息中同时发送 `Transfer-Encoding` 与 `Content-Length`；接收方也应拒绝或按规范谨慎处理这类歧义报文。

断点续传和部分读取使用 Range 请求：

```text
Range: bytes=0-99

HTTP/1.1 206 Partial Content
Content-Range: bytes 0-99/<资源总长度>
Content-Length: 100
```

合并分片前应校验字节范围、资源版本和完整性。

### 3.8 HTTP 协议演进 (HTTP Protocol Evolution)

| 版本 | 报文与承载 | 主要能力 | 关键限制或变化 |
| --- | --- | --- | --- |
| HTTP/0.9 | 简单文本请求；仅有 GET，响应无状态行和头部 | 最早期的 Web 传输形式 | 不具备现代 HTTP 的状态码、头部和方法语义 |
| HTTP/1.0 | 文本起始行、头部和消息体；常以连接关闭界定响应结束 | 引入状态码、头部、媒体类型和多种方法 | 默认连接管理效率较低 |
| HTTP/1.1 | 文本报文，通常使用持久 TCP 连接 | 必需的 Host、缓存、Range、内容协商、分块传输 | 多个请求可复用连接；流水线支持有限，实际部署受响应顺序约束 |
| HTTP/2 | TCP 上的二进制帧和多路复用流 | HPACK 头部压缩、流量控制、并发流 | TCP 丢包仍会阻塞同一连接中的所有流 |
| HTTP/3 | QUIC/UDP 上的 HTTP 帧和独立流 | QPACK 头部压缩、连接迁移；使用 TLS 1.3 建立安全连接 | 流间传输层队头阻塞显著降低，但网络和中间设备对 QUIC 的支持不一 |

HTTP 版本改变报文的线路编码、连接管理和传输承载，不意味着应用层方法、状态码和大部分头部语义完全重写。HTTP/2 和 HTTP/3 不传输 HTTP/1.1 的文本起始行；请求方法、目标和状态等信息通过伪头部表达，例如 `:method`、`:scheme`、`:authority`、`:path` 和 `:status`。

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
    participant R as 资源服务器 (Origin Server)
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

## 五、浏览器、HTTP 安全与隐私

本章集中介绍浏览器安全模型、HTTP 攻击面和网络元数据的隐私边界。

### 5.1 同源策略 (SOP)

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
- 使用 `SameSite`、Origin 校验和 CSRF Token 防御跨站请求伪造 (CSRF)。
- 使用 `X-Frame-Options` 或 CSP frame-ancestors 防点击劫持 (Clickjacking)。
- 使用 HSTS 强制浏览器访问 HTTPS。

### 5.4 HTTP 安全头部与浏览器策略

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

### 5.5 请求走私 (HTTP Request Smuggling / Desync)与解析差异

HTTP 请求走私 (HTTP Request Smuggling / Desync)主要发生在一条代理到后端连接中，不同组件对请求边界的理解不一致：

```text
Content-Length 与 Transfer-Encoding 冲突
  |
  v
代理 (Proxy)选择一个边界解释方式
  |
  v
后端选择另一个边界解释方式
  |
  v
后续字节被拼接成另一条请求
```

常见触发模式：

- 同时存在 `Content-Length` 和 `Transfer-Encoding: chunked`。
- 重复的 `Content-Length`。
- 分块长度语法、观察行或换行不一致。
- 前置代理 (Proxy)和后端对非法字段、重复字段、混合大小写或注释的处理不同。
- HTTP/1.1 对外连接复用，但后端对请求边界容错程度不同。
- HTTP/2 到 HTTP/1.1 下游降级时对伪头部、长度和非法字符的处理不一致。

防御原则：

1. 在入口统一拒绝含歧义的长度和分块字段。
2. 禁止在代理链 (Proxy Chain)中同时接受、合并或重写互相冲突的长度字段。
3. 后端优先使用严格解析，不容忍非法换行、重复长度和非法分块语法。
4. 禁止跨用户复用前端到后端的 HTTP/1.1连接时存在可疑请求。
5. 使用单一受控代理层 (Proxy Layer)并保持 Nginx、网关和后端配置一致。
6. 优先使用 HTTP/2 或 HTTP/3 内部通信，并对降级边界做专项测试。

不应依赖删除单个头部来修复走私。真正修复应统一规范化和拒绝歧义报文。

### 5.6 主机头攻击 (Host Header Attack)与虚拟主机路由

`Host` 是 HTTP/1.1 的必需字段，反向代理 (Reverse Proxy)、负载均衡 (Load Balancing)器和应用可能同时使用它进行：

- 虚拟主机选择。
- 路由和端口识别。
- 密码重置链接域名生成。
- 缓存键 (Cache Key)生成。
- CORS 和 CSRF Origin 校验。
- HMAC 签名输入。

风险包括：

- 使用未校验的 `Host` 拼接绝对 URL。
- 接受任意主机名并触发密码重置或令牌泄露。
- 缓存依据客户端 `Host` 分片不一致。
- 请求被路由到意外租户、开发环境或管理接口。
- 代理头 (Proxy Header)和真实目标 Host 互相覆盖。

防御措施：

- 在入口维护精确的允许 Host 白名单。
- 端口与主机名必须分别校验并规范化。
- 禁止将用户可控 `Host` 直接用于可信重定向或邮件链接。
- 缓存键 (Cache Key)明确包含规范化 Host。
- TLS 证书、SNI 和 Host 同时校验。
- 配置默认拒绝的虚拟主机，避免未匹配的捕获站点。

### 5.7 SSRF、开放重定向 (Open Redirect)与 DNS 重绑定

服务端接收用户提供的 URL 时，不能直接使用它访问任意地址。

```mermaid
flowchart TD
    A["用户提交目标 URL"] --> B["解析并规范化 URL"]
    B --> C{"协议、主机名、端口和地址是否允许？"}
    C -->|否| D["拒绝请求"]
    C -->|是| E["解析域名并取得 IP"]
    E --> F{"实际连接的 IP 是否仍在允许范围？"}
    F -->|否| D
    F -->|是| G["连接到已校验的 IP"]
    G --> H["按原主机名校验 Host、SNI 与 TLS 证书"]
    H --> I["发起请求并限制响应大小与超时"]
    I --> J{"是否收到重定向？"}
    J -->|否| K["读取受限响应"]
    J -->|是| L["限制跳转次数并重新校验目标"]
    L --> B
```

SSRF 防御重点：

- 只允许 `http` 或 `https`，禁止 `file`、`gopher`、`dict`、`ftp` 等不受控协议。
- 禁止用户信息段（userinfo）、协议相对 URL 和未经规范化的反斜杠、控制字符。
- 对十进制、十六进制、八进制、整数、缩写 IPv4 和 IPv4-mapped IPv6 做统一规范化。
- 禁止回环地址、私有地址、链路本地地址、组播地址和云元数据地址。
- 对域名解析和实际连接分别做地址校验，防止 DNS 重绑定和 TOCTOU。
- 禁止或严格限制重定向跳数，并对每次重定向再次校验。
- 隔离出仅允许外部访问的出站代理或网络区域。
- 限制出站端口，尤其是 22、25、3306、6379、11211 等敏感端口。
- 限制响应大小、下载时间、并发量和重定向次数。
- 不要只过滤字符串前缀或黑名单常见 IP；数字化、编码化和 IPv4-mapped IPv6 等形式都可能绕过。

开放重定向 (Open Redirect)防御：

- 优先使用站内相对路径或预注册目标白名单。
- 禁止直接使用用户可控 `redirect_url` 拼接为绝对 Location。
- 重定向前校验协议、主机、端口和开放重定向 (Open Redirect)链。
- 对外部跳转增加中间确认页并审计来源。

### 5.8 缓存投毒 (Cache Poisoning)与缓存键 (Cache Key)污染

共享缓存可能缓存攻击者诱导的错误响应，并影响其他用户。

常见风险：

- 缓存未包含会影响响应的 `Host`、`Origin`、`Accept-Language` 或自定义头。
- 未处理未识别参数，但应用根据参数生成外部链接或脚本。
- 未校验 `X-Forwarded-*` 便据此生成绝对 URL。
- 缓存了包含用户身份、令牌或个人信息的私有响应。
- 强缓存 (Strong Cache)配置为动态或鉴权接口。
- 未对分片缓存、压缩编码和范围请求 (Range Request)的表示做隔离。

防御措施：

- 对动态响应使用 `Cache-Control: no-store` 或 `private`。
- 缓存键 (Cache Key)明确包含规范化协议、Host、主路径和必要 `Vary` 字段。
- 对未知查询参数采用规范化或拒绝策略。
- 设置合理的 `Vary`，避免缓存未按编码、语言和表示分片。
- 禁止缓存含 `Set-Cookie`、`Authorization` 或个人信息的响应。
- CDN 和源站统一路径、Host、协议和默认头策略。
- 对未认证对象和多租户对象加租户隔离标识。

### 5.9 CRLF、响应拆分与头部注入

HTTP/1.1 头部由 CRLF 分隔。用户输入若未检查就写入响应头 (Response Header)或代理日志 (Proxy Log)，可能产生：

- 响应拆分。
- 注入额外 Set-Cookie。
- 缓存污染。
- 请求行或头部被提前结束。
- 日志伪造和审计记录污染。

现代框架通常会拒绝非法头部字符，但自定义网关、Nginx 配置、代理插件 (Proxy Plugin)和日志模板仍需显式校验。

防御：

- 禁止在头部值中允许裸 CR、LF 或控制字符。
- 不把用户输入拼接到 `Location`、`Content-Disposition`、Cookie 或代理头 (Proxy Header)中。
- 对文件名使用安全编码，并限制字符集。
- 使用结构化日志，禁止把原始用户输入直接拼接为日志行。

### 5.10 HTTP/2、HTTP/3 与降级攻击

HTTP/2 和 HTTP/3 引入伪头部和流语义：

- HTTP/2 必需伪头部：`:method`、`:scheme`、`:authority`、`:path`。
- HTTP/3 同样使用伪头部，但传输和流控由 QUIC 提供。
- 边缘代理 (Proxy)和后端降级时必须移除无效伪头部。
- H2C 明文升级若暴露在互联网，需要额外认证和目标校验。
- HTTP/2 连接共用多个流，拒绝服务 (Denial of Service, DoS)保护应按连接和流双重控制。
- 服务端不能假设每个请求都有独立 TCP 连接。

常见风险：

- 下游降级时伪头部冲突、非法 `:authority` 或重复 Host。
- HTTP/2 请求内多个流共享连接时速率限制配置不一致。
- 过大 HEADERS 帧、字段压缩膨胀和 HPACK/QPACK 状态异常。
- 未限制流并发、窗口大小和总请求体大小。
- 边缘接受明文 h2c，但内部不信任源地址。

防御：

- 限制最大头部大小、头部数量、请求体和流并发。
- 对伪头部和 Host/Authority 做一致性校验。
- 禁用不需要的 H2C 明文升级或限制为受信网段。
- 在代理到后端降级处集中规范化请求。
- 监控单连接高并发、压缩异常和流取消率。

### 5.11 Cookie 和会话安全

安全 Cookie 基线：

```text
Set-Cookie: sid=<random>; Secure; HttpOnly; SameSite=Lax; Path=/; __Host-前缀
```

- 使用 `__Host-` 前缀时不能设置 `Domain`，且应满足 HTTPS 和 `Path=/`。
- `__Secure-` 前缀要求 Secure 与 HTTPS 上下文，`__Host-` 前缀要求更严格的域和路径限制。
- `Partitioned` 可用于分区 Cookie（CHIPS），但它不能替代用户数据隔离与服务器端授权。
- 会话 ID 必须使用密码学安全随机数，登录成功后应轮换。
- 登出、密码修改和权限变更应主动失效会话或撤销刷新令牌。
- 避免在 URL、日志、Referer 和错误报告中暴露令牌。
- Cookie 仅是认证载体之一，服务端仍需授权和对象级访问控制。
- 防御 CSRF 时应组合 SameSite、Origin/Referer、CSRF Token 和敏感操作重认证。
- 不要假设 HttpOnly 可以防御全部 XSS 或静态脚本注入。

分布式会话应考虑：

- Redis 连接和密钥安全。
- 会话固定和并发登录策略。
- 滚动过期与绝对过期。
- 多租户会话隔离。
- 服务端撤销和一致性传播延迟。

### 5.12 TLS、证书与降级安全

部署基线：

- 生产环境只使用 TLS 1.2 或更高版本，优先 TLS 1.3。
- 禁用 TLS 1.0、TLS 1.1、SSLv2 和 SSLv3。
- 禁用静态 RSA、RC4、DES、3DES、NULL 和匿名密码套件。
- 优先 ECDHE 或 TLS 1.3 前向安全密钥交换。
- 检查证书链 (Certificate Chain)、域名、用途和有效期由客户端严格校验。
- 在生产浏览器环境启用 HSTS，迁移全部子域名后谨慎考虑 preload。
- 私钥必须由 HSM、云密钥服务或受限文件权限保护。
- 建立证书、密钥和中间证书轮换流程。
- 使用 SNI 选择证书，使用 ALPN 协商应用协议；不要用域名字符串替代证书校验。
- 双向 TLS（mTLS）适合机密网关、客户端设备和服务间认证，但不能自动保护应用数据。
- 管理面、数据库和对象存储应优先使用单独的受信网络与最小权限，而不是只依赖证书。

TLS 不能解决：

- 应用逻辑越权。
- HTTP 到应用的输入校验问题。
- DNS 污染或错误域名校验。
- 代理 (Proxy)或服务器上的内容篡改。
- 日志、数据库和业务缓存泄露。
- 令牌泄露、受害者操作和用户设备被攻陷。

TLS 1.3 的 0-RTT 需要额外防重放：

- 仅允许幂等或业务上可接受重放的早期请求。
- 不使用 0-RTT 执行转账、下单、权限变更或删除操作。
- 应用可结合 `425 Too Early`、幂等键和请求去重。

证书和信任链需要防：

- CA 或私钥被错误颁发和滥用。
- 培训或测试环境证书被生产客户端意外信任。
- 中间代理 (Proxy)的自签名证书被管理员证书导入绕过。
- HSTS、证书固定和证书透明度 (Certificate Transparency)策略配置错误。
- OCSP 或证书吊销机制不可用时的降级处理。

### 5.13 浏览器现代安全隔离头

除 CORS 和 CSP 外，还应了解：

| 头部或机制 | 防护目标 |
| --- | --- |
| `COOP` | 隔离跨源窗口，降低跨文档引用和部分数据泄露 |
| `COEP` | 要求跨源资源具备适当读取权限 |
| `CORP` | 限制资源被哪些跨源上下文读取或嵌入 |
| `Permissions-Policy` | 限制相机、麦克风、地理位置等能力 |
| `Trusted Types` | 限制危险 DOM sink 的字符串注入 |
| `Sec-Fetch-*` | 辅助站点识别导航、跨站和资源请求模式 |
| `Origin-Agent-Cluster` | 请求隔离的 Origin 隔离行为 |
| Private Network Access | 降低公网页面访问本地或私有网络的风险 |

这些机制不能替代 CORS 和后端授权；浏览器策略只能限制浏览器内部行为，不能阻止直接发起的命令行、脚本或后端请求。

浏览器安全还需防：

- postMessage 缺少严格 `event.origin` 和数据结构校验。
- iframe sandbox 缺少必要限制或开放多余能力。
- 点击劫持 (Clickjacking)和拖拽劫持。
- DOM-based XSS 和模板注入。
- 混合内容 (Mixed Content)和自动下载。
- Service Worker 缓存投毒 (Cache Poisoning)或作用域劫持。
- 浏览器插件、扩展和测试证书造成的额外信任边界。

### 5.14 日志、脱敏 (Data Masking)与可观测性安全

HTTP 可观测性应避免将凭据、正文和个人信息写入日志：

- 不记录完整 `Authorization`、`Cookie`、`Set-Cookie` 和 API Key。
- 对 Query 参数按字段脱敏 (Data Masking)，不应只删除一部分密钥。
- 不记录完整请求体或上传文件内容。
- 日志中使用随机或可关联的 `X-Request-ID`。
- 限制日志保存周期并控制访问权限。
- 对代理头 (Proxy Header)伪造和用户提供的请求标识做规范化。
- 防止换行、控制字符和二进制数据破坏日志格式。

审计日志应能回答：

```text
谁在何时访问了哪个租户和资源
  -> 使用了何种方法与状态码 (Status Code)
  -> 来源 IP 和受信代理链 (Proxy Chain)是什么
  -> 是否经过重定向、缓存或代理 (Proxy)
  -> 关联请求是否成功、失败或被限流 (Rate Limiting)
```

### 5.15 HTTP DoS 与资源耗尽 (Resource Exhaustion)

HTTP 层常见拒绝服务 (Denial of Service, DoS)面：

- 大请求体和大响应体。
- 高并发慢速请求与慢速响应。
- 缺少超时的长轮询 (Long Polling)和 SSE。
- 无限重定向和循环重定向。
- 大量分片、复杂 Multipart 和嵌套压缩。
- 高并发 WebSocket、代理隧道 (Proxy Tunnel)或流式连接。
- HPACK/QPACK 头部压缩膨胀。
- 未限制的 Range、分页和批量接口。
- 过量 HTTP/2 流取消、RESET 或 Rapid Reset 模式。
- 用户可控正则、内容协商 (Content Negotiation)和业务查询。
- 空闲连接池 (Connection Pool)耗尽、内核端口耗尽和线程池耗尽。

防御措施：

- 限制头部、URL、请求体、响应体和压缩后与解压后大小。
- 区分连接超时、空闲超时、读取超时、响应超时和总超时。
- 限流 (Rate Limiting)应覆盖 IP、用户、租户、API 和业务操作。
- 对 WebSocket、SSE、CONNECT 和慢流设置独立并发和带宽限制。
- 对 HTTP/2 和 HTTP/3 限制流并发、流取消率、头部膨胀和每连接请求数。
- 使用熔断 (Circuit Breaking)、隔离和快速失败，不让慢下游拖垮线程池。
- CDN 和网关应尽量在入口吸收异常流量。

---

### 5.16 网络与浏览器隐私泄露 (Network and Browser Privacy Exposure)

HTTPS 加密 HTTP 内容，但不等于匿名通信，也不会自动隐藏所有网络元数据。不同观察者能看到的信息不同：

| 观察者 | 可能看到的信息 |
| --- | --- |
| 本地网络或链路观察者 | 未加密 DNS 查询、目标 IP、连接时间和流量大小；未成功协商 ECH 时还可能看到 SNI。经 VPN 隧道传输时，通常只能看到 VPN 入口，而非隧道内目标 IP |
| 递归 DNS 服务 | 其收到的域名查询、时间及查询来源地址；DoH/DoT 不会对该解析服务隐藏查询内容 |
| 网站、CDN 或反向代理 | 连接来源 IP、解密后的 HTTP 头部和 Cookie、Referer，以及可用于关联请求的标识 |
| WebRTC 应用、对端或 STUN/TURN 服务 | 取决于 ICE 候选类型和连接策略，可能获得本地地址、NAT 映射后的公网地址或中继地址 |

#### DNS 查询泄露 (DNS Leak)

DNS 泄露通常指查询意外发送到预期信任边界之外的解析服务，例如 VPN 已连接，但浏览器或操作系统仍通过本地网络向其他 DNS 服务查询。它不只是“DNS 使用明文”的同义词。

- 普通 DNS 通常通过 UDP 或 TCP 53 端口传输；未加密时，链路上的观察者可能读取或篡改查询。
- DNS over TLS (DoT) 和 DNS over HTTPS (DoH) 加密客户端到所选解析服务之间的传输，可减少沿途观察和篡改；但所选解析服务仍能看到查询，且目标 IP、连接时间等信息不因此消失。
- DNSSEC 用于验证 DNS 数据来源和完整性，不提供查询内容的机密性。
- 分流 VPN、IPv6、浏览器自带 DoH、操作系统解析配置和企业策略可能让 DNS 请求走不同路径；需要将它们作为一个整体检查。

缓解措施：

- 明确选择并信任递归 DNS 服务，了解其日志和隐私政策。
- 让操作系统、浏览器、VPN 和 IPv4/IPv6 的 DNS 配置符合预期；确认 VPN 是否接管 DNS，以及浏览器是否使用独立 DoH 服务。
- 在受管网络中通过出站策略限制非预期 DNS 路径，并兼顾 DoH、DoT 等加密 DNS 服务及业务兼容性。
- 不要把 DNSSEC 误当作 DNS 隐私保护，也不要把 DoH/DoT 误当作对解析服务匿名。

#### SNI 暴露与加密客户端问候 (SNI Exposure and Encrypted ClientHello, ECH)

服务器名称指示 (SNI, Server Name Indication) 通常位于 TLS ClientHello 中。即使使用 TLS 1.3，在成功协商 ECH 之前，普通 ClientHello 中的 SNI 仍可能被链路观察者读取；TLS 加密 HTTP 内容并不自动隐藏它。SNI 暴露的是主机名，不是 URL 路径、查询参数或 HTTP 正文。

加密客户端问候 (ECH, Encrypted ClientHello) 可在客户端与服务端支持并成功协商时，加密包含真实 SNI 的内部 ClientHello。ECH 配置通常通过 DNS HTTPS/SVCB 记录等机制发布。它不能单独隐藏 DNS 查询、目标 IP、连接时间或流量大小；外层 ClientHello 仍可能显示公开名称等信息。若 ECH 配置缺失、客户端/服务端不支持或协商未成功，真实 SNI 仍可能暴露。

- 使用 HTTPS 只能保护应用数据，不代表 SNI 已隐藏。
- ECH 需要客户端、服务端/CDN 和 ECH 配置发布链路共同支持；应验证实际协商结果，而非只看客户端是否声称支持。
- 加密 DNS 可减少链路观察者看到域名查询，但解析服务仍知道查询内容；ECH 也不会隐藏连接目标 IP。
- 企业代理、审计和域名路由可能依赖 SNI；部署 ECH 时应同时评估兼容性、路由和可观测性。

#### WebRTC ICE 候选地址泄露 (WebRTC ICE Candidate Address Exposure)

WebRTC 使用交互式连通性建立 (ICE, Interactive Connectivity Establishment) 收集并测试候选网络路径。候选地址可能被页面脚本读取，并通过信令 (Signaling)发送给通信对端：

| ICE 候选类型 | 含义 | 隐私边界 |
| --- | --- | --- |
| 主机候选 (Host Candidate) | 本机网络接口上的地址 | 现代浏览器可能用 mDNS 名称替代本地 IP，减少其向远端暴露；具体行为依浏览器与策略而异 |
| 服务器反射候选 (Server-Reflexive Candidate, `srflx`) | STUN 服务器观察到的 NAT 映射地址 | 可能暴露用户的公网出口 IP 和端口 |
| 中继候选 (Relay Candidate) | TURN 中继分配的地址 | 对端通常看到中继地址；TURN 服务仍能观察到与其建立连接的客户端网络地址 |

WebRTC 使用 ICE/STUN 的 UDP 流量不一定经过普通 HTTP 代理，也不一定自动遵循 VPN 的预期路由；分流、IPv6 或隧道策略不一致时，可能暴露原始网络地址。现代浏览器的 mDNS 候选隐藏不能遮蔽公网 `srflx` 候选，也不应被当作完整匿名保护。摄像头/麦克风权限提示也不是 WebRTC 地址暴露的通用防线。

缓解措施：

- 对不可信站点和第三方脚本限制访问，并审查浏览器 WebRTC 隐私策略。
- 若要求对通信对端隐藏直连地址，在应用支持时采用仅中继 (relay-only) 的 TURN 策略；这会增加延迟和中继成本，且 TURN 服务仍属于信任边界。
- 验证 VPN 是否覆盖 WebRTC 所需的 UDP、IPv4 和 IPv6 流量；仅配置浏览器 HTTP/SOCKS 代理并不保证覆盖 ICE。
- 不需要 WebRTC 时，可按组织策略限制或禁用相关能力；不要将其作为所有用户的默认建议。

#### 其他 HTTP 与浏览器元数据暴露

- Referer 头部 (Referer Header) 可能包含来源页面信息。现代浏览器通常采用 `strict-origin-when-cross-origin`，但同源请求仍可能包含完整 URL；策略和浏览器行为需实际确认，详见第 8.4 节。
- 不要把口令、访问令牌或其他敏感值放进 URL 查询参数；URL 可能进入浏览器历史、访问日志、分析系统和 Referer。
- 网站在 TLS 终止后能读取 HTTP 头部、Cookie 和请求内容；用户代理 (User Agent)、Accept-Language、Client Hints 等信息也可能参与用户关联或浏览器指纹 (Browser Fingerprinting)。
- TLS/HTTP 流量的目标 IP、连接时序和数据大小等流量元数据 (Traffic Metadata)可能被用于流量分析 (Traffic Analysis)，但链路观察者通常无法据此直接读取 HTTPS 正文。
- 对外部跳转和敏感页面设置合适的 Referrer-Policy；日志和分析系统应最小化收集并脱敏标识符。

---

### 5.17 安全与隐私核查清单

核对应用、网络与浏览器的安全边界及隐私暴露面：

- CSP、HSTS、CORS、SameSite 和 CSRF 防护。
- 日志脱敏 (Data Masking)、凭据泄露、代理头 (Proxy Header)伪造和缓存投毒 (Cache Poisoning)。
- DNS 泄露、SNI/ECH 可见性、WebRTC ICE 候选地址，以及 Referer 和流量元数据的隐私边界。

---

## 六、缓存与 CDN 分发

### 6.1 强缓存 (Strong Cache)

```mermaid
flowchart TD
    A["收到资源请求"] --> B{"本地副本仍新鲜且可直接复用？"}
    B -->|是| C["直接使用本地副本"]
    C --> D["完成请求；无需访问服务器"]
    B -->|否| E["本地副本不能直接复用"]
    E --> F["发起 HTTP 请求"]
    F --> G["有验证器时进入协商缓存校验"]
```

常用字段：

- `Cache-Control: max-age=31536000, immutable`
- `Cache-Control: no-cache`
- `Cache-Control: no-store`
- `Cache-Control: private`
- `Cache-Control: public`

`no-cache` 不是禁止缓存，而是使用前需要重新校验。

### 6.2 协商缓存 (Negotiation / Revalidation Cache)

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

### 6.3 CDN 命中与回源 (Origin Fetch)

```mermaid
sequenceDiagram
    participant C as 客户端
    participant E as CDN 边缘节点与缓存
    participant O as 源站
    C->>E: HTTP 请求
    E->>E: 查询边缘缓存
    alt 缓存命中（HIT）
        E-->>C: 返回缓存的 HTTP 响应
    else 缓存未命中（MISS）
        E->>O: 回源请求
        O-->>E: 返回源站响应
        E->>E: 按缓存策略保存响应（若允许）
        E-->>C: 返回 HTTP 响应
    end
```

部署静态资源时可使用内容 Hash，并为 HTML 设置较短缓存或禁用缓存。

---

## 七、网关与实时通信

### 7.1 反向代理 (Reverse Proxy)与 API 网关

反向代理代表服务端接收客户端请求，再按策略转发到上游 (Upstream)；它通常隐藏源站拓扑，并把客户端连接与上游连接解耦。API 网关是在这一入口能力之上，面向 API 增加身份、配额、版本、策略和协议治理的组件。实际部署中两者可以由同一产品实现，但不应把“反向代理”“负载均衡器”和“API 网关”视为完全相同的概念。

#### 7.1.1 组件职责与流量层次

| 组件 | 主要工作 | 通常能理解的内容 |
| --- | --- | --- |
| 四层负载均衡 (L4 Load Balancer) | 按连接或流转发 TCP/UDP 流量，分配后端 | IP、端口、连接状态；通常不解析 HTTP 路径 |
| 七层反向代理 (L7 Reverse Proxy) | TLS 终止、HTTP 路由、负载均衡、响应处理 | HTTP 主机名、路径、方法、头部及状态码 |
| API 网关 (API Gateway) | 集中执行 API 身份、授权、配额、版本和策略 | API 路由、消费者身份、业务级限额等 |
| Ingress Controller | 将集群入口配置转换为代理规则，并监控后端服务变化 | Kubernetes Ingress 或 Gateway API 等声明式配置 |
| 服务网格代理 (Service Mesh Proxy) | 管理服务间流量、服务身份、mTLS、重试和遥测 | 服务到服务的连接与协议元数据 |
| CDN / 边缘代理 | 靠近用户缓存内容、吸收流量并执行边缘策略 | 缓存键、缓存状态、客户端与边缘请求 |

四层与七层能力可以串联：L4 先把连接交给某个入口节点，L7 再根据 HTTP 语义选路。一个请求可能依次经过 CDN/WAF、入口负载均衡、反向代理/API 网关、服务网格代理和应用；每增加一跳都会引入连接、超时、头部信任和日志关联边界。

```mermaid
flowchart LR
    C["客户端"] --> E["CDN / WAF / 边缘代理"]
    E --> L4["入口负载均衡（可选）"]
    L4 --> G["反向代理 / API 网关"]
    G --> D["服务发现与上游负载均衡"]
    D --> A1["应用实例 A"]
    D --> A2["应用实例 B"]
```

#### 7.1.2 请求处理链路

一次典型请求会经过以下阶段；实际产品可能合并或调整顺序：

1. **接入与 TLS**：监听器按 IP、端口和 SNI 选择证书，协商 TLS 与 ALPN 协议。TLS 终止时，代理可检查 HTTP 并建立独立的上游连接；也可对上游重新使用 TLS，或在受限场景下进行 TLS 透传。前后两段 TLS 是不同的连接与安全上下文。
2. **解析与规范化**：解析请求行、伪头部、`Host`/`:authority`、路径和消息长度，拒绝歧义或非法报文。代理与上游对路径、重复头部和消息边界的解释必须一致，避免解析差异造成路由错误或请求走私；详见第 5.5 节。
3. **匹配路由**：按监听器、主机名、路径前缀、HTTP 方法或经过校验的头部匹配路由，并选择服务、超时、认证和重试策略。默认路由应明确拒绝未知主机和未匹配路径。
4. **执行入口策略**：校验身份、权限、请求大小和速率；必要时执行 WAF、CORS、配额或 API Schema 校验。网关可以做粗粒度授权，但应用仍需校验资源级权限，不能只依赖“请求经过了内网网关”。
5. **选择上游并转发**：从服务发现结果中过滤不健康实例，再按负载均衡策略选取上游；通过连接池复用连接，并按配置传递或重建请求头。
6. **处理响应**：代理读取上游状态、头部和响应体，可执行缓存、压缩、头部变换或响应过滤，然后返回客户端。缓存与压缩规则必须考虑 `Cache-Control`、`Vary`、认证信息和个性化响应，避免跨用户泄漏内容。

#### 7.1.3 路由、服务发现与负载均衡

- **路由匹配**：常见维度包括域名、路径、方法、TLS SNI、版本或受信任的身份属性。规则应有明确优先级、默认拒绝行为及变更审计；不要让客户端可控的头部直接决定租户或权限。
- **服务发现**：上游地址可来自静态配置、DNS、容器编排平台或服务注册中心。动态发现要处理地址变更、DNS TTL、短暂空结果和配置传播延迟；健康检查也要区分“进程存活”和“可以承接业务流量”。
- **负载均衡**：轮询适合负载相近的实例；最少连接/请求数可应对处理时间差异；加权策略适用于异构容量；一致性哈希可减少缓存或分片映射变化。粘性会话能满足有状态旧系统的需求，但会造成热点和故障迁移困难，优先考虑将会话状态外置。
- **摘除与恢复**：健康检查失败后应停止向实例发送新请求；恢复时可逐步接流。部署期间使用连接排空 (Connection Draining)，让现有请求或长连接按策略完成，而不是立即切断。

#### 7.1.4 连接管理、超时与故障隔离

客户端到代理、代理到上游是两条独立连接：协议版本、TLS、拥塞控制、连接寿命和复用方式都可能不同。代理可以在客户端使用 HTTP/2、在上游使用 HTTP/1.1；不能假定一个客户端连接就对应一个上游连接。逐跳处理时还要正确处理 `Connection` 声明的 hop-by-hop 头部；端到端头部则应按信任策略保留或重建。

| 控制项 | 目的与注意点 |
| --- | --- |
| 连接 / TLS 握手超时 | 限制建立上游连接及握手所花时间；与连接池、DNS 和证书错误一起排查 |
| 请求头 / 请求体超时与大小限制 | 限制慢速发送和过大请求；避免无限缓冲或临时文件耗尽 |
| 上游响应超时 | 分别考虑连接、首字节和持续读取；长任务与流式接口需单独配置预算 |
| 空闲超时与 keep-alive | 在资源复用和释放陈旧连接之间取舍；代理与上游的空闲超时应协调 |
| 并发上限与排队 | 限制单服务占用的连接、内存和工作队列；过载时优先快速拒绝，而非无限排队 |

超时应形成端到端预算：下游总超时要覆盖代理排队、上游处理和响应传输，同时给调用方留出余量。**重试**只适用于明确可重放的失败；写请求应使用幂等语义或幂等键，并限制重试次数、总时限和重试预算，避免流量放大。**熔断**可在上游持续失败时暂时停止调用，并通过半开探测恢复；**隔舱 (Bulkhead)**、并发限制和负载 shedding 用于防止一个慢服务拖垮整个网关。不要对所有状态码和所有方法盲目重试。

#### 7.1.5 TLS、转发头与信任边界

- **TLS 终止**：边缘代理解密后执行 HTTP 路由和策略。若代理到上游也使用 TLS（重新加密），应验证上游证书和服务身份；服务间 mTLS 可提供双向身份认证。TLS 透传则由后端终止 TLS，代理通常看不到加密后的 HTTP 内容。
- **客户端地址与原始协议**：代理常通过标准 `Forwarded` 或 `X-Forwarded-For`、`X-Forwarded-Proto`、`X-Forwarded-Host` 传递原始请求信息。入口必须删除或覆盖来自不可信客户端的同名头部；应用只应信任明确配置的代理跳数或代理网段，否则客户端可伪造来源 IP、协议或主机名。
- **主机名与租户隔离**：校验 SNI、`Host`/`:authority` 和路由目标的一致性；对未知域名使用拒绝规则，避免 Host 头影响密码重置链接、缓存键或跨租户路由。更多风险见第 5.6 节。
- **逐跳连接语义**：`Connection` 及其列出的头部只作用于当前一跳，代理应移除或按协议逐跳处理，不应原样无条件转发；不要把代理身份头当作用户凭证，应用应验证身份来源和完整性。

#### 7.1.6 流式协议、缓存与可观测性

- **流式响应**：请求/响应缓冲有利于限流、重试和缓存，但可能增加首字节延迟、内存或磁盘占用。SSE 通常需要关闭响应缓冲并设置合适的空闲读取超时；WebSocket 需要正确处理 Upgrade、长连接和心跳；gRPC 需要保留 HTTP/2 流与 trailer 语义。相关细节见 7.2 节。
- **缓存与压缩**：明确缓存键、共享缓存条件、失效策略和 `Vary` 维度；默认不把含用户身份或个性化内容的响应放入共享缓存。压缩需设置体积/类型门槛，避免对已压缩内容重复压缩。
- **日志与追踪**：为每个入口请求生成或校验关联 ID，并在受信任的代理链中传递；同时记录路由、上游实例、状态码、缓存结果、重试次数，以及连接、排队、上游首字节和总耗时。分布式链路追踪可使用 `traceparent` 等上下文，但应避免记录令牌、Cookie、敏感查询参数和完整请求体。
- **指标与告警**：观察请求率、状态码、延迟分位数、上游连接池、活动连接、排队深度、重试/熔断次数和资源饱和度。入口 5xx 要区分代理自身错误与上游返回错误；结合请求 ID 对齐代理和应用日志。

常见状态可作为定位线索：`502` 通常表示上游连接失败或响应无效，`503` 常见于没有可用实例、主动过载保护或服务不可用，`504` 表示代理等待上游超出时限；具体含义仍取决于哪个组件生成了响应。配置应先校验，再分批发布；更新时做好连接排空、回滚和证书轮换。生产排查可结合第 9.1 节与第 10.3 节的步骤。

### 7.2 实时通信方式

| 方式 | 方向 | 连接形态 | 主要场景 |
| --- | --- | --- | --- |
| 短轮询 | 客户端主动请求 | 短请求或复用连接 | 数据变化频率低 |
| 长轮询 (Long Polling) | 服务端挂起响应 | 一个请求占用一个连接槽 | 通知型接口 |
| SSE | 服务端到客户端 | HTTP 长连接 | 日志、进度、大模型文本流 |
| WebSocket | 双向全双工 | Upgrade 后帧通信 | 聊天、协作、实时游戏 |
| gRPC | 双向或流式 | HTTP/2 + Protobuf | 微服务内部通信 |

#### 7.2.1 长轮询 (Long Polling)

```mermaid
sequenceDiagram
    participant C as 客户端
    participant S as 服务端
    C->>S: GET /updates
    Note over S: 等待新数据或超时
    S-->>C: 200 或 204
    C->>S: 立即发起下一次 GET
```

长轮询 (Long Polling)减少空轮询，但仍会占用连接和工作线程；超时、重连、重复通知和失序恢复都需要显式设计。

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
- HTTP/2 可复用连接，但代理 (Proxy)、缓存和超时仍需支持流式响应。
- 代理 (Proxy)必须关闭响应缓冲，并设置足够的读写超时。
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
- 代理 (Proxy)和负载均衡 (Load Balancing)需要支持 WebSocket Upgrade 与长连接。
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
| 通用代理 (Proxy)兼容性和最小改动 | SSE 或长轮询 (Long Polling) |

---

## 八、HTTP 协议机制与实务参考

本章集中整理 HTTP 通用语义、报文结构、方法和状态码、头部、代理、连接管理及协议版本机制，作为核心章节的扩展参考。

### 8.1 HTTP 请求目标

#### HTTP 协议版本演进

| 版本 | 时间形态 | 核心特点 | 局限 |
| --- | --- | --- | --- |
| HTTP/0.9 | 1991 前后 | 简单的 ASCII GET 请求与纯文本文档响应 | 无版本号、状态码 (Status Code)、请求头 (Request Header)和方法扩展 |
| HTTP/1.0 | 1996 正式化为文档 | 引入方法、报头、状态码 (Status Code)和媒体类型 | 短连接为常见模型，多次资源需要多连接 |
| HTTP/1.1 | 1997 起广泛部署 | 持久连接 (Keep-Alive)、Host、分块传输、缓存、Range、管道化语义和内容协商 (Content Negotiation) | 文本头部重复、同域连接受限、传输层队头阻塞 (Head-of-Line Blocking) |
| HTTP/2 | 2015 标准化 | 二进制帧、流多路复用 (Multiplexing)、HPACK 和流量控制 | TCP 丢包仍可能阻塞整条连接 |
| HTTP/3 | 2022 标准化 | 基于 QUIC / UDP、QPACK、独立流重传和连接迁移 | 部分网络、代理 (Proxy)和防火墙对 UDP 或 QUIC 支持不足 |

HTTP/0.9 是早期的简化版本，并不包含现代 HTTP 的完整报文结构。HTTP/1.0 和 HTTP/1.1 仍具有相同核心语义，但协议版本决定报文与连接处理语法。

常见 URI 形式：

| 名称 | 示例 | 使用场景 |
| --- | --- | --- |
| origin-form | `/users/42?tab=profile` | 普通源服务器 (Origin Server)请求 |
| absolute-form | `http://example.com/users/42` | 正向代理 (Forward Proxy) |
| authority-form | `example.com:443` | CONNECT 建立隧道 |
| asterisk-form | `OPTIONS *` | 查询服务器整体能力 |

URI 分解：

```text
https://user@example.com:8443/api/items?x=1#frag
 \__/  \___/ \________/  \___/  \_________/  \__/
 scheme  user   host      port     path       query
                                                fragment 不发送到服务器
```

URL 和 URI 的相对、绝对形式、字符转义、主机规范化都可能影响路由、缓存键 (Cache Key)和安全校验。代理 (Proxy)和应用应统一解析规则，防止不同组件对同一请求产生歧义。

### 8.2 完整方法语义

| 方法 | 安全 | 幂等 | 可缓存 | 常见用途 |
| --- | --- | --- | --- | --- |
| GET | 是 | 是 | 是 | 获取表示 |
| HEAD | 是 | 是 | 是 | 获取与 GET 相同的响应头 (Response Header) |
| POST | 否 | 通常否 | 有条件 | 创建、提交、动作或转换 |
| PUT | 否 | 是 | 否 | 使用指定 URI 创建或完整替换表示 |
| PATCH | 否 | 通常是取决于补丁语义 | 否 | 部分修改 |
| DELETE | 否 | 是 | 否 | 删除目标资源 |
| OPTIONS | 是 | 是 | 通常否 | 查询支持的方法和服务器能力 |
| TRACE | 是 | 是 | 否 | 回显请求，常因信息泄露风险禁用 |
| CONNECT | 否 | 否 | 否 | 建立代理隧道 (Proxy Tunnel) |

安全不等于无副作用；幂等不等于只执行一次。业务接口应额外使用幂等键、版本字段和冲突检测。

### 8.3 状态码 (Status Code)完整分类

#### 1xx：信息性响应

| 状态码 (Status Code) | 含义 | 说明 |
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

然后客户端才发送请求体；若拒绝，则可直接返回 `413`、`401`、`403`、`417` 或其他适当状态码 (Status Code)，不应继续上传。

- `100 Continue` 是临时响应，不是最终响应。
- 中间代理 (Proxy)应支持转发或在目标拒绝时停止上传。
- 客户端不应永远等待，可以设置超时后直接发送正文。
- 文件上传和服务端预认证场景常使用该机制，但现代许多实现会直接发送小请求体。

#### 421 和 425 的精确定义

- `421 Misdirected Request`：请求被路由到一个不为该目标 Host 提供响应的连接或服务。
- `425 Too Early`：服务端不愿处理可能在 TLS 0-RTT 中重放的早期数据；客户端应重试或重新建立连接。

#### 2xx：成功

| 状态码 (Status Code) | 含义 | 说明 |
| --- | --- | --- |
| 200 OK | 请求成功 | 最通用的成功响应 |
| 201 Created | 已创建资源 | 通常提供 `Location` |
| 202 Accepted | 已接收但未完成处理 | 异步任务常用 |
| 204 No Content | 成功且无正文 | 不应包含 Body |
| 206 Partial Content | 返回部分资源 | 配合 `Range` |

#### 3xx：重定向

| 状态码 (Status Code) | 含义 | 说明 |
| --- | --- | --- |
| 301 Moved Permanently | 永久重定向 | 可被长期缓存 |
| 302 Found | 临时重定向 | 历史上常改变 POST 方法 |
| 303 See Other | 获取另一个资源 | 通常将动作后的请求重定向为 GET |
| 304 Not Modified | 协商缓存 (Negotiation / Revalidation Cache)命中 (Cache Hit) | 不包含资源正文 |
| 307 Temporary Redirect | 临时重定向 | 保持原方法 |
| 308 Permanent Redirect | 永久重定向 | 保持原方法 |

#### 4xx：客户端侧错误

| 状态码 (Status Code) | 含义 |
| --- | --- |
| 400 | 请求语法或语义无效 |
| 401 | 未认证或凭据无效 |
| 403 | 已认证但无权限或策略拒绝 |
| 404 | 资源不存在或故意隐藏 |
| 405 | 方法不允许 |
| 406 | 无可接受的表示 |
| 407 | 代理 (Proxy)要求认证 |
| 408 | 服务端等待请求超时 |
| 409 | 当前资源状态冲突 |
| 410 | 资源已永久删除 |
| 411 | 缺少必要的 `Content-Length` |
| 412 | 前置条件失败 |
| 413 | 请求体或 URI 过大 |
| 414 | URI 过长 |
| 415 | 不支持的媒体类型 |
| 416 | Range 不满足资源范围 |
| 417 | 未满足 `Expect` 要求 |
| 421 | 请求被路由到无法处理该 Host 的服务 |
| 422 | 语义错误或不可处理的实体 |
| 423 | 资源已锁定 |
| 425 | 请求过早，服务端拒绝可能重放的早期数据 |
| 426 | 需要协议升级 |
| 428 | 缺少前置条件 |
| 429 | 超过速率限制 |
| 431 | 请求头 (Request Header)字段过大 |
| 451 | 因法律原因不可用 |

#### 5xx：服务端或网关错误

| 状态码 (Status Code) | 含义 |
| --- | --- |
| 500 | 未分类的服务端错误 |
| 501 | 方法或能力未实现 |
| 502 | 网关无法获得有效上游响应 |
| 503 | 服务暂时不可用或过载 |
| 504 | 网关等待上游超过超时 |
| 505 | 不支持的 HTTP 版本 |
| 506 | 内容协商 (Content Negotiation)产生循环 |
| 507 | 存储或服务器容量不足 |
| 508 | 检测到循环 |
| 511 | 网络访问需要认证 |

### 8.4 通用请求头 (Request Header)与响应头 (Response Header)

#### 身份和主机

- `Host`：HTTP/1.1 请求的目标主机名和端口，是必需头部；HTTP/2 与 HTTP/3 通常通过 `:authority` 伪头部表达目标权威信息。
- `Authorization`：认证凭据，如 `Bearer` 或 `Basic`。
- `Proxy-Authorization`：向代理 (Proxy)提供凭据。
- `Origin`：发起请求的源 (Origin)，通常由 scheme、host、port 组成，不包含路径；可能缺失或为 `null`，不应当作用户身份凭据。
- `Referer`：发起导航或请求的来源 URL；拼写 `Referer` 是协议字段的历史形式，值可能被 Referrer-Policy 截短或省略。

#### Origin、Referer 与 CORS

`Host`、`Origin` 和 `Referer` 表达不同信息：

| 字段 | 表达的信息 | 示例 |
| --- | --- | --- |
| `Host` / `:authority` | 当前请求要到达的目标主机 | `api.example.test` |
| `Origin` | 发起请求页面的源：scheme、host、port，不含 path、query 或 fragment | `https://app.example.test` |
| `Referer` | 来源页面 URL；可能包含 path 和 query，不包含 fragment 和 userinfo | `https://app.example.test/orders?tab=active` |

浏览器会在部分跨源请求以及某些非安全方法请求中发送 `Origin`，但并非每个 HTTP 请求都有它。`Origin: null` 可能来自 sandbox、`file:` 或其他不透明源；除非业务明确需要，不应把 `null` 放进宽泛的允许列表。非浏览器客户端可以自行构造这些字段，因此它们不能替代认证或授权。

CORS 预检 (Preflight) 常见请求和响应字段：

```http
OPTIONS /api/items HTTP/1.1
Origin: https://app.example.test
Access-Control-Request-Method: PUT
Access-Control-Request-Headers: authorization, content-type
```

```http
HTTP/1.1 204 No Content
Access-Control-Allow-Origin: https://app.example.test
Access-Control-Allow-Methods: PUT
Access-Control-Allow-Headers: Authorization, Content-Type
Access-Control-Allow-Credentials: true
Vary: Origin
```

- `Access-Control-Request-Method` 和 `Access-Control-Request-Headers` 由浏览器放在预检请求中，说明后续请求所需的方法和头部。
- `Access-Control-Allow-Origin`、`Access-Control-Allow-Methods`、`Access-Control-Allow-Headers` 和 `Access-Control-Allow-Credentials` 由服务器响应，声明允许的跨源访问范围。
- 带凭据的 CORS 响应不能将 `Access-Control-Allow-Origin` 设为 `*`；应校验来源白名单并返回具体 origin。响应会随请求 `Origin` 改变时，应设置 `Vary: Origin`，避免共享缓存把一个来源的许可响应复用给另一个来源。
- 示例中的 `Access-Control-Allow-Credentials: true` 适用于浏览器请求选择携带凭据的情形，例如 `fetch(url, { credentials: "include" })`；预检本身通常不携带这些凭据。
- CORS 控制浏览器脚本能否读取响应，不是服务端访问控制；简单跨源请求仍可能发送。防御 CSRF 还需结合 `SameSite`、CSRF Token、来源校验和敏感操作授权。

#### Referer 与 Referrer-Policy

`Referer` 是请求头，`Referrer-Policy` 是控制浏览器发送来源信息的响应头，也可通过 `<meta name="referrer">` 或元素的 `referrerpolicy` 属性设置。现代浏览器常见默认策略是 `strict-origin-when-cross-origin`：同源请求通常发送完整来源 URL；跨源请求通常只发送 origin；从 HTTPS 降级到 HTTP 时通常不发送。浏览器策略、重定向和请求上下文会影响实际结果，服务端不能假定该头必然存在。

常用策略：

| 策略 | 典型效果 |
| --- | --- |
| `no-referrer` | 不发送 `Referer` |
| `same-origin` | 仅同源请求发送来源 URL |
| `origin` | 只发送 origin，不含路径 |
| `strict-origin-when-cross-origin` | 同源发送完整 URL，跨源发送 origin，HTTPS 降级时不发送 |
| `no-referrer-when-downgrade` | 仅在 HTTPS 到 HTTP 等降级场景省略，跨源时可能仍泄露完整路径 |

不要把访问令牌、口令或其他秘密放进 URL 查询参数；它们可能进入 `Referer`、浏览器历史、代理和服务端日志。敏感页面可使用更严格的 `Referrer-Policy`，并最小化 URL 中的个人信息。

常用响应头示例：

```http
Referrer-Policy: strict-origin-when-cross-origin
```

#### Fetch Metadata 请求头

浏览器可发送以下请求头，帮助服务端判断请求上下文：

| 字段 | 常见值和含义 |
| --- | --- |
| `Sec-Fetch-Site` | `same-origin`、`same-site`、`cross-site` 或 `none`；same-site 不等于 same-origin。 |
| `Sec-Fetch-Mode` | 请求模式，如 `navigate`、`cors`、`no-cors`、`same-origin` 或 `websocket`。 |
| `Sec-Fetch-Dest` | 目标类型，如 `document`、`image`、`script`；`empty` 常见于 fetch/XHR。 |
| `Sec-Fetch-User` | 用户触发导航时通常为 `?1`。 |

`same-site` 不等于 `same-origin`：例如同一站点的不同子域可能属于 same-site，但仍是不同 origin，仍受 CORS 等跨源规则约束。服务端可将 `Sec-Fetch-Site: cross-site` 用作拒绝某些跨站状态变更请求的纵深防御信号。该机制不能替代 CSRF 防护；非浏览器客户端能够伪造同名头部。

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
- `Vary`：影响缓存键 (Cache Key)的请求头 (Request Header)。

#### 路由、代理 (Proxy)和可观测性

- `Forwarded`：代理 (Proxy)标准化转发信息。
- `X-Forwarded-For`：常用但不安全的原始客户端链。
- `X-Forwarded-Proto`：原始协议。
- `X-Forwarded-Host`：原始 Host。
- `X-Request-ID`：关联全链路日志。
- `Via`：经过的代理 (Proxy)。
- `Server`：服务端实现信息，生产环境可避免过度暴露。
- `Date`：服务器生成响应的时间。

代理头 (Proxy Header)中的客户端地址应来自受信代理 (Proxy)，否则可能被伪造。

标准 `Forwarded` 可包含 `for`、`proto` 和 `host` 参数；常见扩展字段为 `X-Forwarded-*`。例如：

```http
Forwarded: for=198.51.100.7;proto=https;host=app.example.test
```

或使用扩展字段：

```http
X-Forwarded-For: 198.51.100.7, 203.0.113.8
X-Forwarded-Proto: https
X-Forwarded-Host: app.example.test
```

这些字段本身都不提供真实性保证：入口代理应按统一策略清理或重建它们，应用只应信任明确配置的代理链，不能直接把客户端提交的值用于访问控制、审计身份或生成安全链接。

#### 连接与升级

- `Connection`：连接级选项，不应被代理 (Proxy)盲目转发。
- `Keep-Alive`：保持连接参数，HTTP/1.1 非核心机制。
- `Upgrade`：请求切换协议。
- `TE`：客户端愿意接收的传输编码，代理 (Proxy)必须谨慎处理。
- `Proxy-Authenticate`：代理 (Proxy)发起认证挑战。
- `Proxy-Authorization`：客户端向代理 (Proxy)提供认证凭据。
- `Sec-WebSocket-Key`：WebSocket 握手随机值。
- `Sec-WebSocket-Accept`：WebSocket 握手响应值。

### 8.5 HTTP 认证

常见认证方式：

| 机制 | 特点 | 注意事项 |
| --- | --- | --- |
| Basic | Base64 编码用户名密码 | 仅作为理解概念，必须配合 HTTPS |
| Bearer | 携带访问令牌 | 防泄露、校验受众和过期时间 |
| Digest | 挑战应答，避免明文密码 | 已较少使用，通常优先 Bearer/OAuth |
| API Key | 简单的服务凭据 | 不应放在日志、前端公开代码或 URL 中 |
| OAuth 2.0 | 授权标准 | 区分认证、授权和令牌管理 |

`401` 表示认证缺失或失败；`403` 表示身份有效但没有权限。

### 8.6 条件请求与并发冲突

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

### 8.7 内容编码与压缩

```text
客户端 Accept-Encoding: br, zstd, gzip
服务端 Content-Encoding: br
服务端 Vary: Accept-Encoding
```

文本和 JSON 可压缩；已压缩图片、视频和音频通常不应再次压缩。代理 (Proxy)应保留并正确处理 `Vary`、`Range` 和已压缩响应。

常见压缩顺序应由服务器决定：

1. 根据资源类型选择是否压缩。
2. 根据客户端能力选择算法。
3. 缓存不同编码的表示。
4. 不对已经压缩的媒体重复压缩。

### 8.8 分块传输与 Trailer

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

HTTP/1.1 发送方不得在同一消息中同时发送 `Transfer-Encoding` 和 `Content-Length`。代理 (Proxy)若原样转发分块消息，不应再附加 `Content-Length`；若先解块并重新生成消息，则应移除旧的 `Transfer-Encoding`，并仅在能够准确计算时设置新的 `Content-Length`。

### 8.9 Multipart 与文件上传

`multipart/form-data` 将一个请求体拆成多个 part。外层 `Content-Type` 中的 `boundary` 参数值不带前导的两个连字符；正文中的每个分隔行以 `--` 加 boundary 开始，结束分隔行还要再加 `--`。

```text
POST /upload HTTP/1.1
Host: upload.example.test
Content-Type: multipart/form-data; boundary=demo-boundary-42

--demo-boundary-42
Content-Disposition: form-data; name="title"

Quarterly report
--demo-boundary-42
Content-Disposition: form-data; name="file"; filename="report.txt"
Content-Type: text/plain; charset=utf-8

Report contents
--demo-boundary-42--
```

- 每个 part 由 boundary 分隔，可包含 `Content-Disposition`、`Content-Type` 等自己的头部；空行后是该 part 的内容。
- boundary 分隔线必须与被封装的 part 内容区分开。文件内容可以是任意字节，不应把整个 multipart 请求体当作单一文本字符串解析。
- 外层 `Content-Length`（若使用）覆盖整个 multipart 编码后的请求体，包括 boundary、各 part 头部和分隔符，不只是文件字节数。
- 浏览器使用 `FormData` 上传时，不要手动设置外层 `Content-Type: multipart/form-data`；应让浏览器生成并同时写入匹配的 boundary 参数。
- 文件名、扩展名和客户端提交的 part `Content-Type` 都是不可信元数据，不应直接用作服务器文件路径或安全判断依据。

接收端还应限制：

- 单个文件大小。
- 整个请求体大小。
- 文件数量。
- 文件类型和扩展名。
- 文件名长度和路径字符。
- 解压后的体积。

还可以使用分块上传、预签名 URL、对象存储直传或 `Expect: 100-continue`。

### 8.10 HTTP、代理 (Proxy)和隧道

正向代理 (Forward Proxy)代表客户端访问外部资源；反向代理 (Reverse Proxy)代表服务端提供入口。

```mermaid
flowchart LR
    Client["客户端"] -->|请求| ForwardProxy["正向代理"]
    ForwardProxy -->|代表客户端访问| Origin["外部源站"]
    Origin -->|响应| ForwardProxy
    ForwardProxy -->|响应| Client
```

```mermaid
flowchart LR
    Client["客户端"] -->|请求| ReverseProxy["反向代理 / 网关"]
    ReverseProxy -->|按路由转发| App["应用服务"]
    App -->|查询| Store["数据库 / 缓存"]
    Store -->|结果| App
    App -->|响应| ReverseProxy
    ReverseProxy -->|响应| Client
```

反向代理 (Reverse Proxy)应分清连接边界：

| 位置 | 典型职责 |
| --- | --- |
| 客户端到代理 (Proxy) | TLS、请求路由、限流 (Rate Limiting)、认证 |
| 代理到上游 | 内网 TLS 或 HTTP、连接池 (Connection Pool)、健康检查 (Health Check) |
| 代理到缓存 | 缓存键 (Cache Key)、私有/共享策略、过期校验 |

`CONNECT` 常用于代理 (Proxy)建立隧道：

```text
CONNECT example.com:443 HTTP/1.1
Host: example.com:443
```

完整流程：

```mermaid
sequenceDiagram
    participant C as 客户端
    participant P as 代理
    participant T as 目标服务器
    C->>P: CONNECT example.com:443
    P->>P: 校验用户、目标、端口和访问策略
    P->>T: 建立 TCP 连接
    alt 目标连接成功
        P-->>C: 200 Connection Established
        Note over C,P: CONNECT 阶段结束，隧道建立
        C->>P: TLS ClientHello 字节
        P->>T: 转发隧道数据
        T-->>P: TLS ServerHello 字节
        P-->>C: 转发隧道数据
        Note over C,T: 隧道内运行 TLS 等协议，代理通常不解析内层内容
    else 连接失败
        P-->>C: 返回非 2xx 状态码，例如 403、502 或 504
    end
```

#### CONNECT 的规范语义

- CONNECT 是用于代理 (Proxy)建立隧道的特殊方法。
- 请求目标使用 authority-form，例如 `example.com:443`。
- 成功响应的状态码 (Status Code)为 `2xx`；代理 (Proxy)成功建立隧道后常返回 `200 Connection Established`。
- `200` 表示代理到目标的通道已建立，不表示代理 (Proxy)已校验目标应用的身份。
- 隧道建立后，代理 (Proxy)不再解析其中的应用协议，通常只转发字节流。
- 若代理 (Proxy)拒绝目标地址、端口或用户权限，应返回非 `2xx` 响应，不应建立隧道。
- CONNECT 请求通常只允许代理 (Proxy)处理；普通源服务器 (Origin Server)通常不应把它当作普通资源操作。

#### CONNECT 安全边界

代理 (Proxy)应至少限制：

- 可访问的目标主机名、IP 和端口范围。
- 私有地址、回环地址、链路本地地址和云元数据地址。
- DNS 重绑定与目标地址解析前后的地址变化。
- 用户、租户或会话权限。
- 每用户并发隧道数、带宽和空闲超时。
- 请求体大小；CONNECT 不应该携带普通请求体。

HTTPS 代理模式 (Proxy Mode)中，代理 (Proxy)通常看不到隧道内的 HTTP 报文，但可以观察目标地址、流量时长和流量大小。客户端到目标端的 TLS 证书校验仍由客户端完成，代理 (Proxy)不能替代目标身份认证。

| 场景 | `CONNECT` 的作用 | 代理可见内容 (Proxy-Visible Data) |
| --- | --- | --- |
| HTTPS 正向代理 (Forward Proxy) | 建立到目标服务器的字节通道 | 目标地址、连接时长、流量特征 |
| HTTP 正向代理 (Forward Proxy) | 使用 absolute-form 请求，不一定使用 CONNECT | 完整 HTTP 报文 |
| 反向代理 (Reverse Proxy) | 通常不暴露客户端 CONNECT，而直接路由上游 | 看应用协议和请求 |
| WebSocket / WSS | HTTPS 隧道内升级 WebSocket；代理 (Proxy)需同时支持 Upgrade | 明文或加密后取决于代理角色 (Proxy Role) |

### 8.11 HTTP/2 与 HTTP/3 核心机制

HTTP/2：

- 一条 TCP 连接承载多个流。
- 二进制帧包括 HEADERS、DATA、PRIORITY、RST_STREAM 和 SETTINGS。
- HPACK 压缩请求和响应头 (Response Header)。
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

应用层协议协商 (ALPN)时应以实际协议列为准，而不是仅看浏览器地址栏。

### 8.12 HTTP 重定向、重试和幂等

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

### 8.13 HTTP 连接管理

HTTP/1.1 默认复用连接；关闭连接可用：

```text
Connection: close
```

连接池 (Connection Pool)应处理：

- 连接上限和并发上限。
- 空闲超时和读写超时。
- 失败重试和断连。
- HTTP/1.1 的流水线和响应顺序。
- HTTP/2 和 HTTP/3 的流并发。
- 上游地址变化、健康检查 (Health Check)和慢启动。

### 8.14 HTTP 核心主题核查清单

核对以下 HTTP 协议语义与实现边界：

- URI、Host、Origin、Referer 和 CORS 的区别。
- 方法安全性、幂等性 (Idempotency)和可缓存性。
- 状态码 (Status Code)的语义，不把所有错误都写成 200。
- 表示头、实体头、通用头和连接头的区别。
- 强缓存 (Strong Cache)、协商缓存 (Negotiation / Revalidation Cache)和共享缓存分层。
- Cookie、Session、JWT、Bearer 和 OAuth 的适用范围。
- 内容协商 (Content Negotiation)、Vary、ETag 和 Range。
- 分块传输、Trailer、Multipart 和大文件上传。
- HTTP/1.1 Keep-Alive、HTTP/2 流和 HTTP/3 QUIC。
- 连接升级、WebSocket、SSE 和 gRPC。
- 正向代理 (Forward Proxy)、反向代理 (Reverse Proxy)、CONNECT 和隧道。
- OPTIONS、TRACE、CONNECT 和 Upgrade 的安全边界。
- 重定向、重试、幂等键和乐观锁。
- 302、307、308 的方法保持差异。
- 401、403、404 的语义差异。
- 502、503、504 的排查差异。
- 499 在 Nginx 环境中的客户端断开含义。
- 0-RTT、1-RTT、HEAD、OPTIONS 和 103 Early Hints。
- CDN 回源 (Origin Fetch)、边缘缓存和源站一致性。

---

## 九、架构与常见故障分析

### 9.1 502 与 504 的判别与排查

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

### 9.2 TIME_WAIT 的成因与处置

大量 TIME_WAIT 通常与主动关闭短连接有关。优先考虑：

1. 网关与上游开启 keepalive。
2. 使用连接池 (Connection Pool)复用。
3. 检查是否存在不必要的短连接。
4. 容量测试后再谨慎调整内核参数。

### 9.3 HTTP/3 的设计动机与适用场景

HTTP/2 消除了应用层队头阻塞 (Head-of-Line Blocking)，但仍共享一条 TCP 连接。TCP 丢包可能阻塞整条连接中的所有流。

HTTP/3 基于 QUIC，提供独立流重传、弱网恢复和连接迁移。因此 HTTP/3 在丢包率高或网络频繁切换时优势更明显。

### 9.4 HTTPS 混合加密的设计原因

- ECDHE 用于身份验证和安全协商临时会话密钥。
- 对称加密用于高效加密大量业务数据。
- AEAD 算法同时提供机密性和完整性校验。

---

## 十、生产环境排查速查

### 10.1 DevTools 瀑布流

| 阶段 | 常见问题 |
| --- | --- |
| Queueing | HTTP/1.1 并发限制或网关排队 |
| Initial Connection / SSL | 未复用连接、TLS 握手慢或证书问题 |
| TTFB | 后端、数据库、外部 RPC 或网关处理慢 |
| Download | 响应体过大、压缩不足或带宽受限 |

### 10.2 状态码 (Status Code)速查

| 状态码 (Status Code) | 含义 |
| --- | --- |
| 301 | 永久重定向，可能被长期缓存 |
| 302 | 临时重定向 |
| 401 | 未认证或凭据无效 |
| 403 | 已认证但权限不足或策略拒绝 |
| 499 | 客户端主动断开，常见于 Nginx |
| 502 | 网关无法获得有效上游响应 |
| 504 | 网关等待上游超过超时 |

### 10.3 全链路排障模型

```mermaid
flowchart TD
    A["检查浏览器瀑布流与阶段耗时"] --> B{"哪个阶段耗时占主导？"}
    B -->|排队| C["检查客户端并发限制与网关排队"]
    B -->|DNS、连接或 TLS| D["检查解析、建连、握手、重传、代理与 CDN"]
    B -->|TTFB| E["检查网关、应用、数据库与下游 RPC"]
    B -->|下载| F["检查响应体大小、压缩、带宽与代理"]
    C --> G["结合 Request ID、时间戳和两端日志验证"]
    D --> G
    E --> G
    F --> G
```

排障时应关联以下信息：

1. `X-Request-ID`。
2. 客户端和服务端时间戳。
3. 协议版本与状态码 (Status Code)。
4. 缓存、灰度版本和最近部署。
5. 网关、应用、数据库和下游日志。

### 10.4 高并发优化优先级

1. 缓存静态资源并合理压缩。
2. 限流 (Rate Limiting)、去重和幂等。
3. 复用连接和连接池 (Connection Pool)。
4. 异步化慢任务。
5. 优化数据库、索引和外部 RPC。
6. 最后再考虑横向扩容。

---

## 十一、动手实验：基础篇

> 实验建议：优先使用第 13 章的本地服务验证确定性行为。公共测试站点的响应头、协议支持和缓存状态可能随时间、地区或 CDN 节点变化；只发送虚构数据，不要把真实凭据放入命令或示例。Windows PowerShell 中请使用 `curl.exe`（避免 `curl` 命令别名），将 `/dev/null` 替换为 `NUL`；若请求头参数中包含双引号，需按 PowerShell 原生命令参数规则转义，例如 `If-None-Match: \"lab-v1\"`。

### 11.1 DNS、TCP 与 TLS 耗时

```bash
curl -sS -o /dev/null \
  -w "DNS-total:%{time_namelookup}s TCP-total:%{time_connect}s TLS-total:%{time_appconnect}s TTFB-total:%{time_starttransfer}s\n" \
  https://www.cloudflare.com
```

- 这些值都是从请求开始累计的时间，不是彼此独立的阶段耗时。
- `time_namelookup`：DNS 查询完成时间；`time_connect`：TCP 连接完成时间；`time_appconnect`：TLS 握手完成时间。
- 可用 `time_connect - time_namelookup` 粗略估算 TCP 建连耗时，用 `time_appconnect - time_connect` 粗略估算 TLS 握手耗时。
- `time_starttransfer` 是收到首字节的总耗时（TTFB），包含此前的 DNS、连接及 TLS 阶段；复用连接、代理和重定向会影响这些值。

### 11.2 对比 HTTP/1.1 与 HTTP/2

```bash
curl -sS -o /dev/null -w "HTTP/%{http_version}\n" --http1.1 https://www.google.com
curl -sS -o /dev/null -w "HTTP/%{http_version}\n" --http2 https://www.google.com
curl -sS -o /dev/null -w "HTTP/%{http_version}\n" --http3-only https://www.cloudflare.com
```

`--http2` 和 `--http3-only` 需要 curl 构建时分别启用 HTTP/2、HTTP/3，且服务器必须支持协商。HTTP/3 不可用时该命令会失败，而不是回退到其他版本。也可在 Chrome DevTools 的 Network 面板查看 `Protocol` 列。

### 11.3 TLS 版本协商

```bash
curl -sS -o /dev/null -w "TLS=%{ssl_version} HTTP=%{http_version}\n" \
  --tlsv1.2 --tls-max 1.2 https://www.cloudflare.com

curl -sS -o /dev/null -w "TLS=%{ssl_version} HTTP=%{http_version}\n" \
  --tlsv1.3 --tls-max 1.3 https://www.cloudflare.com
```

先用 `curl -V` 确认 TLS 后端和协议支持。`--tlsv1.2` / `--tlsv1.3` 单独使用表示最低版本；配合 `--tls-max` 才将协商范围限制到指定版本。`%{ssl_version}` 需要较新的 curl；不支持该变量时可用 `-v` 查看 TLS 握手信息。测试站点可能调整其 TLS 配置。

### 11.4 Cookie 下发与回传

```bash
curl -i -L -c cookies.txt \
  "https://httpbin.org/cookies/set?session_token=demo-only"

curl -sS -b cookies.txt "https://httpbin.org/cookies"
```

观察 `Set-Cookie` 响应头 (Response Header)以及后续请求携带的 Cookie。Cookie 文件会保存在当前目录；实验后删除它，且不要用真实会话令牌替换示例值。

### 11.5 CORS 预检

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

由于 `application/json` 和自定义 `X-Auth` 请求头不属于简单请求，浏览器通常会先发送 OPTIONS 预检；只有预检通过后才发送 POST。Network 面板中若预检缓存未命中，应能观察到这两个请求。跨域策略由目标服务器决定，预检失败时浏览器会阻止实际 POST。

---

## 十二、动手实验：缓存与流式传输

### 12.1 强缓存 (Strong Cache)与协商缓存 (Negotiation / Revalidation Cache)

使用第 13 章的本地服务，先启动服务，再执行：

```bash
curl -i http://127.0.0.1:8080/cache
curl -i -H 'If-None-Match: "lab-v1"' http://127.0.0.1:8080/cache
```

第一次请求应返回带 `ETag` 的 `200`；第二次发送匹配的 `If-None-Match`，应返回 `304 Not Modified`。本实验的 ETag 是固定值，仅用于本地演示。

`curl` 不会像浏览器那样维护并展示内存/磁盘缓存。强缓存可在浏览器 DevTools 的 Network 面板观察；确认没有勾选 `Disable cache`，并检查响应的 `Cache-Control` 与资源是否来自本地缓存。

### 12.2 CDN 命中

```bash
curl -I https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js
```

重点观测：

- `cf-cache-status`：可能为 `HIT`、`MISS`、`DYNAMIC` 等，具体值取决于资源和边缘节点。
- `age`：存在时表示缓存对象的大致驻留时间。
- `cf-ray`：用于识别 Cloudflare 请求/边缘节点，不代表缓存命中。

公共 CDN 的命中状态不是固定预期；不要仅凭一次响应判断整个 CDN 配置。

### 12.3 断点续传

```bash
curl -i -H "Range: bytes=0-99" https://www.example.com
```

支持 Range 的服务器通常返回 `206 Partial Content`，并包含 `Content-Range`。总长度由实际资源决定；若服务器忽略 Range，也可能返回完整的 `200 OK`：

```text
Content-Range: bytes 0-99/<实际资源长度>
Content-Length: 100
```

### 12.4 SSE 流式推送

```bash
curl -N -H "Accept: text/event-stream" \
  https://stream.wikimedia.org/v2/stream/recentchange
```

SSE 报文使用双换行分隔事件：

```text
data: {"type":"edit"}

```

该公共流会持续推送，使用 `Ctrl+C` 停止。也可运行第 13 章的本地 `/sse` 端点观察有限条事件。

---

## 十三、本地 Python HTTP 实验环境

保存为 `http_lab.py`：

```python
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class LabHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/login":
            body = b"Login success! Cookie set."
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=lab_9527; HttpOnly; SameSite=Lax; Path=/")
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/cookies":
            body = self.headers.get("Cookie", "(no Cookie header)").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/cache":
            etag = '"lab-v1"'
            not_modified = self.headers.get("If-None-Match") in (etag, "*")
            body = b"Local cache validation example."
            self.send_response(304 if not_modified else 200)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-cache")
            if not_modified:
                self.end_headers()
            else:
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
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
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            for i in range(1, 5):
                self.wfile.write(f"data: chunk #{i}\n\n".encode())
                self.wfile.flush()
                time.sleep(1)
        else:
            body = b"Not Found"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


ThreadingHTTPServer(("127.0.0.1", 8080), LabHandler).serve_forever()
```

运行（Windows 可使用 Python Launcher）：

```bash
python3 http_lab.py
# Windows PowerShell:
py http_lab.py
```

### 13.1 本地验证命令

| 实验 | 命令 |
| --- | --- |
| Cookie 下发 | `curl -i -c c.txt http://127.0.0.1:8080/login` |
| Cookie 回传 | `curl -i -b c.txt http://127.0.0.1:8080/cookies` |
| 协商缓存 | `curl -i -H 'If-None-Match: "lab-v1"' http://127.0.0.1:8080/cache` |
| 模拟 502 | `curl -i -w '耗时:%{time_total}s\n' http://127.0.0.1:8080/502` |
| 模拟 504 | `curl -i -w '耗时:%{time_total}s\n' http://127.0.0.1:8080/504` |
| SSE 流 | `curl -i -N http://127.0.0.1:8080/sse` |

`sid` 是仅供本地实验的固定值；由于服务使用明文 HTTP，示例没有设置 `Secure`，不可照搬到生产环境。该实验中的 502 和 504 是直接由 Python 服务端生成，并未真实经过网关和上游；生产排障时应结合网关日志和上游日志分析。

---

## 十四、Wireshark TCP 抓包实验

### 14.1 抓包步骤

1. 选择本地回环网卡。
2. 使用显示过滤器 `tcp.port == 8080`。
3. 执行：

```bash
curl -H "Connection: close" http://127.0.0.1:8080/login
```

### 14.2 常见 TCP 包序列

下表仅为一种常见观察结果，不保证每个平台或每次抓包都出现相同数量、顺序或分段；TCP 可合并或拆分数据，ACK 也可能与其他报文一起发送。

| 包序号 | 标志位 | 含义 |
| --- | --- | --- |
| 1 | SYN | 客户端发起建连 |
| 2 | SYN, ACK | 服务端确认并返回自身序列号 |
| 3 | ACK | 握手完成 |
| 4 | PSH, ACK | 发送 HTTP 请求 |
| 5 | PSH, ACK | 返回 HTTP 响应 |
| 6–7 | FIN, ACK / ACK | 一方关闭发送方向 |
| 8–9 | FIN, ACK / ACK | 对方关闭发送方向并确认 |

### 14.3 常用过滤器

```text
tcp.port == 8080
tcp.flags.syn == 1 && tcp.flags.ack == 0
tcp.flags.fin == 1
http.request.uri contains "/login"
tcp.analysis.retransmission
tcp.analysis.fast_retransmission
tcp.analysis.zero_window
```

本实验使用明文 HTTP，Wireshark 可以解码请求路径；HTTPS 的 HTTP 内容受 TLS 加密，不能直接用 `http.request.uri` 过滤器查看，除非配置了 TLS 解密。抓包时应结合 TCP 序列号、ACK、重传标记、窗口状态和 HTTP 解码器综合判断。

---

## 附录 A：权威规范与进一步阅读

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
| TLS SNI 扩展 | [RFC 6066 — TLS Extensions](https://www.rfc-editor.org/rfc/rfc6066.html) |
| 加密客户端问候 (ECH) | [RFC 9849 — TLS Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html) |
| DNS over TLS | [RFC 7858 — Specification for DNS over TLS](https://www.rfc-editor.org/rfc/rfc7858.html) |
| DNS over HTTPS | [RFC 8484 — DNS Queries over HTTPS](https://www.rfc-editor.org/rfc/rfc8484.html) |
| WebRTC IP 地址处理 | [RFC 8828 — WebRTC IP Address Handling Requirements](https://www.rfc-editor.org/rfc/rfc8828.html) |
| WebRTC ICE | [RFC 8445 — Interactive Connectivity Establishment](https://www.rfc-editor.org/rfc/rfc8445.html) |
| STUN | [RFC 8489 — Session Traversal Utilities for NAT](https://www.rfc-editor.org/rfc/rfc8489.html) |
| TURN | [RFC 8656 — Traversal Using Relays around NAT](https://www.rfc-editor.org/rfc/rfc8656.html) |
| WebSocket 握手与帧 | [RFC 6455 — The WebSocket Protocol](https://www.rfc-editor.org/rfc/rfc6455.html) |
| WebSocket 安全模型 | [RFC 6455 Section 10 — Security Considerations](https://www.rfc-editor.org/rfc/rfc6455.html#section-10) |
| SSE 浏览器模型 | [WHATWG HTML Standard — Server-Sent Events](https://html.spec.whatwg.org/multipage/server-sent-events.html) |
| 浏览器 TLS 使用 | [MDN — Transport Layer Security](https://developer.mozilla.org/docs/Web/Security/Transport_Layer_Security) |
| 浏览器混合内容 (Mixed Content)和 HTTPS | [MDN — Mixed content](https://developer.mozilla.org/docs/Web/Security/Mixed_content) |
| 请求走私 (HTTP Request Smuggling / Desync)与代理 (Proxy)解析差异 | [OWASP — HTTP Request Smuggling](https://owasp.org/www-community/attacks/HTTP_Request_Smuggling) |
| SSRF 防御 | [OWASP — Server-Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) |
| 缓存投毒 (Cache Poisoning) | [OWASP — Cache Poisoning](https://owasp.org/www-community/attacks/Cache_Poisoning) |
| Cookie 安全 | [OWASP — Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) |
| TLS 安全配置 | [OWASP — Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) |
| Web 参数污染与缓存 | [OWASP — HTTP Parameter Pollution](https://owasp.org/www-community/attacks/HTTP_Parameter_Pollution) |
| 状态码 (Status Code)索引 | [IANA — HTTP Status Code Registry](https://www.iana.org/assignments/http-status-codes/http-status-codes.xhtml) |
| HTTP 头部索引 | [IANA — HTTP Field Name Registry](https://www.iana.org/assignments/http-fields/http-fields.xhtml) |

---

## 附录 B：核心技术词汇中英对照

| 中文 | English |
| --- | --- |
| 域名系统解析 | DNS (Domain Name System) |
| 传输控制协议 (TCP) | TCP (Transmission Control Protocol) |
| 用户数据报协议 (UDP) | UDP (User Datagram Protocol) |
| 快速 UDP 网络连接协议 | QUIC (Quick UDP Internet Connections) |
| 传输层安全协议 (TLS) | TLS (Transport Layer Security) |
| 安全套接字层 (SSL) | SSL (Secure Sockets Layer) |
| 超文本传输协议 (HTTP) | HTTP (Hypertext Transfer Protocol) |
| 超文本传输安全协议 (HTTPS) | HTTPS (HTTP Secure) |
| 内容分发网络 (CDN) | CDN (Content Delivery Network) |
| 反向代理 (Reverse Proxy) | Reverse Proxy |
| 正向代理 (Forward Proxy) | Forward Proxy |
| 同源策略 (SOP) | SOP (Same-Origin Policy) |
| 跨源资源共享 (CORS) | CORS (Cross-Origin Resource Sharing) |
| 内容安全策略 (CSP) | CSP (Content Security Policy) |
| 严格传输安全 (HSTS) | HSTS (HTTP Strict Transport Security) |
| 跨站请求伪造 (CSRF) | CSRF (Cross-Site Request Forgery) |
| 跨站脚本攻击 (XSS) | XSS (Cross-Site Scripting) |
| 会话 | Session |
| 网站请求伪造令牌 | CSRF Token |
| 会话令牌 | Session ID (SID) |
| JSON 网络令牌 | JWT (JSON Web Token) |
| 授权码模式 | Authorization Code Flow |
| 公开密钥基础设施 (PKI) | PKI (Public Key Infrastructure) |
| 证书颁发机构 (CA) | CA (Certificate Authority) |
| 服务器名称指示 (SNI) | SNI (Server Name Indication) |
| SNI 暴露 | SNI Exposure |
| 加密客户端问候 | ECH (Encrypted ClientHello) |
| 应用层协议协商 (ALPN) | ALPN (Application-Layer Protocol Negotiation) |
| 前向保密 (Forward Secrecy) | Forward Secrecy / PFS (Perfect Forward Secrecy) |
| 源服务器 (Origin Server) | Origin Server |
| 边缘节点 (Edge Node) | Edge Node |
| 回源 (Origin Fetch) | Origin Fetch |
| 缓存命中 (Cache Hit) | Cache Hit |
| 缓存未命中 (Cache Miss) | Cache Miss |
| 强缓存 (Strong Cache) | Strong Cache |
| 协商缓存 (Negotiation / Revalidation Cache) | Conditional Cache / Revalidation |
| 实体标签 (ETag) | ETag (Entity Tag) |
| 内容协商 (Content Negotiation) | Content Negotiation |
| 分块传输编码 (Chunked Transfer Encoding) | Chunked Transfer Encoding |
| 范围请求 (Range Request) | Range Request |
| 长轮询 (Long Polling) | Long Polling |
| 服务器推送事件 (SSE) | SSE (Server-Sent Events) |
| 全双工通信协议 (WebSocket) | WebSocket |
| Web 实时通信 | WebRTC (Web Real-Time Communication) |
| 交互式连通性建立 | ICE (Interactive Connectivity Establishment) |
| 主机候选地址 | Host Candidate |
| 服务器反射候选地址 | Server-Reflexive Candidate |
| 中继候选地址 | Relay Candidate |
| 信令 | Signaling |
| NAT 会话穿越实用程序 | STUN (Session Traversal Utilities for NAT) |
| NAT 中继穿越 | TURN (Traversal Using Relays around NAT) |
| 远程过程调用框架 (gRPC) | gRPC (gRPC Remote Procedure Calls) |
| 多路复用 (Multiplexing) | Multiplexing |
| 队头阻塞 (Head-of-Line Blocking) | HOL Blocking (Head-of-Line Blocking) |
| 服务端请求伪造 (SSRF) | SSRF (Server-Side Request Forgery) |
| 请求走私 (HTTP Request Smuggling / Desync) | HTTP Request Smuggling / Desync |
| 缓存投毒 (Cache Poisoning) | Cache Poisoning |
| 主机头攻击 (Host Header Attack) | Host Header Attack |
| 会话劫持 (Session Hijacking) | Session Hijacking |
| 中间人攻击 (MITM) | MITM (Man-in-the-Middle) |
| 证书透明度 (Certificate Transparency) | CT (Certificate Transparency) |
| 在线证书状态协议 (OCSP) | OCSP (Online Certificate Status Protocol) |
| 授权码交换证明密钥 | PKCE (Proof Key for Code Exchange) |
| 认证头 | Authorization Header |
| 持久连接 (Keep-Alive) | Keep-Alive |
| 连接池 (Connection Pool) | Connection Pool |
| 限流 (Rate Limiting) | Rate Limiting |
| 熔断 (Circuit Breaking) | Circuit Breaking |
| 健康检查 (Health Check) | Health Check |
| 跨域资源策略 | CORP (Cross-Origin Resource Policy) |
| 跨源打开者策略 | COOP (Cross-Origin-Opener-Policy) |
| 跨源嵌入策略 | COEP (Cross-Origin-Embedder-Policy) |
| 权限策略 (Permissions-Policy) | Permissions-Policy |
| 信任类型 (Trusted Types) | Trusted Types |
| 网络地址转换 | NAT (Network Address Translation) |
| 虚拟专用网络 | VPN (Virtual Private Network) |
| 网际协议 | IP (Internet Protocol) |
| 媒体访问控制地址 | MAC (Media Access Control Address) |
| 地址解析协议 | ARP (Address Resolution Protocol) |
| 最大传输单元 | MTU (Maximum Transmission Unit) |
| 最大报文段长度 | MSS (Maximum Segment Size) |
| 边界网关协议 | BGP (Border Gateway Protocol) |
| 防火墙 | Firewall |
| 网络应用防火墙 | WAF (Web Application Firewall) |
| 入侵检测系统 | IDS (Intrusion Detection System) |
| 入侵防御系统 | IPS (Intrusion Prevention System) |
| 分布式拒绝服务攻击 | DDoS (Distributed Denial of Service) |
| 表示状态转移接口 | REST (Representational State Transfer) |
| 应用程序接口 | API (Application Programming Interface) |
| 远程过程调用 | RPC (Remote Procedure Call) |
| 统一资源标识符 | URI (Uniform Resource Identifier) |
| 统一资源定位符 | URL (Uniform Resource Locator) |
| 超文本标记语言 | HTML (HyperText Markup Language) |
| 层叠样式表 | CSS (Cascading Style Sheets) |
| JavaScript | JS (JavaScript) |
| 多用途互联网邮件扩展 | MIME (Multipurpose Internet Mail Extensions) |
| 访问控制列表 | ACL (Access Control List) |
| 基于角色的访问控制 | RBAC (Role-Based Access Control) |
| 基于属性的访问控制 | ABAC (Attribute-Based Access Control) |
| 身份与访问管理 | IAM (Identity and Access Management) |
| 单点登录 | SSO (Single Sign-On) |
| 多因素认证 | MFA (Multi-Factor Authentication) |
| 一次性密码 | OTP (One-Time Password) |
| 基于时间的一次性密码 | TOTP (Time-based One-Time Password) |
| 打开式连接身份认证协议 | OIDC (OpenID Connect) |
| 安全断言标记语言 | SAML (Security Assertion Markup Language) |
| 硬件安全模块 | HSM (Hardware Security Module) |
| X.509 证书 | X.509 Certificate |
| 主题备用名称 | SAN (Subject Alternative Name) |
| 证书签名请求 | CSR (Certificate Signing Request) |
| 证书吊销列表 | CRL (Certificate Revocation List) |
| 鉴别加密附加数据 | AEAD (Authenticated Encryption with Associated Data) |
| 基于哈希的密钥派生函数 | HKDF (HMAC-based Key Derivation Function) |
| 伪随机函数 | PRF (Pseudo-Random Function) |
| 传输安全握手记录 | TLS Record |
| 完整握手往返 | Full Handshake RTT |
| 零往返时间数据 | 0-RTT Early Data |
| 头部压缩算法 | HPACK / QPACK |
| 认证算法 | Authentication Algorithm |
| 对称加密 | Symmetric Encryption |
| 非对称加密 | Asymmetric Encryption |
| 交互式消息帧 | WebSocket Frame |
| 二进制帧协议 | Binary Frame Protocol |
| 流式传输 | Streaming |
| 取消流 | Stream Cancellation |
| 内容编码 | Content-Encoding |
| 请求压缩 | Request Compression |
| 响应压缩 | Response Compression |
| 主动健康检查 | Active Health Check |
| 被动健康检查 | Passive Health Check |
| 速率限制器 | Rate Limiter |
| 熔断器 | Circuit Breaker |
| 可观测性 | Observability |
| 分布式追踪 | Distributed Tracing |
| 流量元数据 | Traffic Metadata |
| 流量分析 | Traffic Analysis |
| 请求关联标识 | Request ID / Correlation ID |
| 安全信息与事件管理 | SIEM (Security Information and Event Management) |
| 网关 | Gateway |
| API 网关 | API Gateway |
| 负载均衡器 | Load Balancer |
| 缓存 | Cache |
| 数据库 | Database |
| 消息队列 | Message Queue |
| 发布订阅系统 | Pub/Sub (Publish-Subscribe) |
| 微服务 | Microservice |
| 服务端 | Server |
| 客户端 | Client |
| 浏览器 | Browser |
| 用户代理 | User Agent |
| 浏览器指纹 | Browser Fingerprinting |
| 来源字段 | `Origin` Request Header |
| 来源页面字段 | `Referer` Request Header |
| 来源策略 | Referrer-Policy |
| 跨源预检 | CORS Preflight |
| 浏览器请求上下文元数据 | Fetch Metadata Request Headers |
| 代理转发字段 | `Forwarded` / `X-Forwarded-*` Headers |
| 路由器 | Router |
| 交换机 | Switch |
| 网段 | Network Segment |
| 子网掩码 | Subnet Mask |
| 默认网关 | Default Gateway |
| 域名解析缓存 | DNS Cache |
| DNS 泄露 | DNS Leak |
| DNS over TLS | DoT (DNS over TLS) |
| DNS over HTTPS | DoH (DNS over HTTPS) |
| 存根解析器 | Stub Resolver |
| 递归 DNS 解析器 | Recursive DNS Resolver / Recursive Caching Resolver |
| 权威域名服务器 | Authoritative DNS Server |
| 顶级域名服务器 | TLD (Top-Level Domain) Server |
| 根域名服务器 | Root DNS Server |
| 域名系统劫持防护 | DNSSEC (DNS Security Extensions) |
| 超文本传输安全 | HTTPS (Hypertext Transfer Protocol Secure) |
| 客户端证书认证 | Mutual TLS / mTLS |
| 证书撤销 | Certificate Revocation |
| 证书吊销检查 | Certificate Revocation Checking |
| 完整性校验 | Integrity Verification |
| 身份认证 | Authentication |
| 授权 | Authorization |
| 加密 | Encryption |
| 解密 | Decryption |
| 数字签名 | Digital Signature |
| 哈希函数 | Hash Function |
| 密码学随机数 | Cryptographically Secure Random Number |
| 密钥轮换 | Key Rotation |
| 密钥撤销 | Key Revocation |
| 密钥管理系统 | KMS (Key Management Service) |
| 重放攻击 | Replay Attack |
| 降级攻击 | Downgrade Attack |
| 密码套件 | Cipher Suite |
| 握手协议 | Handshake Protocol |
| 记录协议 | Record Protocol |
| 会话恢复 | Session Resumption |
| 服务端推送 | Server Push |
| 流量控制 | Flow Control |
| 选择性丢包 | Selective Packet Loss |
| 传输错误重传 | Retransmission |
