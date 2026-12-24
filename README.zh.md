# n2n6 - P2P VPN

[English](README.md) | [中文版](README.zh.md)

---

n2n6 是由 [mxre's n2n](https://github.com/mxre/n2n) 发展而来的，增加了 stun 打洞、旁路、WebSocket 传输、流量统计及控制，优化了传输速度，简化了使用方法。

### 代码来源与优化说明

本仓库当前分支（`lucktu_2.3_7.8`）基于 **[lucktu/n2n6（`v2.3_7.8_r368`）](https://github.com/lucktu/n2n6/tree/v2.3_7.8_r368)** 源码构建与维护。

在 `lucktu/n2n6` `v2.3_7.8_r368` 基础上，本分支合入了以下优化：

- **AES 硬件加密加速（`src/aes.c`、`src/aes.h`）**：新增 **x86 AES-NI** 与 **ARM64（ARMv8）硬件 AES** 指令加速支持（覆盖 128/192/256 位轮密钥转换），支持运行时硬件能力检测并自动回退纯 C 实现。
- **CMake 构建与交叉编译优化（`CMakeLists.txt`）**：新增 `CMP0069` 策略检查（兼容 CMake >= 3.9），并动态检测编译器是否支持 `-maes` 标志（仅在 x86 架构生效，ARM 等其他架构自动忽略）。
- **关键控制包可靠发送防护（`src/edge.c`）**：新增 `sendto_sock_reliable()`，对 `REGISTER_SUPER` 注册包在 `WOULDBLOCK` / `EAGAIN` 时执行最多 5 次短暂重试（每次 1ms），防止高并发大流量场景下注册包被静默丢弃导致断线。
- **Linux `recvmmsg` 批量收包优化（`src/sn.c`）**：在 Linux 平台上为 Supernode 的 `sock`、`sock6`、`alt_sock` 启用 `recvmmsg` 批量收包（单次最多 16 包），并在每次调用前重置 `msg_namelen`，避免 IPv4/IPv6 混合收包时地址被截断。

> **兼容性提示**：本分支保留了上游 `v2.3_7.8_r368` 的 **10B 精简包头**协议，与旧版 `v2.3_7.1.x`（34B 包头）不互通，组网时请确保 `edge` 与 `supernode` 使用同系列版本。

### 快速开始

**Supernode 服务器**

```bash
supernode -l 1234
```

**Edge 节点 1**

```bash
edge -a 10.64.0.2 -c mynetwork -k secret -A4 -l supernode.example.com:1234
```

**Edge 节点 2**

```bash
edge -a 10.64.0.3 -c mynetwork -k secret -A4 -l supernode.example.com:1234
```

这样设置以后，节点 1、节点 2 之间就能通讯啦。
默认状态下，优先直连，不能直连则自动通过服务器转发。
如果网络 udp 受限，你还可以使用 -w 开启 WebSocket 转发。

### 主要功能

| 功能 | 说明 |
|---|---|
| **WebSocket 模式** (`-w`) | 通过 supernode 走 TCP/WS 中继，穿透 NAT |
| **多加密算法** | `-A1`(无), `-A2`(Twofish), `-A3`(AES), `-A4`(ChaCha20), `-A5`(Speck) |
| **P2P 直连** | 打洞成功后直接通信（默认模式） |
| **IPv4/IPv6 双栈** | 支持传输层和内网层双协议 |
| **自动 IP 分配** | 每社区独立 IP 池，无需 DHCP |
| **包转发** (`-r`) | 通过 n2n 社区转发流量 |
| **流量统计与限速** (`-c`) | Supernode 端 24h/30d 统计 |

### 管理接口

**Edge**（默认端口 5664）

```bash
edge -Q 5664 # or nc -u 127.0.0.1 5664
```

**Supernode**（默认端口 5646）

```bash
supernode -Q 5646 # or nc -u 127.0.0.1 5646
```

### 编译安装

```bash
git clone -b lucktu_2.3_7.8 https://github.com/sinnerliu/n2n6.git
cd n2n6 && mkdir build && cd build
cmake -G 'Unix Makefiles' -DCMAKE_BUILD_TYPE=Release ../
make
sudo make install
```

### 平台说明

**Linux**
- 可通过 `-u <uid>` `-g <gid>` 降权运行
- Systemd 服务示例见 `packages/systemd/`
- 前台模式 `-f`；守护进程日志输出到 syslog

**Windows**
- 需要 [OpenVPN TAP 驱动](https://openvpn.net/index.php/open-source/downloads.html)

**MacOS**
- 使用内置 utun 接口，无需额外安装 TAP 驱动
- 不支持 `setcap`，需要 root 权限运行

**Android**
- 程序来自于[lmq8267's hin2n](https://github.com/lmq8267/hin2n-Redir)

### 文档

- 手册页：`doc/edge.8`、`doc/supernode.1`、`doc/n2n_v2.7`
- 更新日志：`NEW_FEATURES.md`

### 交流群

对 n2n6 有任何问题均可以加群联系作者。

- QQ 群 1：256572040（满员）
- QQ 群 2：196588661

### 相关项目

- [lucktu/n2n6](https://github.com/lucktu/n2n6) - 上游基础版本（`v2.3_7.8_r368`）
- [mxre/n2n](https://github.com/mxre/n2n) - 上游项目
- [ntop/n2n](https://github.com/ntop/n2n) - n2n官方项目

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/lucktu/n2n6)
