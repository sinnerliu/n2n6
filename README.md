# n2n6 - A Peer-to-Peer VPN

[English](README.md) | [Chinese](README.zh.md)

---

n2n6 is forked from [mxre's n2n](https://github.com/mxre/n2n), adding STUN hole-punching, bypass proxy, WebSocket transport, traffic statistics and control, optimized transfer speed, and simplified usage.

### Code Origin & Optimizations

This branch (`lucktu_2.3_7.8`) is maintained by [sinnerliu/n2n6](https://github.com/sinnerliu/n2n6) and based on **[lucktu/n2n6 (`v2.3_7.8_r368`)](https://github.com/lucktu/n2n6/tree/v2.3_7.8_r368)**.

Key optimizations added on top of `lucktu/n2n6` `v2.3_7.8_r368`:

- **Hardware AES Acceleration (`src/aes.c`, `src/aes.h`)**: Added **x86 AES-NI** and **ARM64 (ARMv8) AES** hardware instruction acceleration (supporting 128/192/256-bit round key conversion) with runtime CPU capability detection and automatic fallback to pure C.
- **CMake Build Compatibility (`CMakeLists.txt`)**: Added `CMP0069` policy check (CMake >= 3.9) and dynamic compiler flag detection for `-maes` (automatically enabled only on x86 and skipped on ARM/other architectures for clean cross-compilation).
- **Reliable Control Packet Sending (`src/edge.c`)**: Added `sendto_sock_reliable()` for `REGISTER_SUPER` packets to retry briefly on `WOULDBLOCK` / `EAGAIN` (up to 5 attempts, 1ms interval), preventing silent packet drops and disconnects under heavy traffic.
- **Linux `recvmmsg` Batch Receiving (`src/sn.c`)**: Enabled `recvmmsg` batch packet reception (up to 16 packets per call) on Linux for `sock`, `sock6`, and `alt_sock`, resetting `msg_namelen` before each call to prevent address truncation in mixed IPv4/IPv6 traffic.

> **Compatibility Note**: This branch retains the upstream `v2.3_7.8_r368` **10-byte compact packet header**, which is incompatible with older `v2.3_7.1.x` (34-byte header) versions. Both `edge` and `supernode` must use matching versions in the same network.

### Quick Start

**Supernode server**

```bash
supernode -l 1234
```

**Edge node 1**

```bash
edge -a 10.64.0.2 -c mynetwork -k secret -A4 -l supernode.example.com:1234
```

**Edge node 2**

```bash
edge -a 10.64.0.3 -c mynetwork -k secret -A4 -l supernode.example.com:1234
```

That's it — node 1 and node 2 can now communicate.
By default, P2P direct connection is preferred; if that fails, traffic automatically falls back to relay through the supernode.
If UDP is blocked on your network, add `-w` to enable WebSocket relay.

### Key Features

| Feature | Description |
|---|---|
| **WebSocket mode** (`-w`) | Connect via supernode over TCP/WS, bypass NAT |
| **Multiple ciphers** | `-A1` (none), `-A2` (Twofish), `-A3` (AES), `-A4` (ChaCha20), `-A5` (Speck) |
| **Peer-to-Peer** | Direct connection after hole-punching (default) |
| **IPv4/IPv6 dual stack** | Transport and inner addressing |
| **Auto IP assignment** | Per-community IP pool (10.64.0.x), no DHCP needed |
| **Packet forwarding** (`-r`) | Route traffic through the n2n community |
| **Traffic stats & rate limiting** (`-c`) | Supernode per-community 24h/30d stats |

### Management Interface

**Edge** (default port 5664)

```bash
edge -Q 5664 # or nc -u 127.0.0.1 5664
```

**Supernode** (default port 5646)

```bash
supernode -Q 5646 # or nc -u 127.0.0.1 5646
```

### Build from Source

```bash
git clone -b lucktu_2.3_7.8 https://github.com/sinnerliu/n2n6.git
cd n2n6 && mkdir build && cd build
cmake -G 'Unix Makefiles' -DCMAKE_BUILD_TYPE=Release ../
make
sudo make install
```

### Platform Notes

**Linux**
- Drop privileges with `-u <uid>` `-g <gid>`
- Systemd service examples in `packages/systemd/`
- Foreground: `-f`; daemon logs go to syslog

**Windows**
- Requires [OpenVPN TAP driver](https://openvpn.net/index.php/open-source/downloads.html)

**macOS**
- Uses built-in utun interface, no extra TAP driver needed
- `setcap` not supported on macOS; requires root

**Android**
- Port available from [lmq8267's hin2n](https://github.com/lmq8267/hin2n-Redir)

### Documentation

- Man pages: `doc/edge.8`, `doc/supernode.1`, `doc/n2n_v2.7`
- Changelog: `NEW_FEATURES.md`

### Community

If you have any questions about n2n6, feel free to join the QQ groups to contact the author.

- QQ Group 1: 256572040 (full)
- QQ Group 2: 196588661

### Related

- [lucktu/n2n6](https://github.com/lucktu/n2n6) - Upstream (`v2.3_7.8_r368`)
- [mxre/n2n](https://github.com/mxre/n2n) - Upstream
- [ntop/n2n](https://github.com/ntop/n2n) - Official n2n project

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/lucktu/n2n6)
