# sshd_mesh

基于 [russh](https://github.com/warp-tech/russh) 0.65 的轻量 SSH/SFTP/SCP 服务器，在 `embed-easytier` 分支中源码级内嵌了 [EasyTier](https://github.com/EasyTier/EasyTier) `v2.6.4` 跨 NAT 组网能力。可在 Windows、Linux、macOS、Android和越狱 iOS 上以单文件形式运行。

---

## 快速开始

### 1. 纯 SSH 服务（不启用 EasyTier）

```sh
./sshd_mesh --port 2222 --user admin --password yourpassword
```

默认双栈监听 `0.0.0.0:2222` 和 `[::]:2222`；不指定 `--config` 且旁边没有 `server.conf` 时，使用内置默认账号 `admin` / `admpass`（仅限测试）。

### 2. 启用内置 EasyTier 跨 NAT 接入（默认无 TUN 模式）

```sh
./sshd_mesh \
  --port 2222 --user admin --password yourpassword \
  --et-network mynet --et-secret mysecret \
  --et-ip 10.144.144.1/24 \
  --et-peer tcp://public.easytier.top:11010
```

* 启用 EasyTier 后默认以 **`no-tun`（纯用户态）** 运行，**不需要管理员/root 权限**。
* SSHD 仍保持默认双栈监听 **`0.0.0.0`** 和 **`::`**（同时覆盖本地回环 `127.0.0.1` 与局域网访问）；若希望仅允许通过 EasyTier 虚拟网连入，可手动加 `--host 127.0.0.1`。
* 远端节点（安装官方 EasyTier 或同网客户端）直接连接虚拟 IP：

```sh
ssh admin@10.144.144.1 -p 2222
```

---

## 引入 EasyTier 的工程取舍

为了保留“单文件投放、免特权运行、低构建门槛”的定位，内嵌 EasyTier 时做了如下明确取舍：

| 取舍项 | 实际选择与实现 | 带来的收益 | 付出的代价 / 边界限制 |
| :--- | :--- | :--- | :--- |
| **按平台保留特性** | **Linux / macOS**：EasyTier 默认特性（含 `tun`、`faketcp`、`kcp`、`magic-dns`、`zstd`）。<br>**Windows**：`wireguard`/`websocket`/`smoltcp`/`socks5`/`quic`/`zstd`。<br>**Android / iOS**：上述六项加 `tun`、`magic-dns`（`cfg(mobile)` 需要这些类型才能编过；运行时仍强制 `no_tun`）。不含 `faketcp`/`kcp` | Linux/macOS 可用 `--et-tun`。Windows 与移动端保持单文件、免驱动 | Windows、Android、iOS 拒绝 `--et-tun` / `no-tun = false` |
| **Windows 去除外部 DLL/驱动** | 仅 Windows 裁剪 `faketcp`/`tun`，并通过 [`vendor/pnet_datalink`](vendor/pnet_datalink) 移除 `Packet.lib` 链接（网卡枚举仍走系统原生 `iphlpapi.dll`） | `sshd_mesh.exe` **零外部依赖**（不依赖 `Packet.dll`、`wintun.dll`、`WinDivert64.sys`），避免驱动权限和杀软误报 | Windows 不支持 `faketcp://` 伪装隧道及底层二层抓包能力 |
| **Feature 与防腐层隔离** | `Cargo.toml` 使用 `embed-easytier` 可选 feature（本分支默认开启）；[`src/mesh/`](src/mesh/mod.rs) 隔离 `easytier` API | `--no-default-features` 可随时还原精简纯 SSHD；上游 API 变动只需改 [`easytier_adapter.rs`](src/mesh/easytier_adapter.rs) | 内嵌后二进制体积增大（Windows release 约 23MB）；静态链接需注意 EasyTier 核心的 **LGPL-3.0** 协议合规 |

> **为什么 Windows / Android / iOS 仅支持 `no-tun = true`？**
> * **Windows**：为保证单文件运行、不额外携带 `wintun.dll`，编译期未启用 `tun` 特性。
> * **Android / iOS**：EasyTier 移动端走 `cfg(mobile)` 分支，不会自行创建虚拟网卡，必须由外部 App（Android `VpnService` / iOS `NetworkExtension`）先建卡并传入 `tun_fd`；本程序是独立命令行二进制，即使设备已 Root 也没有外壳传入 `tun_fd`，因此统一仅支持 `no-tun = true`。

---

## 命令行与配置文件

### 命令行参数

```text
sshd_mesh [--host HOST] [--port 2222] [--user admin] [--password admpass] [--host-key PATH] [--config PATH]
              [--et-config PATH] [--et-network NAME] [--et-secret SECRET] [--et-ip IP] [--et-dhcp] [--et-hostname NAME] [--et-peer URI]... [--et-tun]
```

#### SSH 基础参数

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--host` | `0.0.0.0` 和 `::`（双栈） | 监听地址；配置文件设置 `host` 时以文件为准（需要仅限回环可设为 `127.0.0.1`） |
| `--port` | `2222` | 监听端口；配置文件设置 `port` 时以文件为准 |
| `--user` / `--password` | `admin` / `admpass` | 仅在未加载配置文件时生效 |
| `--host-key` | 可执行文件旁的 `host_key` | Ed25519 主机私钥路径 |
| `--config` | 可执行文件旁的 `server.conf`（存在时自动加载） | 显式指定配置文件；加载后登录方式完全由文件控制 |
| `-h` / `--help` | - | 打印帮助并退出 |

#### EasyTier 组网参数

| 参数 | 说明 |
| :--- | :--- |
| `--et-config PATH` | 透传原生 EasyTier TOML 配置文件（支持其全部高级参数，无需在本程序逐一映射） |
| `--et-network NAME` | 虚拟网络名称（启用组网时必须与 `--et-config` 二选一或同时提供） |
| `--et-secret SECRET` | 虚拟网络密钥 |
| `--et-ip IP` | 本机虚拟 IPv4（如 `10.144.144.1/24`）；非法 IP 会直接报错拒绝启动 |
| `--et-dhcp` | 启用虚拟 IP 自动分配（不可单独使用，需配合 `--et-network` 或 `--et-config`） |
| `--et-hostname NAME` | 节点在虚拟网络中的主机名 |
| `--et-peer URI` | 引导/中继节点地址（如 `tcp://public.easytier.top:11010`），可重复多次传入 |
| `--et-tun` | 启用 TUN 模式。仅 Linux/macOS 会打开网卡；Windows、Android、iOS 传入会报错拒绝启动 |

* 参数缺值、重复、未知参数或非法配置均会直接退出（退出码 2）。日志级别通过环境变量 `RUST_LOG` 控制，默认为 `info,easytier=warn,quinn=warn,tracing=warn`（SSHD 与关键 `[mesh]` 事件保持 `info`，过滤 EasyTier 内部刷屏日志；需要排障时可设为 `RUST_LOG=info`）。

### 配置文件（`server.conf`）

参考示例见 [`examples/server.conf`](examples/server.conf)。`host`、`port`、`host-key` 写在所有节之前，后续可按需启用 `[public_keys]`、`[certificates]`、`[passwords]` 和 `[easytier]`：

```ini
# host = "127.0.0.1"
port = 2222
host-key = "host_key"

[passwords]
alice = "secret"

[public_keys]
# ssh-ed25519 AAAA... comment

[certificates]
# ssh-ed25519 AAAA... comment

[easytier]
enabled = true                 # 设为 false 可彻底关闭组网（即使前面写了其他字段）
# config = "easytier.toml"     # 相对路径按 server.conf 所在目录解析
network = "mynet"
secret = "mysecret"
ip = "10.144.144.1/24"
# dhcp = true
# hostname = "my-sshd"
peer = "tcp://public.easytier.top:11010"
# no-tun = true                # Windows/Android/iOS 仅支持 true；Linux/macOS 可设为 false 开启 TUN（需 root/CAP_NET_ADMIN）
```

#### 认证、密钥与 Shell 规则

* **登录认证**：加载配置文件后必须至少包含一种有效登录方式（忽略 CLI `--user`/`--password`）。`[public_keys]` 中的公钥可用任意用户名登录；`[certificates]` 存放 CA 公钥，要求用户证书未过期、principal 匹配登录名、无 critical options，且交互式 shell 需要空值的 `permit-pty` extension。
* **主机密钥**：按 `--host-key` $\rightarrow$ 配置文件 `host-key` $\rightarrow$ 可执行文件旁 `host_key` 顺序查找或创建；都不可用时退回临时内存密钥并打印警告。
* **Shell 与工作目录**：交互式会话使用真实 PTY（Unix 优先查找 `zsh`/`bash`/`sh`，Windows 使用 `cmd.exe`）；工作目录按 `USERPROFILE`（仅 Windows）$\rightarrow$ `HOME` $\rightarrow$ 根目录回退。

---

## 编译指南

### 0. 编译前准备（额外构建依赖）

引入 EasyTier 后，构建机除了 Rust 工具链外，还需要以下工具（如果只需要纯 SSHD、不需要内置 EasyTier，可跳过这一步，直接使用 `cargo build --release --no-default-features`）：

| 工具 | 适用场景 | 作用 |
| :--- | :--- | :--- |
| **`protoc`** | **所有平台**（含交叉编译 Android / iOS） | 生成 `easytier-proto` 与 `prost-wkt-types` 的 Protobuf 代码 |
| **`CMake`** | **所有平台** | 编译部分原生 C/加密辅助依赖 |
| **`7z`（7-Zip）** | **构建 Windows 目标** | `easytier` 的 `thunk-rs` 构建脚本解压库文件 |
| **`libclang`（LLVM）** | **构建 Linux / macOS 目标** | `kcp-sys` 的 `bindgen` 生成 C 绑定 |

#### 各系统安装与配置方法

* **Windows（PowerShell）**

  ```powershell
  # 1. 安装依赖（也可手动下载压缩包后把 bin 目录加入 PATH）
  winget install Google.Protobuf
  winget install Kitware.CMake
  winget install 7zip.7zip

  # 2. 若未全局加入 PATH，可在当前终端临时指定：
  $env:PROTOC = "C:\path\to\protoc.exe"
  $env:PATH = "C:\Program Files\7-Zip;C:\Program Files\CMake\bin;$env:PATH"

  # 3. 验证环境（都能正常输出版本号即可）
  protoc --version
  cmake --version
  7z i | Select-Object -First 3
  ```

  *(注意：在 Windows 上用 `cargo ndk` 交叉编译 Android 时，虽然目标不是 Windows，宿主机同样需要 **`protoc`** 和 **`CMake`**。)*

* **Linux（Debian / Ubuntu）**

  ```sh
  sudo apt update
  sudo apt install -y build-essential pkg-config protobuf-compiler cmake libclang-dev
  # 验证
  protoc --version && cmake --version
  ```

  如果 `libclang.so` 不在系统默认库路径，可显式指定 `export LIBCLANG_PATH=/usr/lib/llvm-<版本>/lib`。

* **macOS**

  ```sh
  brew install protobuf cmake llvm
  # 若系统找不到 Homebrew 安装的 libclang，可设置：
  export LIBCLANG_PATH="$(brew --prefix llvm)/lib"
  # 验证
  protoc --version && cmake --version
  ```

### 桌面平台（Windows / Linux / macOS）

```sh
cargo build --release
```

产物为 `target/release/sshd_mesh`（Windows 为 `sshd_mesh.exe`）。

### Android（`cargo-ndk`）

需要 [cargo-ndk](https://github.com/bbqsrc/cargo-ndk) 与 `ANDROID_NDK_HOME`（建议 NDK r26，与 EasyTier 一致）。`-P 24`：`openpty()` 从 API 23 起就有，EasyTier 的 `getifaddrs()` 从 API 24 起才有。

```sh
cargo install cargo-ndk
rustup target add armv7-linux-androideabi aarch64-linux-android
cargo ndk -P 24 -t armeabi-v7a build --release
cargo ndk -P 24 -t arm64-v8a build --release
```

非 root 部署运行示例：

```sh
adb push target/aarch64-linux-android/release/sshd_mesh /data/local/tmp/
adb shell
cd /data/local/tmp && chmod +x sshd_mesh
./sshd_mesh --port 2222 --user admin --password yourpassword --host-key /data/local/tmp/host_key
```

### 越狱 iOS

目标为 `aarch64-apple-ios` 真机（需要 macOS 上的 Xcode 和 iPhoneOS SDK，或通过 GitHub Actions **Build iOS arm64 binary** 下载 `sshd_mesh-ios-arm64`）：

```sh
sudo xcode-select --switch /Applications/Xcode.app/Contents/Developer
rustup target add aarch64-apple-ios
export SDKROOT="$(xcrun --sdk iphoneos --show-sdk-path)"
export IPHONEOS_DEPLOYMENT_TARGET=14.0
cargo build --release --target aarch64-apple-ios
```

Dopamine rootless（已在 iOS 15.8.5 上试过）要求带 `com.apple.private.security.no-container` 的 adhoc 签名。未签名、裸 `ldid -S` 或只加 trustcache 都不能运行。不需要 Apple 开发者证书，但每次换二进制都要重新签名。其他越狱的 AMFI 行为可能不同。

授权文件示例 `/var/jb/var/mobile/sshd.entitlements`：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
    <key>com.apple.private.security.no-container</key><true/>
</dict></plist>
```

`ldid` 可用 Procursus 安装。签名命令：

```sh
ldid -S/var/jb/var/mobile/sshd.entitlements /var/jb/var/mobile/sshd_mesh
```

普通 `mobile` 用户使用 1024 以上端口，并把 `--host-key` 放在可写持久化目录。系统 OpenSSH 可能会占用 2222，默认端口这时绑定失败。

---

## 客户端与测试

### 客户端连接

```sh
ssh admin@10.144.144.1 -p 2222
ssh admin@10.144.144.1 -p 2222 "ls -l"
sftp -P 2222 admin@10.144.144.1
scp -P 2222 ./local.txt admin@10.144.144.1:/tmp/remote.txt
scp -O -r -P 2222 ./mydir admin@10.144.144.1:/tmp/
```

### 运行测试

```sh
cargo test
```

测试覆盖配置解析、EasyTier 参数与边界校验、口令/公钥/证书认证、交互式 shell、远程命令、SFTP 与经典 SCP。

### 安全提醒

* 配置文件中的密码为明文存储，主机密钥文件包含私钥，请注意文件权限。
* 不启用 EasyTier 时默认监听 `0.0.0.0` / `::`，请勿将测试默认账号 `admin`/`admpass` 暴露在不可信网络中。
