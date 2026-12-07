# 构建与多引擎编译指南（BUILD.md）

`gonidbg` 采用严格的**纯 Go 核心层 + 可选外部 CPU 引擎层**双层解耦架构：

- **纯 Go 核心层**（`emulator`、`dvm`、`internal/arm64`、`internal/loader`、`internal/kernel`、`internal/memory`、`internal/vfs`）：**零外部 Go 模块依赖、零 cgo 依赖**。内置经过 Unicorn 百万级指令差分校准的 `interp` 引擎（支持 ARMv8-A、AdvSIMD/NEON、AES/PMULL/SHA1/SHA256 硬件加密指令、内置反汇编器及 ~0.62 µs 脏页快照回滚）。
- **外部 cgo 引擎层**（`internal/emu` 下的薄 shim）：通过 Go 构建标签（Build Tags）在编译期按需选配 `unicorn` 和/或 `dynarmic`，运行期通过 `Config.Engine`、CLI `-engine` 或环境变量 `GONIDBG_ENGINE` 自由切换。

| 引擎名称 | 构建标签 | 链接方式 | 特性与适用场景 | 许可证 |
|---|---|---|---|---|
| **`interp`** | 无（始终内置） | **纯 Go 零依赖** | ~3.5 ms 极速冷启动、~0.62 µs 脏页快照恢复、全量 Hook/追踪/调试支持，跨平台随处可编译 | Apache-2.0 |
| **`unicorn`** | `-tags unicorn` | 运行时动态加载 `libunicorn` | 经典 QEMU TCG 引擎，用于交叉验证与逐指令差分校准（`TestDiffUnicorn`） | GPLv2 |
| **`dynarmic`** | `-tags dynarmic` | **静态链接**（C++20 JIT） | 极致热路径算力（百万级指令混淆循环比解释器快 ~4.5x），适合重算力常驻签名节点 | 0BSD |

---

## 1. 纯 Go 构建与测试（推荐默认方式，无需任何 C/C++ 工具链）

只要安装了 **Go 1.24+**，在 Windows / Linux / macOS 任意架构上均可直接编译运行：

```bash
# 编译全部包与命令行工具
CGO_ENABLED=0 go build ./...

# 静态检查与全量端到端测试（覆盖 ELF 链接、bionic 系统调用、完整 JNI、调试器、并发实例池）
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test ./...

# 运行 CLI 示例与性能基准
CGO_ENABLED=0 go run ./cmd/gonidbg examples/native/native.so add 2 3
CGO_ENABLED=0 go run ./cmd/gonidbg -info examples/native/native.so
CGO_ENABLED=0 go run ./cmd/gonidbg -bench 10000 examples/native/native.so add 2 3
CGO_ENABLED=0 go test -bench=. -benchmem ./emulator ./internal/arm64
```

---

## 2. 接入 Unicorn 引擎（`-tags unicorn`）

Unicorn 后端在编译期**仅需头文件**，运行期通过 `LoadLibrary` / `dlopen` 动态加载 `unicorn.dll` / `libunicorn.so.2`（将 GPLv2 严格隔离在动态库边界内）。

### 2.1 准备头文件与动态库

- **Linux (Ubuntu / Debian)**：
  ```bash
  sudo apt-get update && sudo apt-get install -y libunicorn-dev
  CGO_ENABLED=1 go test -tags unicorn ./...
  ```
- **Windows（使用 `zig cc` 免装 MSVC / MinGW）**：
  1. 安装 [Zig](https://ziglang.org/download/)（0.14+ / 0.15+）并加入 `PATH`。
  2. 获取 Unicorn 预编译包（`pip install unicorn`），将 `site-packages/unicorn/include` 与 `unicorn.dll` 放入纯 ASCII 路径（默认 `C:/ucvendor/include` 与 `C:/ucvendor/unicorn.dll`；`build.ps1` 可自动完成此步骤）：
     ```powershell
     # PowerShell 一键导入 cgo 环境变量
     . .\env.ps1 unicorn
     go test -v -tags unicorn ./emulator
     go build -tags unicorn -o bin\gonidbg.exe .\cmd\gonidbg
     ```
  > **为什么关闭 UBSan**：`zig cc` 默认启用 `-fsanitize=undefined`，cgo 编译需附带 `-fno-sanitize=undefined -fno-stack-protector`（已内置于 `env.ps1` / `build.ps1` / `build.sh`）。

### 2.2 Windows VEH 与 Go 运行时异常冲突的架构级解法（`uc_shim.c`）

在 Windows 上，`unicorn.dll` 使用 `VirtualAlloc(MEM_RESERVE)` 配合 **VEH（向量化异常处理）** 惰性提交 Guest 内存页；而 Go 运行时在自己管理的线程上会抢先拦截 `EXCEPTION_ACCESS_VIOLATION` 并直接触发 panic。

`internal/emu/uc_shim.c` 通过**专属原生 C 线程 + 无锁/事件命令泵**彻底解决了这一冲突：
- 每个 Unicorn 实例由 `CreateThread` 创建的原生 C 线程独占持有，所有 `uc_*` 调用均在该线程上 C→C 直接执行，其缺页异常 PC 位于 Go 栈之外，Go 运行时自动放行给 Unicorn VEH 完成惰性页提交。
- 代码/中断/内存 Hook 回调本身已运行在该引擎线程上，`uc_shim.c` 自动识别当前线程身份并走直调快路径，支持在回调内部重入读写寄存器、内存甚至现场 `MemMap` 而不发生死锁。
- Linux 下无此冲突（Go `sigfwdgo` 原生转发 `SIGSEGV`），编译期自动退化为零开销 C 直调。

### 2.3 运行纯 Go 解释器 vs Unicorn 差分校准测试

```bash
# 默认抽样 20,000 条随机指令；可通过 GONIDBG_DIFF_N 扩大至百万级深度回归：
go test -tags unicorn -run TestDiffUnicorn ./internal/emu
GONIDBG_DIFF_N=1000000 GONIDBG_DIFF_SEED=7 go test -tags unicorn -timeout 2h -run TestDiffUnicorn ./internal/emu
```

---

## 3. 接入 dynarmic C++20 JIT 引擎（`-tags dynarmic`，静态链接）

`dynarmic`（0BSD 宽松许可）是高性能 ARM64 JIT 引擎。`gonidbg` 通过 [`internal/emu/dyn_shim.cpp`](internal/emu/dyn_shim.cpp) 将其 C++20 接口封装为纯 C ABI，并提供宿主虚拟页表直访指针（JIT 代码直接读写宿主内存，仅在 `SVC` 时回到 Go）。

### 3.1 一键构建 `dynarmic` 静态库（`build-dynarmic.sh`）

仓库内置自动化构建脚本 `build-dynarmic.sh`（自动拉取源码与 Boost 头文件、应用 Clang 20 / `libc++` 兼容补丁，并用 `zig` 编译产出 `libdynarmic.a`、`libmcl.a`、`libfmt.a`、`libZydis.a`、`libZycore.a`）：

```bash
# Windows (Git Bash) 或 Linux：默认输出至 C:/dynvendor（可通过 DYN_VENDOR 自定义）
./build-dynarmic.sh
```

### 3.2 编译带 `dynarmic` 的二进制或双引擎合一二进制

- **Windows (PowerShell)**：
  ```powershell
  # 仅编入 interp + dynarmic（无任何外部 DLL 依赖！）
  . .\env.ps1 dynarmic
  go test -v -tags dynarmic ./emulator
  go build -tags dynarmic -o bin\gonidbg.exe .\cmd\gonidbg

  # 同时编入 interp + unicorn + dynarmic 三大引擎，运行期通过 -engine 任意切换
  . .\env.ps1 both
  go build -tags "unicorn dynarmic" -o bin\gonidbg.exe .\cmd\gonidbg
  .\bin\gonidbg.exe -engine interp   examples\native\native.so fib 20
  .\bin\gonidbg.exe -engine unicorn  examples\native\native.so fib 20
  .\bin\gonidbg.exe -engine dynarmic examples\native\native.so fib 20
  ```

- **Linux 全静态单文件发布包（`musl` + `dynarmic` + `interp`）**：
  构建出不依赖宿主机 `glibc`、无需携带任何 `.so`、可在任意 x86-64 Linux 容器（包括 `scratch` / `alpine`）直接运行的单文件二进制（与 `.github/workflows/release.yml` 完全一致）：
  ```bash
  ZIG_TARGET=x86_64-linux-musl DYN_VENDOR=$HOME/dynvendor-musl ./build-dynarmic.sh
  PORTABLE=1 DYN_VENDOR=$HOME/dynvendor-musl ./build.sh
  # 产物：./bin/gonidbg（ldd 显示 statically linked）
  ```
