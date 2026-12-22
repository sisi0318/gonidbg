**简体中文** | [English](README.en.md)

# gonidbg

[![CI](https://github.com/sisi0318/gonidbg/actions/workflows/ci.yml/badge.svg)](https://github.com/sisi0318/gonidbg/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/sisi0318/gonidbg.svg)](https://pkg.go.dev/github.com/sisi0318/gonidbg)
[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B%20(zero%20deps)-00ADD8.svg)](go.mod)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**gonidbg** 是面向生产级逆向分析与高并发签名/算法服务的 **纯 Go Android AArch64 Native（`.so`）模拟框架**——受 [unidbg](https://github.com/zhkl0228/unidbg) 启发而从零构建，**无需 JVM、无需真机、零第三方 Go 模块依赖**。

`CGO_ENABLED=0 go build` 即可直接产出单个零依赖二进制：内置经过百万级指令差分校准的纯 Go AArch64 解释器（含 ARMv8 硬件加密扩展与反汇编器）、真实 AOSP `bionic`（`libc`/`libm`/`libdl` 及自动 `DT_NEEDED` 依赖链）、65+ 个 Linux 系统调用、完整 ~232 槽位 `JNIEnv`/`JavaVM`、**0.6 微秒级脏页快照回滚（`Snapshot`/`Restore`）** 与开箱即用的并发实例池（`emulator.Pool`）；同时支持可选接入 [Unicorn2](https://www.unicorn-engine.org/) 或全静态链接的 [dynarmic](https://github.com/lioncash/dynarmic) C++20 JIT 引擎。

```go
package main

import (
	"fmt"
	"github.com/sisi0318/gonidbg/emulator"
)

func main() {
	e, err := emulator.New(emulator.Config{SOPath: "examples/native/native.so"})
	if err != nil {
		panic(err)
	}
	defer e.Close()

	sum, _ := e.CallSymbol("add", 2, 3) // -> 5（真实 AArch64 机器码执行）
	fmt.Println("sum =", int32(sum))
}
```

---

## 目录

- [核心优势：为什么选择 gonidbg](#核心优势为什么选择-gonidbg)
- [架构设计与虚拟地址布局](#架构设计与虚拟地址布局)
- [完整特性矩阵](#完整特性矩阵)
- [快速开始与 CLI 工具集](#快速开始与-cli-工具集)
- [Go 库实战指南](#go-库实战指南)
  - [1. 调用导出函数、非导出偏移与 JNI 方法](#1-调用导出函数非导出偏移与-jni-方法)
  - [2. Java 侧建模（JNI 回调与 DEX / APK 元数据加载）](#2-java-侧建模jni-回调与-dex--apk-元数据加载)
  - [3. 微秒级脏页快照与高并发实例池（Pool）](#3-微秒级脏页快照与高并发实例池pool)
  - [4. 函数替换、内联 Hook、VFS 文件与系统属性](#4-函数替换内联-hookvfs-文件与系统属性)
  - [5. 内置反汇编、Tenet 级指令流追踪与交互式调试器](#5-内置反汇编tenet-级指令流追踪与交互式调试器)
- [CPU 引擎对比与实测性能](#cpu-引擎对比与实测性能)
- [unidbg → gonidbg API 速查对照表](#unidbg--gonidbg-api-速查对照表)
- [目录结构](#目录结构)
- [构建与测试](#构建与测试)
- [致谢、许可证与免责声明](#致谢许可证与免责声明)

---

## 核心优势：为什么选择 gonidbg

| 维度 | 传统 Java `unidbg` | `gonidbg` |
|---|---|---|
| **运行时与部署** | 依赖完整 JDK/JVM + 数十个 Maven JAR | **单文件原生二进制**（`go.mod` 零外部依赖），内存占用仅数 MB |
| **冷启动速度** | ~1,000 – 3,000 ms（JVM 类加载 + JIT 预热） | **~3.5 ms**（`interp` 引擎加载 bionic + 目标 `.so` 完整初始化） |
| **状态重置 / 池化防漂移** | 手写内存拷贝或重建实例（毫秒～百毫秒级） | **脏页追踪 `Snapshot`/`Restore`：`interp` 仅 ~0.62 µs、`dynarmic` 原生 C++ 仅 ~65 µs**，自带并发安全 `emulator.Pool` |
| **工具链门槛** | 跨平台 JNI 动态库管理繁琐 | **`CGO_ENABLED=0` 随处编译运行**；需极致算力可一键静态链入 `dynarmic` JIT |
| **指令追踪性能** | 每次指令 Hook 跨越 JNI 边界，速度较慢 | `interp` 逐指令 Hook 为纯 Go 函数直调，无 FFI 开销，内置 AArch64 反汇编输出 |
| **确定性重放** | 时间戳与随机数需逐处手动打补丁 | `Config.Epoch` + `Config.RandSeed`（ChaCha8 流）一键锁定时间与熵源 |

---

## 架构设计与虚拟地址布局

```mermaid
flowchart TD
    App["Go 业务代码 / CLI / HTTP & gRPC 服务"] --> Pool["emulator.Pool / Snapshot & Restore (O(dirty-page) ~0.62 µs)"]
    Pool --> Emu["emulator.Emulator"]

    subgraph Host["Go 宿主运行时层 (零外部模块依赖)"]
        Emu --> Loader["internal/loader<br/>AArch64 ELF · Packed Relocs / RELR<br/>无节头 PT_DYNAMIC 回退 · DT_NEEDED 递归加载"]
        Emu --> JNI["dvm + jni_dispatch<br/>完整 ~232 槽位 JNIEnv / JavaVM<br/>DEX & 多 DEX APK 元数据 · Java_* 自动解析"]
        Emu --> HostFns["hostfns + scheduler<br/>dlopen / dlsym / dladdr / getauxval<br/>协作式 pthread 协程 + 独立 TLS + futex"]
        Emu --> Kernel["internal/kernel + vfs + memory<br/>65+ Linux Syscalls · 文件映射 mmap<br/>动态 /proc/self/maps · 属性与 IOResolver"]
        Emu --> Debug["调试与分析工具链<br/>内置 AArch64 反汇编 · Replace/Unreplace<br/>内联 HookAddr/MemHook · TraceWith · GDB 风格 Debugger"]
    end

    subgraph Engines["可插拔 CPU 后端 (internal/emu.Backend)"]
        Interp["interp (默认内置 · 纯 Go)<br/>三级页表 + 256 项读写 TLB + 页级解码缓存<br/>ARMv8-A + NEON + AES/PMULL/SHA1/SHA256"]
        Unicorn["unicorn (-tags unicorn)<br/>运行时动态加载 libunicorn 2.x<br/>Windows 专属 C 线程 VEH 兼容"]
        Dynarmic["dynarmic (-tags dynarmic)<br/>静态链接 C++20 JIT (0BSD)<br/>直接页表直访宿主内存"]
    end

    Emu --> Engines
```

### Guest 64 位虚拟地址空间布局

各区域严格隔离并与主流逆向分析地址习惯对齐，方便直接对照 IDA / Ghidra 偏移：

| 虚拟地址范围 | 大小 / 增长方向 | 权限 | 用途说明 |
|---|---|---|---|
| `0x12000000` 起 | 向上按模块递增（间隔 1 MiB） | 按 `PT_LOAD` (`r-x`/`r--`/`rw-`) | `libc.so`、`libm.so`、`libdl.so`、`DT_NEEDED` 依赖库与目标 `.so` |
| `0x30000000` 起 | `brk` 向上扩展 | `rw-` | Linux `SYS_brk` 线性堆区（`[heap]`） |
| `0x40000000` 起 | `mmap` 向上分配 | 按调用指定 | Guest `mmap`、宿主 `Malloc`/`WriteScratch`、JNI 跳板表与线程协程栈 |
| `0x60000000` – `0x60100000` | 1 MiB | `rwx` | `SVC #0; RET` 跳板区（未解析外部符号、JNI 槽位、宿主覆盖函数） |
| `0xC0000000` – `0xC0800000` | 8 MiB（惰性零页） | `rw-` | 主线程栈（初始 `SP = 0xC07FFE00`，16 字节对齐，`[stack]`） |
| `0xD0000000` – `0xD0010000` | 64 KiB | `rw-` | 主线程 Bionic TLS（`TPIDR_EL0` 槽位数组 + `pthread_internal_t`） |
| `0xFFFFFF00` | 哨兵地址 | — | 顶层 `CallFunc` 返回地址（`LR` 哨兵），PC 抵达即干净停机 |

---

## 完整特性矩阵

### 1. 纯 Go AArch64 解释器与硬件指令集（`internal/arm64`）
- **通用与浮点/向量架构**：完整 ARMv8-A 64/32 位整数运算、条件标志与位操作、独占监视器（`LDXR`/`STXR`）、IEEE-754 架构级默认 NaN 浮点运算、AdvSIMD/NEON 128 位向量指令（含多结构与单结构 `LD1..LD4` / `LD1R..LD4R` / `ST1..ST4` 及变宽索引乘加 `SMLAL`/`UMLAL`/`SMLSL`/`UMLSL`/`SMULL`/`UMULL`）。
- **ARMv8 硬件加密扩展（Crypto Extensions）**：原生实现 `AESE`、`AESD`、`AESMC`、`AESIMC`、`PMULL`/`PMULL2`（8-bit 与 64-bit `1Q` 无进位多项式乘法）、`SHA1C`/`P`/`M`/`H`/`SU0`/`SU1`、`SHA256H`/`H2`/`SU0`/`SU1`——与 `ID_AA64ISAR0_EL1` 特性寄存器严格一致，满足 BoringSSL / OpenSSL / 自研白盒加密硬件加速路径。
- **零依赖纯 Go 反汇编器**：内置 `arm64.Disasm(raw, pc)` 与 `e.Disasm(addr, count)`，无需 Capstone 即可直接输出人类可读的 AArch64 汇编助记符与符号注解。
- **高性能分页内存模型与空闲间隙复用**：48 位地址空间三级基数页表 + 256 项读写 TLB + 64 项取指 TLB；`opDecode` 预填充与无 Hook 专用快速批处理消除每条指令的分支开销；全零写入自动跳过物理页分配；`mmap`/`munmap` 支持空闲间隙首选复用（Free-Gap Reuse）与子区间 `mprotect` VMA 自动切分，JNI `ReleaseString*`/`Release*ArrayElements` 自动回收临时缓冲区，彻底杜绝长循环调用地址空间泄漏。

### 2. ELF 加载器与动态链接器（`internal/loader` & `hostfns.go`）
- **抗脱节头（Sectionless ELF）加固兼容**：当 `.so` 抹除 Section Header（`e_shnum == 0`）时，自动回退通过 `PT_DYNAMIC` 解析 `DT_INIT_ARRAY`、`DT_RELA`、`DT_REL`、`DT_ANDROID_RELA`（SLEB128 压缩重定位）、`DT_RELR` 与 `DT_JMPREL`。
- **完整 AArch64 重定位支持**：`RELATIVE`、`ABS64`、`ABS32`、`PREL64`、`PREL32`、`GLOB_DAT`、`JUMP_SLOT`、`COPY`、`TLS_TPREL64`。
- **自动递归加载 `DT_NEEDED`**：自动在目标 `.so` 同级目录及内置 `sdk23/lib64`（含 `libc.so`、`libm.so`、`libdl.so`、`liblog.so`、`libz.so`、`libc++.so`、`libstdc++.so`、`libcrypto.so`、`libssl.so`）中解析并按依赖拓扑顺序执行 `DT_INIT` / `init_array`。
- **宿主级 `libdl` 与原生 `liblog`（Logcat）捕获**：完整实现 `dlopen`、`android_dlopen_ext`、`dlsym`（模块句柄、`RTLD_DEFAULT`、`RTLD_NEXT`）、`dladdr`（填充 LP64 `Dl_info`）、`dlerror`；原生拦截 `__android_log_write` / `__android_log_buf_write`（由真实 AArch64 `bionic vsnprintf` 完成 `%d`/`%s`/`%p` 变参格式化后送达 `Config.Logcat` 或 CLI `-logcat`），并新增独立高信噪比的 `Config.Strace`（`-strace`）与 `Config.JNITrace`（`-jnitrace`）。
- **O(log N) 符号反查**：合并 `.dynsym` 与本地 `.symtab` 预排序索引，`NearestSym` 二分查找确定性定位 `module!symbol+0xNN`。

### 3. Linux 内核系统调用、VFS 与协作式多线程（`internal/kernel` & `vfs` & `scheduler.go`）
- **65+ AArch64 Linux Syscalls**：匿名与**文件映射 `mmap`**、`munmap`、`mprotect`、`mremap`、`brk`、`openat`（支持目录 `dirfd` 相对路径）、`read`/`write`/`pread64`/`pwrite64`/`readv`/`writev`、`lseek`、`ftruncate`、`dup`/`dup3`/`fcntl`、`pipe2`、`eventfd2`、`epoll_*`、`ppoll`、`fstat`/`newfstatat`/`statx`/`statfs`/`fstatfs`、`faccessat`、`readlinkat`（含 `/proc/self/fd/<N>` 反查）、`getdents64`（真实虚拟目录枚举）、`unlinkat`/`renameat2`、`uname`、`sysinfo`、`prctl`、`prlimit64`、`clock_gettime`/`gettimeofday`、`getrandom`、`ptrace`（反调试安全返回 `-EPERM`）等。
- **高仿真 Android VFS**：实时动态生成 `/proc/self/maps`（反映所有已加载模块段、堆、栈、TLS 与匿名映射）、`/proc/self/{cmdline,comm,stat,status,auxv}`、`/proc/<pid>/*`、`/proc/{cpuinfo,meminfo,stat,version}`、`/system/build.prop`、`/dev/{null,zero,urandom,random,__properties__}`；支持 `e.AddFile` 内存文件注入与 `Config.FileResolver`（对标 `IOResolver`）。
- **协作式 `pthread` 协程调度器**：`pthread_create` 创建拥有独立 1 MiB 栈、独立 16 KiB Bionic TLS（`TPIDR_EL0` + `pthread_internal_t`）、独立 `tid`（`SYS_gettid`）与独立 `CPUContext` 的协程；通过 `RunThreads()` 在 `futex`（含 `FUTEX_WAIT`/`WAKE`/`WAIT_BITSET`/`WAKE_BITSET`/`WAKE_OP` 与 `*uaddr != val -> -EAGAIN` 防丢唤醒校验）、`nanosleep`、`sched_yield`、系统调用与指令数时间片（`interp` / `dynarmic`）处自动抢占切换。主线程阻塞在 `pthread_join`、互斥锁、条件变量、信号量或 `sleep` 上时，其他线程会就地运行，无需手动调用 `RunThreads()`；睡眠与超时按虚拟时间排序，宿主不会真的等待；真正的死锁会以错误返回，而不是挂起。

### 4. 完整 ~232 槽位 JNI / DVM 与 DEX/APK 解析（`dvm` & `jni_dispatch.go`）
- **全类型方法与字段分派**：覆盖全部 10 种返回类型（`Object`/`Boolean`/`Byte`/`Char`/`Short`/`Int`/`Long`/`Float`/`Double`/`Void`）的实例、静态及 `CallNonvirtual*` 方法（`Direct` / `V` / `A` 三种变参形态，其中 `float`/`double` 严格遵循 AAPCS64 通过 `S0`/`D0` 浮点寄存器传参返回），以及全部实例/静态字段读写（Guest 写入值自动驻留并随 `Snapshot`/`Restore` 回滚）。
- **全系列原始类型数组与 NIO DirectBuffer**：完整实现 `Boolean`/`Byte`/`Char`/`Short`/`Int`/`Long`/`Float`/`Double` 八大原始数组的 `New*Array`、`Get/Release*ArrayElements`（支持 `mode=0`、`JNI_COMMIT`、`JNI_ABORT` 写回语义）、`Get/Set*ArrayRegion`、`Get/ReleasePrimitiveArrayCritical`，以及 `NewDirectByteBuffer` / `GetDirectBufferAddress` / `GetDirectBufferCapacity` 和反射互转槽位。
- **DEX 与多 DEX APK 元数据直读**：`Config.DexPath` / `e.LoadDex` 同时支持单个 `classes.dex` 或直接传入 `.apk`/`.zip`（自动遍历全部 `classes*.dex`），解析真实类继承链、**实现接口列表（`Interfaces`）**、方法描述符与 `ACC_STATIC` 标志，使 `FindClass`、`IsInstanceOf`、`IsAssignableFrom` 与方法/字段查找零桩代码运行。
- **双向 JNI 调用与 `>8` 参数自动压栈**：`CallNativeStatic` / `CallNativeInstance` 同时支持 `RegisterNatives` 动态注册函数与标准 `Java_<pkg>_<cls>_<method>`（短名及 `__<sig>` 重载长名）导出符号自动匹配；`CallFunc` 原生支持任意数量参数（前 8 个走 `X0..X7`，超出部分按 AAPCS64 16 字节对齐自动压栈并在返回后恢复 `SP`）。

---

## 快速开始与 CLI 工具集

### 前置条件
- **仅需 Go 1.24+**（无需安装任何 C/C++ 编译器、Python、JDK 或动态库）。

### 命令行一键运行（`cmd/gonidbg`）

```bash
# 1. 直接调用导出函数（纯 Go interp 引擎，零配置）
go run ./cmd/gonidbg examples/native/native.so add 2 3
# engine=interp  loaded=examples/native/native.so  (boot 3.6ms)
# add([2 3]) = 5  (0x5)

# 2. 探测 .so 模块布局、JNI_OnLoad 中通过 RegisterNatives 注册的方法偏移与未解析导入桩
go run ./cmd/gonidbg -info examples/native/native.so

# 3. 类型化参数调用：支持 str:<字符串>、hex:<十六进制字节>、buf:<输出缓冲区大小>、jnienv、javavm
go run ./cmd/gonidbg examples/native/native.so slen "str:hello, gonidbg"
go run ./cmd/gonidbg examples/native/native.so sum_into buf:4 20 22
go run ./cmd/gonidbg examples/native/native.so jni_probe jnienv

# 4. 按模块偏移调用未导出函数（支持 +0x偏移 或 模块名+0x偏移）并反汇编入口前 8 条指令
go run ./cmd/gonidbg -disasm 8 examples/native/native.so +0x105dc 10

# 5. 导出带 AArch64 汇编助记符与寄存器增量的 Tenet 风格指令追踪日志
go run ./cmd/gonidbg -trace fib.trace -trace-disasm examples/native/native.so fib 8

# 6. 启动交互式控制台调试器并在目标入口自动下断
go run ./cmd/gonidbg -debug examples/native/native.so add 2 3

# 7. 压测冷启动耗时与脏页 Snapshot/Restore 热调用吞吐量
go run ./cmd/gonidbg -bench 10000 examples/native/native.so add 2 3

# 8. 开启独立高信噪比诊断：系统调用追踪 (-strace)、JNI 签名与返回值追踪 (-jnitrace)、原生 Logcat 捕获 (-logcat)
go run ./cmd/gonidbg -strace -jnitrace examples/native/native.so jni_probe jnienv
go run ./cmd/gonidbg -logcat assets/android/sdk23/lib64/liblog.so __android_log_print 4 "str:MyTag" "str:val=%d" 42
```

### 静态分析辅助工具（`elfscan` & `loadplan`）

在编写模拟脚本前，可先静态扫描目标 `.so` 的导入面、重定位复杂度与节头状态（支持无节头加固 ELF）：

```bash
go run ./cmd/elfscan -exports examples/native/native.so   # 分类列出导入符号、弱符号、JNI/init 导出与段信息
go run ./cmd/loadplan examples/native/native.so           # 打印 PT_LOAD 段映射计划与重定位类型直方图
```

---

## Go 库实战指南

### 1. 调用导出函数、非导出偏移与 JNI 方法

```go
e, err := emulator.New(emulator.Config{
	SOPath:      "libtarget.so", // 自动定位 assets/（找不到时解包二进制内嵌的副本），按依赖顺序运行 DT_NEEDED + init_array + JNI_OnLoad
	DexPath:     "app.apk",      // 可选：直接加载 APK (classes*.dex) 或单文件 classes.dex
	ProcessName: "com.example.app",
})
if err != nil {
	log.Fatal(err)
}
defer e.Close()

// 1) 按导出符号调用（支持超过 8 个参数，超出 X0..X7 部分自动按 AAPCS64 压栈）
ret, err := e.CallSymbol("compute_hash", ptr, uint64(len(data)), 1, 2, 3, 4, 5, 6, 7, 8)

// 2) 按模块偏移调用 IDA/Ghidra 逆向定位的未导出函数（nil 代表主模块）
ret, err = e.CallOffset(nil, 0x24A80, e.JNIEnv(), arg1)

// 3) 查看所有在 JNI_OnLoad 中通过 RegisterNatives 注册的方法及所属模块偏移
for _, nm := range e.RegisteredNatives() {
	fmt.Printf("%s.%s%s -> %s+0x%x\n", nm.Class, nm.Name, nm.Sig, nm.Module, nm.Offset)
}

// 4) 按 Java 签名反向调用 JNI 方法（自动匹配 RegisterNatives 或 Java_com_... 导出符号）
h, err := e.CallNativeStatic(
	"com/example/Security",
	"sign",
	"(Ljava/lang/String;[B)[B",
	emulator.ArgString("/api/v1/feed"),
	emulator.ArgBytes([]byte("request-body")),
)
if err == nil {
	signBytes := e.NativeObject(h).Value.([]byte)
	fmt.Printf("signature = %x\n", signBytes)
}

// native 方法抛出的 Java 异常会作为错误返回
var jx *emulator.JavaException
if errors.As(err, &jx) {
	fmt.Println("native threw", jx.Class, jx.Message)
}
```

`float` / `double` 参数用 `ArgFloat` / `ArgDouble` 传入，这两种返回值以原始位模式给出（`math.Float32frombits` / `math.Float64frombits`）。调用期间产生的局部引用在返回时释放，返回值句柄归调用方所有：长期复用同一个实例又不做 `Restore` 时，用 `e.VM().Release(dvm.Ref(h))` 归还。

### 2. Java 侧建模（JNI 回调与 DEX / APK 元数据加载）

嵌入 `dvm.AbstractJni`，仅需按 `"类名->方法名(签名)"` 重写目标 `.so` 实际回调的方法：

```go
type AppJni struct {
	dvm.AbstractJni
}

func (AppJni) CallStaticObjectMethodV(vm *dvm.VM, cls *dvm.Class, sig string, va *dvm.VaList) *dvm.Object {
	switch sig {
	case "com/example/App->getDeviceId()Ljava/lang/String;":
		return &dvm.Object{Class: vm.ResolveClass("java/lang/String"), Value: "device-001"}
	case "com/example/App->encrypt([B)[B":
		in := va.GetByteArrayArg(0)
		return &dvm.Object{Class: vm.ResolveClass("[B"), Value: append([]byte("enc:"), in...)}
	}
	return nil
}

func (AppJni) CallStaticDoubleMethodV(vm *dvm.VM, cls *dvm.Class, sig string, va *dvm.VaList) float64 {
	if sig == "com/example/Sensor->batteryLevel()D" {
		return 0.95 // 自动通过 AArch64 D0 浮点寄存器返回给 native 代码
	}
	return 0
}
```

### 3. 微秒级脏页快照与高并发实例池（`Pool`）

混淆 `.so` 在多次调用间会污染 `.data`/`.bss` 全局变量、堆指针与 JNI 引用表，直接复用会导致签名漂移。使用 `emulator.Pool` 可预热一组实例并在每次请求前通过脏页快照自动无损回滚：

```go
pool, err := emulator.NewPool(8, emulator.Config{
	SOPath:  "libsecurity.so",
	DexPath: "base.apk",
	JNI:     AppJni{},
}, func(e *emulator.Emulator) error {
	// 每个 worker 启动后执行一次预热或后台初始化协程推进，随后自动捕获 Snapshot
	e.SetProperty("ro.build.version.sdk", "23")
	_, err := e.RunThreads()
	return err
})
if err != nil {
	log.Fatal(err)
}
defer pool.Close()

// 在任意多 Goroutine / HTTP Handler 中并发调用，每次请求均运行在 100% 纯净初始状态上：
err = pool.Do(ctx, func(e *emulator.Emulator) error {
	h, err := e.CallNativeStatic("com/example/Security", "sign", "(Ljava/lang/String;)Ljava/lang/String;",
		emulator.ArgString(urlPath))
	if err != nil {
		return err
	}
	fmt.Println("sign:", e.NativeObject(h).Value.(string))
	return nil
})
```

`ctx` 同时约束排队和执行：截止时间到了，正在运行的 guest 调用会被停止并返回 `ctx.Err()`，该 worker 在下次租用前照常回滚。不使用池时可以调用 `e.CallFuncContext(ctx, addr, args...)`，或者设置 `Config.CallTimeout` 给每次顶层调用一个统一上限（超时返回 `emulator.ErrCallTimeout`）。`Config.MaxSyscalls` 是单次调用的系统调用预算（默认 200000，负数表示不限）。`RunThreads` 同样受 `CallTimeout` 和租约 `ctx` 约束，也可以用 `e.RunThreadsContext(ctx)` 单独指定。

`Restore` 回滚 guest 内存、寄存器、未结束的线程、内核与 JNI 状态、已加载模块，以及通过 `Replace`、`AddFile`、`SetProperty`、`SetFoundClassFilter` 做的设置。内联 Hook、指令追踪和 `Logcat` / `Strace` / `JNITrace` 输出只负责观察，单实例 `Restore` 会保留它们；`Pool` 则在每次租用前把它们也恢复成 `initFn` 结束时的样子。

### 4. 函数替换、内联 Hook、VFS 文件与系统属性

```go
// 1) 入口替换 Replace / 恢复 Unreplace（基于 SVC 跳板，interp / unicorn / dynarmic 三引擎通用，含 dlopen 等宿主函数）
_ = e.ReplaceSymbol("dlopen", func(h *emulator.Hook) uint64 {
	name, _ := h.Emu().ReadCStr(h.Arg(0))
	fmt.Println("[hook] dlopen:", name)
	return 0 // 拦截特定库加载
})
_ = e.UnreplaceSymbol("dlopen") // 随时恢复原始实现

// 2) 逐指令内联 Hook（interp 与 unicorn 支持）：读取 X0..X30、改写参数或直接短路返回
rm, _ := e.HookAddr(e.MainModule().Base+0x18F0, func(h *emulator.Hook) {
	if h.Reg(8) == 0xdead {
		h.Return(1) // 令当前函数直接以 X0=1 返回至 LR
	}
})
defer rm()

// 3) 动态注入 VFS 文件、系统属性与确定性重放（固定时钟 Epoch + 固定随机数种子 RandSeed）
e.AddFile("/data/data/com.example.app/files/license.dat", licenseBytes)
e.SetProperty("ro.product.model", "Pixel 6")
```

### 5. 内置反汇编、Tenet 级指令流追踪与交互式调试器

```go
// 1) 纯 Go 内置反汇编
insns, _ := e.Disasm(e.MainModule().Base+0x105dc, 12)
for _, in := range insns {
	fmt.Println(in) // 0x124565dc (native.so!fib+0x0): f100041f  cmp x0, #0x1
}

// 2) 并发安全的实例级指令追踪（含汇编助记符、寄存器增量与 BL/BLR/SVC 符号解析）
stop, _ := e.TraceWith(traceFile, emulator.TraceConfig{
	Disasm:   true,
	MaxInsns: 100000,
})
_, _ = e.CallSymbol("fib", 10)
stop()
```

交互式调试器（`e.NewDebugger()` 或 CLI `-debug`）内置完整逆向调试命令：
- **执行控制**：`c`（继续）、`s [N]`（单步步入）、`n`（单步步过 `BL`/`BLR` 函数调用）、`fin`（运行至当前函数返回 `LR`）、`q`（终止）
- **代码与栈帧**：`u [ADDR] [N]`（反汇编，支持符号、`+0xoff`、`lib.so+0xoff`、`$pc`）、`bt`（沿 `FP`/`LR` 回溯调用栈）
- **寄存器与向量**：`r`（`X0..X30`、`SP`、`LR`、`PC` 及解码后的 `[N Z C V]` 状态位）、`v`（`V0..V31` 128 位 SIMD 向量寄存器）、`set REG VAL`（在线改写寄存器）
- **内存读写与映射**：`x ADDR [LEN]`（Hex + ASCII 对照转储）、`str ADDR`（读取 C 字符串）、`w ADDR HEXBYTES`（在线打内存/指令补丁并自动刷新指令缓存）、`maps`（查看实时 `/proc/self/maps`）

---

## CPU 引擎对比与实测性能

| 引擎 | 构建标签 | 链接形态 | 冷启动耗时 | 290 万指令真实混淆签名 | 逐指令 Hook / 调试 / 快照恢复耗时 | 许可证 |
|---|---|---|---|---|---|---|
| **interp**（内置纯 Go） | 无需标签（始终编入） | **零外部依赖**（纯 Go） | **~3.5 ms** | ~9.6 ms / 次 | 全部支持（**脏页快照回滚 ~0.62 µs**） | Apache-2.0 |
| **Unicorn2** | `-tags unicorn` | 运行时动态加载 `libunicorn` | ~120 ms | ~13.0 ms / 次 | 支持 Hook & Debugger & `FastCall` 单次跨边界 | GPLv2 |
| **dynarmic** | `-tags dynarmic` | **静态链接**（C++20 JIT） | ~35 ms | **~2.1 ms / 次** | `Replace` 入口 Hook（**原生 C++ 快照回滚 ~65 µs**） | 0BSD |

### 实测微基准（Intel Core Ultra 9 275HX, Go 1.24, Windows amd64）

```text
BenchmarkSnapshotRestore-24          1000000       617.3 ns/op     696 B/op      11 allocs/op   (interp)
BenchmarkEngineSnapshotRestore-24       8995     65791.0 ns/op                                  (dynarmic C++ snap)
BenchmarkPoolDo-24                    517423      1125.0 ns/op     720 B/op      12 allocs/op   (interp 4-worker pool)
BenchmarkBranch-24                 263089929         2.14 ns/op      0 B/op       0 allocs/op
BenchmarkIntALU-24                 247681290         2.40 ns/op      0 B/op       0 allocs/op
BenchmarkMixed-24                  228531120         3.04 ns/op      0 B/op       0 allocs/op
BenchmarkLoadStore-24              189991320         3.21 ns/op      0 B/op       0 allocs/op
```

### 纯 Go 引擎的正确性验证体系
1. **百万级随机指令逐条差分校准（`TestDiffUnicorn`）**：对 `interp` 与 Unicorn 喂入相同随机寄存器/向量/内存初态，单步执行随机 AArch64 指令编码并逐位比对 31 个通用寄存器、`SP`/`PC`/`NZCV`、32 个 128 位 `V0..V31` 向量寄存器及访存结果，累计验证超 **300 万条指令零差异**。
2. **真实 `bionic libm` 全量位级比对（`TestLibmAgainstUnicorn`）**：在真实 AOSP `libm.so` 上对三角、双曲、指数对数、幂函数等 **2,116 组边界输入**逐位比对 IEEE-754 输出，**0 bit 偏差**。
3. **生产混淆样本验证**：在真实商业混淆 `.so`（单次调用 ~290 万条动态指令、覆盖 39,891 种独立指令编码）上，输出的全部签名头与 Unicorn / 真机逐字节一致（架构优化细节见 [PERF.md](internal/arm64/PERF.md)）。

---

## unidbg → gonidbg API 速查对照表

| `unidbg` (Java) 常见写法 | `gonidbg` (Go) 对应 API |
|---|---|
| `AndroidEmulatorBuilder.for64Bit().setProcessName(...).build()` | `emulator.New(emulator.Config{ProcessName: "..."})` |
| `vm.loadLibrary(new File("libfoo.so"), true)` | `e.LoadLibrary("libfoo.so")` 或 `Config{SOPath: "libfoo.so"}` |
| `vm.setJni(new AbstractJni() { ... })` | `Config{JNI: MyJni{}}`（嵌入 `dvm.AbstractJni`） |
| `DalvikModule.callJNI_OnLoad(emulator)` | `LoadLibrary` / `New` 自动执行模块级 `DT_INIT`、`init_array` 与 `JNI_OnLoad` |
| `module.callFunction(emulator, "sym", args...)` | `e.CallSymbol("sym", args...)`（支持 `>8` 参数自动压栈） |
| `module.callFunction(emulator, 0x1234, args...)` | `e.CallOffset(mod /*或 nil*/, 0x1234, args...)` |
| `DvmClass.callStaticJniMethodObject(emu, "sign(Ljava/lang/String;)[B", ...)` | `e.CallNativeStatic("pkg/Cls", "sign", "(Ljava/lang/String;)[B", emulator.ArgString(...))` |
| `DvmObject.callJniMethod(emu, " run(I)I", 42)` | `e.CallNativeInstance(ref, "pkg/Cls", "run", "(I)I", emulator.ArgInt(42))` |
| `vm.addFilterFoundClass(...)` | `e.SetFoundClassFilter([]string{"..."})` |
| 加载 APK / DEX 类结构 | `Config{DexPath: "app.apk"}` 或 `e.LoadDex("classes.dex")` |
| `IOResolver` 文件重定向 | `e.AddFile("/guest/path", bytes)` 或 `Config{FileResolver: fn}` |
| `SystemPropertyHook` 系统属性拦截 | `e.SetProperty("ro.build...", "...")`、`Config.Properties` 或 `Config.PropertyProvider` |
| `HookZz.replace` / `Dobby.replace` 函数替换 | `e.Replace(addr, fn)` / `e.ReplaceSymbol(name, fn)`（可 `Unreplace` 恢复） |
| `HookZz.wrap` / 任意地址内联 Hook | `e.HookAddr(addr, fn)` / `e.HookSymbol(name, fn)` / `e.HookRange(...)` |
| `emulator.traceRead` / `traceWrite` | `e.HookMemRead(lo, hi, fn)` / `e.HookMemWrite(lo, hi, fn)` |
| `emulator.traceCode` | `e.Trace(lo, hi)` 或 `e.TraceWith(w, emulator.TraceConfig{Disasm: true})` |
| `emulator.attach()` 断点调试器 | `dbg, _ := e.NewDebugger(); dbg.BreakSymbol("...");` 或 CLI `-debug` |
| 上下文保存恢复 + 实例池服务 | `e.Snapshot()` + `e.Restore(snap)`，或直接使用 `emulator.NewPool(size, cfg, initFn)` |
| 调用超时与取消 | `Config.CallTimeout`、`e.CallFuncContext(ctx, addr, ...)`、`e.RunThreadsContext(ctx)`、`pool.Do(ctx, fn)` |

---

## 目录结构

```text
gonidbg/
├── emulator/              核心公开 API：Emulator、Config、Pool、Snapshot、Hook、Disasm、Debugger、TraceWith
├── dvm/                   公开 Dalvik/ART 运行时建模：VM、Class、Object、Jni、AbstractJni、VaList、DEX/APK 加载器
├── internal/
│   ├── arm64/             零依赖纯 Go AArch64 CPU 解释器、ARMv8 硬件加密扩展、内置反汇编器与三级页表内存
│   ├── emu/               CPU 后端抽象接口与注册表：interp (纯 Go)、unicorn (cgo)、dynarmic (cgo/C++20 JIT)
│   ├── loader/            AArch64 ELF 解析器（含 Packed Relocs / RELR / 无节头 PT_DYNAMIC 回退）与动态链接器
│   ├── kernel/            65+ Linux/AArch64 系统调用实现、文件描述符表、管道与确定性时钟/熵源
│   ├── memory/            Guest 虚拟地址空间页粒度分配器（mmap / munmap / mprotect）
│   └── vfs/               Android 虚拟文件系统（动态 /proc/self/maps、sysroot 映射、内存文件注入与回退解析）
├── cmd/
│   ├── gonidbg/           多功能 CLI：函数调用、JNI 探测 (-info)、反汇编 (-disasm)、追踪 (-trace)、调试 (-debug)、压测 (-bench)
│   ├── elfscan/           ELF 静态导入面分类、弱符号、导出表与加固特征扫描工具
│   ├── loadplan/          ELF 段映射计划与重定位直方图诊断工具
│   ├── bsmoke/            CPU 后端中断、内存映射与上下文切换自检工具
│   └── ucthread/          Windows Unicorn 专属 C 线程最小自检工具
├── examples/
│   ├── native/            内置自编译 AArch64 测试/演示库（C 源码 + 预编译 native.so）
│   ├── run/               基础 API 完整演示程序
│   └── douyin/            生产级复杂混淆 .so 签名复现参考架构（第三方 .so 需自备，不随库分发）
└── assets/android/sdk23/  内置 AOSP Android 6.0 (API 23) 64 位 bionic sysroot（libc/libm/libdl/libz/libc++/libcrypto 等）
```

---

## 构建与测试

完整的外部引擎构建指南（使用 `zig` 作为零配置 C/C++ 编译器、Windows VEH 线程泵机制、静态编译 `dynarmic` 以及 Linux `musl` 单文件全静态发布包构建）详见 **[BUILD.md](BUILD.md)**。

```bash
# 纯 Go 模式（零外部依赖，任何平台开箱即跑）：
CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test ./...
CGO_ENABLED=0 go test -bench=. -benchmem ./emulator ./internal/arm64

# 启用 Unicorn / dynarmic 外部引擎测试（需先按 BUILD.md 配置 cgo 环境或 source ./env.ps1）：
go test -tags unicorn  ./emulator
go test -tags dynarmic ./emulator

# 纯 Go 解释器 vs Unicorn 逐指令随机差分测试（默认 2 万条，可通过环境变量放大至百万级）：
GONIDBG_DIFF_N=100000 go test -tags unicorn -run TestDiffUnicorn ./internal/emu
```

> **预编译极速版二进制**：若希望直接使用 `dynarmic` JIT 的极致性能而不想本地编译 C++20 静态库，可直接从 [Releases](https://github.com/sisi0318/gonidbg/releases) 下载 Linux x86-64 `musl` 全静态单文件二进制（同时内置 `dynarmic` 与 `interp` 双引擎，无任何外部 `.so` 依赖）。

---

## 致谢、许可证与免责声明

### 致谢与许可证
- **[unidbg](https://github.com/zhkl0228/unidbg)**（Apache-2.0）：开创了离线模拟 Android/iOS Native 库的架构范式，是本项目的设计灵感来源。
- **[Unicorn Engine](https://github.com/unicorn-engine/unicorn)**（GPLv2）：可选的动态加载 CPU 后端，也是本项目纯 Go 解释器百万级指令差分校准的基准参照。
- **[dynarmic](https://github.com/lioncash/dynarmic)**（0BSD）：可选的高性能静态链接 ARM64 JIT 后端。
- **AOSP Bionic & Sysroot Libraries**（Apache-2.0 / BSD）：`assets/android/sdk23/` 下内置的 Android 原生运行时库，完整声明见 [NOTICE](NOTICE)。

`gonidbg` 自身源码采用 **Apache-2.0** 许可证发布（见 [LICENSE](LICENSE)）。Unicorn 后端通过运行时 `dlopen` / `LoadLibrary` 隔离在动态库边界之外；纯 Go `interp` 后端与静态链接的 `dynarmic`（0BSD）后端均无任何传染性（Copyleft）许可限制。

### 免责声明
`gonidbg` 是一款面向移动安全研究、编译器/指令集教学与兼容层技术探索的通用模拟框架。本仓库不包含任何第三方商业应用源码或专有二进制文件，仅提供通用模拟运行时与本仓库源码自编译的微型测试库（`examples/native/native.so`）。请在法律法规允许及获得合法授权的范围内使用本工具。
