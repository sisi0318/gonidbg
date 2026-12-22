[简体中文](README.md) | **English**

# gonidbg

[![CI](https://github.com/sisi0318/gonidbg/actions/workflows/ci.yml/badge.svg)](https://github.com/sisi0318/gonidbg/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/sisi0318/gonidbg.svg)](https://pkg.go.dev/github.com/sisi0318/gonidbg)
[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B%20(zero%20deps)-00ADD8.svg)](go.mod)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**gonidbg** is a high-performance, zero-dependency **Android AArch64 native library (`.so`) emulator in pure Go**, inspired by [unidbg](https://github.com/zhkl0228/unidbg). It executes unmodified Android ARM64 shared libraries directly on your host machine—**without a JVM, an Android device, or external Go module dependencies**.

A plain `CGO_ENABLED=0 go build` produces a single self-contained binary powered by a built-in pure-Go AArch64 interpreter (complete with ARMv8 Cryptographic Extensions and a built-in disassembler), real AOSP `bionic` (`libc`/`libm`/`libdl` plus recursive `DT_NEEDED` auto-loading), 65+ Linux syscalls, a full ~232-slot `JNIEnv`/`JavaVM` bridge, **sub-microsecond (~0.62 µs) dirty-page `Snapshot`/`Restore`**, and a concurrency-safe worker `Pool`. When maximum raw throughput is needed, you can optionally compile in [Unicorn2](https://www.unicorn-engine.org/) or a statically linked [dynarmic](https://github.com/lioncash/dynarmic) C++20 JIT.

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

	sum, _ := e.CallSymbol("add", 2, 3) // -> 5 (executed as real AArch64 machine code)
	fmt.Println("sum =", int32(sum))
}
```

---

## Contents

- [Why gonidbg?](#why-gonidbg)
- [Architecture & Virtual Memory Layout](#architecture--virtual-memory-layout)
- [Feature Matrix](#feature-matrix)
- [Quick Start & CLI Suite](#quick-start--cli-suite)
- [Go Library Cookbook](#go-library-cookbook)
  - [1. Calling Exports, Offsets, and JNI Methods](#1-calling-exports-offsets-and-jni-methods)
  - [2. Modeling Java (JNI Handlers & DEX / APK Metadata)](#2-modeling-java-jni-handlers--dex--apk-metadata)
  - [3. Sub-Microsecond Snapshots & Concurrent Worker Pools](#3-sub-microsecond-snapshots--concurrent-worker-pools)
  - [4. Function Replacement, Inline Hooks, VFS & Properties](#4-function-replacement-inline-hooks-vfs--properties)
  - [5. Built-in Disassembler, Tenet-Style Tracing & Console Debugger](#5-built-in-disassembler-tenet-style-tracing--console-debugger)
- [CPU Engines & Benchmarks](#cpu-engines--benchmarks)
- [unidbg → gonidbg Migration Cheatsheet](#unidbg--gonidbg-migration-cheatsheet)
- [Repository Layout](#repository-layout)
- [Building & Testing](#building--testing)
- [Credits, License & Disclaimer](#credits-license--disclaimer)

---

## Why gonidbg?

| Dimension | Java `unidbg` | `gonidbg` |
|---|---|---|
| **Runtime & Deployment** | Full JDK/JVM + dozens of Maven JARs | **Single native Go binary** (`go.mod` has zero external dependencies) |
| **Cold Boot Latency** | ~1,000 – 3,000 ms (JVM startup + classloading) | **~3.5 ms** (`interp` boots bionic + target `.so` + `init_array` + `JNI_OnLoad`) |
| **State Reset & Pooling** | Manual region copies or full re-instantiation (ms–100ms) | **O(dirty-page) `Snapshot`/`Restore` (`~0.62 µs` on `interp`, `~65 µs` native C++ on `dynarmic`)** + built-in `emulator.Pool` |
| **Build Ergonomics** | Cross-platform native JNI `.so`/`.dll` packaging | **`CGO_ENABLED=0` builds anywhere**; optional static `dynarmic` JIT single binary |
| **Instruction Tracing** | Per-instruction callbacks cross JNI boundary | `interp` code hooks are pure-Go calls with zero FFI overhead + built-in disasm |
| **Deterministic Replay** | Manual per-function clock/PRNG hooks | Built-in `Config.Epoch` + `Config.RandSeed` (ChaCha8 stream) |

---

## Architecture & Virtual Memory Layout

```mermaid
flowchart TD
    App["Go Application / CLI / HTTP & gRPC Services"] --> Pool["emulator.Pool / Snapshot & Restore (O(dirty-page) ~0.62 µs)"]
    Pool --> Emu["emulator.Emulator"]

    subgraph Host["Go Host Runtime (Zero External Module Dependencies)"]
        Emu --> Loader["internal/loader<br/>AArch64 ELF · Packed Relocs / RELR<br/>Sectionless PT_DYNAMIC Fallback · Recursive DT_NEEDED"]
        Emu --> JNI["dvm + jni_dispatch<br/>Full ~232-Slot JNIEnv / JavaVM<br/>DEX & Multi-DEX APK Metadata · Java_* Mangling"]
        Emu --> HostFns["hostfns + scheduler<br/>dlopen / dlsym / dladdr / getauxval<br/>Cooperative pthread Fibers + Isolated TLS + futex"]
        Emu --> Kernel["internal/kernel + vfs + memory<br/>65+ Linux Syscalls · File-Backed mmap<br/>Live /proc/self/maps · Properties & IOResolver"]
        Emu --> Debug["Analysis & Debugging<br/>Built-in AArch64 Disasm · Replace/Unreplace<br/>Inline HookAddr/MemHook · TraceWith · GDB-like Debugger"]
    end

    subgraph Engines["Pluggable CPU Backends (internal/emu.Backend)"]
        Interp["interp (Built-in · Pure Go)<br/>3-Level Page Table + 256-Entry R/W TLB + Decoded Page Cache<br/>ARMv8-A + NEON + AES/PMULL/SHA1/SHA256"]
        Unicorn["unicorn (-tags unicorn)<br/>Runtime dlopen of libunicorn 2.x<br/>Dedicated C Thread on Windows for VEH"]
        Dynarmic["dynarmic (-tags dynarmic)<br/>Statically Linked C++20 JIT (0BSD)<br/>Direct Page-Table Host Memory Access"]
    end

    Emu --> Engines
```

### Guest Virtual Address Space

| Guest VA Range | Span / Growth | Permissions | Purpose |
|---|---|---|---|
| `0x12000000`+ | Upward (1 MiB guard gap) | Per `PT_LOAD` (`r-x`/`r--`/`rw-`) | `libc.so`, `libm.so`, `libdl.so`, auto-loaded `DT_NEEDED` libs, target `.so` |
| `0x30000000`+ | `brk` upward | `rw-` | Linux `SYS_brk` heap (`[heap]`) |
| `0x40000000`+ | `mmap` upward | Per allocation | Guest `mmap`, host `Malloc`/`WriteScratch`, JNI tables, fiber stacks & TLS |
| `0x60000000` – `0x60100000` | 1 MiB | `rwx` | `SVC #0; RET` trampolines (unresolved imports, JNI slots, host overrides) |
| `0xC0000000` – `0xC0800000` | 8 MiB (lazy zero pages) | `rw-` | Main thread stack (initial `SP = 0xC07FFE00`, 16-byte aligned, `[stack]`) |
| `0xD0000000` – `0xD0010000` | 64 KiB | `rw-` | Main thread Bionic TLS (`TPIDR_EL0` slot table + `pthread_internal_t`) |
| `0xFFFFFF00` | Sentinel VA | — | Return address (`LR`) sentinel for top-level `CallFunc` invocations |

---

## Feature Matrix

### 1. Pure-Go AArch64 CPU, Crypto & Disassembler (`internal/arm64`)
- **ARMv8-A ISA + AdvSIMD/NEON**: Full 64/32-bit integer ALU, bitfield, flags, exclusive monitor (`LDXR`/`STXR`), IEEE-754 architectural default-NaN floating point, and 128-bit NEON vector execution (including multi- and single-structure `LD1..LD4`, `LD1R..LD4R`, `ST1..ST4`, and widening indexed multiply-accumulate `SMLAL`/`UMLAL`/`SMLSL`/`UMLSL`/`SMULL`/`UMULL`).
- **ARMv8 Cryptographic Extensions**: Hardware-equivalent `AESE`, `AESD`, `AESMC`, `AESIMC`, `PMULL`/`PMULL2` (8-bit and 64-bit `1Q` carryless polynomial multiply), `SHA1C`/`P`/`M`/`H`/`SU0`/`SU1`, and `SHA256H`/`H2`/`SU0`/`SU1` matching `ID_AA64ISAR0_EL1`.
- **Zero-Dependency AArch64 Disassembler**: Built-in `arm64.Disasm(raw, pc)` and `e.Disasm(addr, count)` without Capstone or cgo.
- **High-Speed Paged Memory & Free-Gap Arena Reuse**: 48-bit 3-level radix page table fronted by 256-entry R/W TLBs and a 64-entry code TLB; `opDecode` pre-filling and dedicated unhooked batch loops eliminate per-instruction nil/hook checks; all-zero writes elide physical page allocation; `mmap`/`munmap` reuses freed virtual address holes (`e.Free` + automatic JNI string/array scratch reclamation on `Release*`) and splits VMAs on partial `mprotect`.

### 2. Hardened ELF Loader & Dynamic Linker (`internal/loader` & `hostfns.go`)
- **Sectionless / Hardened ELF Support**: Automatic `PT_DYNAMIC` fallback when section headers are stripped (`e_shnum == 0`), supporting standard `RELA`/`REL`, Android SLEB128 packed relocations (`DT_ANDROID_RELA`/`REL`), and `DT_RELR`.
- **Recursive `DT_NEEDED` Auto-Loading**: Resolves dependencies next to the target `.so` and from the bundled `sdk23/lib64` sysroot (`libc.so`, `libm.so`, `libdl.so`, `liblog.so`, `libz.so`, `libc++.so`, `libstdc++.so`, `libcrypto.so`, `libssl.so`), executing `DT_INIT` and `init_array` in topological dependency order.
- **Host-Backed `libdl`, Native `liblog` (Logcat), `Strace` & `JNITrace`**: Full `dlopen`, `android_dlopen_ext`, `dlsym` (module handles, `RTLD_DEFAULT`, `RTLD_NEXT`), `dladdr` (populates LP64 `Dl_info`), `dlerror`, and `dlclose`; automatic interception of `__android_log_write` / `__android_log_buf_write` after real AArch64 `bionic vsnprintf` formatting (`Config.Logcat` / CLI `-logcat`), plus high-signal `Config.Strace` (`-strace`) and `Config.JNITrace` (`-jnitrace`).
- **O(log N) Symbol Lookup**: Pre-sorted `.dynsym` + `.symtab` table for fast, deterministic `module!symbol+0xNN` resolution.

### 3. Linux Syscalls, Android VFS & Cooperative Threads (`internal/kernel` & `vfs` & `scheduler.go`)
- **65+ AArch64 Syscalls**: Anonymous & **file-backed `mmap`**, `munmap`, `mprotect`, `mremap`, `brk`, `openat` (including relative directory `dirfd`), `read`/`write`/`pread64`/`pwrite64`/`readv`/`writev`, `lseek`, `ftruncate`, `dup`/`dup3`/`fcntl`, `pipe2`, `eventfd2`, `epoll_*`, `ppoll`, `fstat`/`newfstatat`/`statx`/`statfs`/`fstatfs`, `readlinkat` (including `/proc/self/fd/<N>`), `getdents64`, `unlinkat`/`renameat2`, `uname`, `sysinfo`, `prctl`, `prlimit64`, `clock_gettime`, `getrandom`, `ptrace` (`-EPERM`), and more.
- **Dynamic Android VFS**: Live `/proc/self/maps` generator, `/proc/self/{cmdline,comm,stat,status,auxv}`, `/proc/<pid>/*`, `/proc/{cpuinfo,meminfo,stat,version}`, `/system/build.prop`, `/dev/{null,zero,urandom,random,__properties__}`, `e.AddFile` in-memory file injection, and `Config.FileResolver` (`IOResolver`).
- **Cooperative `pthread` Scheduler**: `pthread_create` spawns fibers with isolated 1 MiB stacks, isolated 16 KiB Bionic TLS blocks (`TPIDR_EL0` + `pthread_internal_t`), distinct `tid`s (`SYS_gettid`), and full `CPUContext` save/restore across `futex` (`WAIT`/`WAKE`/`WAIT_BITSET`/`WAKE_BITSET`/`WAKE_OP` with `*uaddr != val -> -EAGAIN` validation), `nanosleep`, `sched_yield`, and preemption slices (by syscall count, and by instruction count on `interp` / `dynarmic`). When the main thread blocks in `pthread_join`, on a mutex, condition variable or semaphore, or in a sleep, the other threads run right there — no explicit `RunThreads()` needed. Sleeps and timeouts are ordered on a virtual clock, so the host never waits for them, and a real deadlock comes back as an error instead of a hang.

### 4. Full ~232-Slot JNI / DVM & Multi-DEX APK Loader (`dvm` & `jni_dispatch.go`)
- **Complete Method & Field Dispatch**: All 10 return types (`Object`, `Boolean`, `Byte`, `Char`, `Short`, `Int`, `Long`, `Float`, `Double`, `Void`) across instance, nonvirtual, and static calls (`Direct`, `V`, `A`), returning `float`/`double` in `S0`/`D0` per AAPCS64, plus stateful instance & static field storage rewound on `Restore`.
- **All 8 Primitive Array Types & Direct `ByteBuffer`**: `Boolean` through `Double` array creation, `Get/Release*ArrayElements` (with copy-back commit modes), `Get/Set*ArrayRegion`, `Get/ReleasePrimitiveArrayCritical`, `NewDirectByteBuffer` / `GetDirectBufferAddress` / `GetDirectBufferCapacity`, and reflection conversions.
- **DEX & Multi-DEX `.apk` Metadata**: `Config.DexPath` / `e.LoadDex` accepts either a `classes.dex` or an `.apk`/`.zip` archive (loading every `classes*.dex`), populating class hierarchies, **implemented interfaces**, method descriptors, and `ACC_STATIC` flags.
- **Reverse JNI & `>8` Args Stack Spill**: `CallNativeStatic` / `CallNativeInstance` resolves both `RegisterNatives` bindings and exported `Java_<pkg>_<cls>_<method>` symbols; `CallFunc` supports arbitrary argument counts via automatic 16-byte-aligned AAPCS64 stack spilling.

---

## Quick Start & CLI Suite

### Prerequisites
- **Go 1.24+** — nothing else is required for pure-Go builds and execution.

### Running `.so` Libraries from the Command Line (`cmd/gonidbg`)

```bash
# 1. Call an exported function directly (pure-Go interp engine, zero setup)
go run ./cmd/gonidbg examples/native/native.so add 2 3
# engine=interp  loaded=examples/native/native.so  (boot 3.6ms)
# add([2 3]) = 5  (0x5)

# 2. Inspect loaded modules, RegisterNatives JNI methods (with module+offset), and stub hits
go run ./cmd/gonidbg -info examples/native/native.so

# 3. Pass typed arguments: str:<text>, hex:<bytes>, buf:<outSize>, jnienv, javavm
go run ./cmd/gonidbg examples/native/native.so slen "str:hello, gonidbg"
go run ./cmd/gonidbg examples/native/native.so sum_into buf:4 20 22
go run ./cmd/gonidbg examples/native/native.so jni_probe jnienv

# 4. Call a non-exported function by offset (+0xoff or mod+0xoff) and disassemble 8 insns
go run ./cmd/gonidbg -disasm 8 examples/native/native.so +0x105dc 10

# 5. Record a Tenet-style execution trace with AArch64 mnemonics and register deltas
go run ./cmd/gonidbg -trace fib.trace -trace-disasm examples/native/native.so fib 8

# 6. Drop into the interactive console debugger at the target entry point
go run ./cmd/gonidbg -debug examples/native/native.so add 2 3

# 7. Benchmark cold boot, snapshot capture, and warm Restore+Call throughput
go run ./cmd/gonidbg -bench 10000 examples/native/native.so add 2 3

# 8. High-signal diagnostics: syscall tracer (-strace), JNI tracer (-jnitrace), and Android Logcat (-logcat)
go run ./cmd/gonidbg -strace -jnitrace examples/native/native.so jni_probe jnienv
go run ./cmd/gonidbg -logcat assets/android/sdk23/lib64/liblog.so __android_log_print 4 "str:MyTag" "str:val=%d" 42
```

### Static ELF Triage (`elfscan` & `loadplan`)

```bash
go run ./cmd/elfscan -exports examples/native/native.so   # Categorized imports, weak syms, exports, stripped-SH detection
go run ./cmd/loadplan examples/native/native.so           # PT_LOAD segment plan & relocation histogram
```

---

## Go Library Cookbook

### 1. Calling Exports, Offsets, and JNI Methods

```go
e, err := emulator.New(emulator.Config{
	SOPath:      "libtarget.so", // Auto-locates assets/ (or unpacks the copy embedded in the binary), loads DT_NEEDED, runs init_array & JNI_OnLoad
	DexPath:     "app.apk",      // Optional: load multi-DEX APK or classes.dex metadata
	ProcessName: "com.example.app",
})
if err != nil {
	log.Fatal(err)
}
defer e.Close()

// 1) Call by exported symbol (supports >8 args via automatic AAPCS64 stack spill)
ret, err := e.CallSymbol("compute_hash", ptr, uint64(len(data)), 1, 2, 3, 4, 5, 6, 7, 8)

// 2) Call a non-exported function by module offset (nil = MainModule)
ret, err = e.CallOffset(nil, 0x24A80, e.JNIEnv(), arg1)

// 3) Inspect all methods registered during JNI_OnLoad via RegisterNatives
for _, nm := range e.RegisteredNatives() {
	fmt.Printf("%s.%s%s -> %s+0x%x\n", nm.Class, nm.Name, nm.Sig, nm.Module, nm.Offset)
}

// 4) Invoke a JNI native method (resolves RegisterNatives OR exported Java_com_... symbols)
h, err := e.CallNativeStatic(
	"com/example/Security",
	"sign",
	"(Ljava/lang/String;[B)[B",
	emulator.ArgString("/api/v1/feed"),
	emulator.ArgBytes([]byte("request-body")),
)
if err == nil {
	sigBytes := e.NativeObject(h).Value.([]byte)
	fmt.Printf("signature = %x\n", sigBytes)
}

// A Java exception thrown by the native method is returned as the error
var jx *emulator.JavaException
if errors.As(err, &jx) {
	fmt.Println("native threw", jx.Class, jx.Message)
}
```

Pass `float` / `double` arguments with `ArgFloat` / `ArgDouble`; results of those types come back as raw bits (`math.Float32frombits` / `math.Float64frombits`). Local references created during the call end with it, and the result handle is yours: on an emulator you keep reusing without `Restore`, give it back with `e.VM().Release(dvm.Ref(h))`.

### 2. Modeling Java (JNI Handlers & DEX / APK Metadata)

Embed `dvm.AbstractJni` and override only the callbacks your target library invokes:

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
		return 0.95 // Automatically returned to guest AArch64 code in register D0
	}
	return 0
}
```

### 3. Sub-Microsecond Snapshots & Concurrent Worker Pools

Obfuscated `.so` libraries mutate `.data`/`.bss` globals, heap state, and JNI handles across calls. `emulator.Pool` pre-boots N workers, snapshots each after initialization, and rewinds dirty pages in microseconds before every leased request:

```go
pool, err := emulator.NewPool(8, emulator.Config{
	SOPath:  "libsecurity.so",
	DexPath: "base.apk",
	JNI:     AppJni{},
}, func(e *emulator.Emulator) error {
	e.SetProperty("ro.build.version.sdk", "23")
	_, err := e.RunThreads()
	return err
})
if err != nil {
	log.Fatal(err)
}
defer pool.Close()

// Safe for concurrent calls across HTTP/gRPC goroutines with zero cross-call state drift:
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

`ctx` bounds the work as well as the wait: when it ends, the guest call in progress is stopped and returns `ctx.Err()`, and the worker is rewound before its next lease as usual. Outside a pool, use `e.CallFuncContext(ctx, addr, args...)`, or set `Config.CallTimeout` to give every top-level call the same limit (it fails with `emulator.ErrCallTimeout`). `Config.MaxSyscalls` is the per-call syscall budget (default 200000; negative for no limit). `RunThreads` obeys `CallTimeout` and the lease's `ctx` too; `e.RunThreadsContext(ctx)` takes one directly.

`Restore` rewinds guest memory, registers, unfinished threads, kernel and JNI state, loaded modules, and whatever was set up through `Replace`, `AddFile`, `SetProperty` and `SetFoundClassFilter`. Inline hooks, traces and the `Logcat` / `Strace` / `JNITrace` sinks only observe the guest, so `Restore` on a single instance keeps them; a `Pool` also puts those back to what `initFn` left, before every lease.

### 4. Function Replacement, Inline Hooks, VFS & Properties

```go
// 1) Entry replacement & restoration (works on interp, unicorn, and dynarmic, including host dlopen)
_ = e.ReplaceSymbol("dlopen", func(h *emulator.Hook) uint64 {
	name, _ := h.Emu().ReadCStr(h.Arg(0))
	fmt.Println("[hook] dlopen:", name)
	return 0
})
_ = e.UnreplaceSymbol("dlopen")

// 2) Per-instruction inline hook (interp & unicorn): inspect X0..X30, rewrite args, or short-circuit
rm, _ := e.HookAddr(e.MainModule().Base+0x18F0, func(h *emulator.Hook) {
	if h.Reg(8) == 0xdead {
		h.Return(1) // Sets X0=1 and PC=LR immediately
	}
})
defer rm()

// 3) Inject VFS files and Android system properties dynamically
e.AddFile("/data/data/com.example.app/files/license.dat", licenseBytes)
e.SetProperty("ro.product.model", "Pixel 6")
```

### 5. Built-in Disassembler, Tenet-Style Tracing & Console Debugger

```go
// 1) Built-in pure-Go AArch64 disassembler
insns, _ := e.Disasm(e.MainModule().Base+0x105dc, 12)
for _, in := range insns {
	fmt.Println(in) // 0x124565dc (native.so!fib+0x0): f100041f  cmp x0, #0x1
}

// 2) Concurrency-safe per-instance instruction tracer
stop, _ := e.TraceWith(traceFile, emulator.TraceConfig{
	Disasm:   true,
	MaxInsns: 100000,
})
_, _ = e.CallSymbol("fib", 10)
stop()
```

Interactive Debugger (`e.NewDebugger()` or CLI `-debug`) commands:
- **Execution**: `c` (continue), `s [N]` (single-step), `n` (step over `BL`/`BLR`), `fin` (step out to `LR`), `q` (quit)
- **Code & Frames**: `u [ADDR] [N]` (disassemble at hex, symbol, `+0xoff`, `mod+0xoff`, or `$pc`), `bt` (`FP`/`LR` stack backtrace)
- **Registers**: `r` (`X0..X30`, `SP`, `LR`, `PC`, decoded `[N Z C V]` flags), `v` (`V0..V31` 128-bit SIMD vectors), `set REG VAL`
- **Memory & Maps**: `x ADDR [LEN]` (hex + ASCII dump), `str ADDR` (C string), `w ADDR HEXBYTES` (live memory/code patch + icache flush), `maps` (`/proc/self/maps`)

---

## CPU Engines & Benchmarks

| Engine | Build Tag | Linkage | Cold Boot | 2.9M-Insn Production `.so` Sign | Hooks / Debugger / Snapshot Restore | License |
|---|---|---|---|---|---|---|
| **interp** (pure Go) | None (always built in) | **Zero dependencies** | **~3.5 ms** | ~9.6 ms / call | Full support (**Dirty-page Restore ~0.62 µs**) | Apache-2.0 |
| **Unicorn2** | `-tags unicorn` | Runtime `dlopen` of `libunicorn` | ~120 ms | ~13.0 ms / call | Full hooks, debugger & single-hop `FastCall` | GPLv2 |
| **dynarmic** | `-tags dynarmic` | **Static** (C++20 JIT) | ~35 ms | **~2.1 ms / call** | `Replace` entry hooks (**Native C++ Restore ~65 µs**) | 0BSD |

### Microbenchmarks (Intel Core Ultra 9 275HX, Go 1.24, Windows amd64)

```text
BenchmarkSnapshotRestore-24          1000000       617.3 ns/op     696 B/op      11 allocs/op   (interp)
BenchmarkEngineSnapshotRestore-24       8995     65791.0 ns/op                                  (dynarmic C++ snap)
BenchmarkPoolDo-24                    517423      1125.0 ns/op     720 B/op      12 allocs/op   (interp 4-worker pool)
BenchmarkBranch-24                 263089929         2.14 ns/op      0 B/op       0 allocs/op
BenchmarkIntALU-24                 247681290         2.40 ns/op      0 B/op       0 allocs/op
BenchmarkMixed-24                  228531120         3.04 ns/op      0 B/op       0 allocs/op
BenchmarkLoadStore-24              189991320         3.21 ns/op      0 B/op       0 allocs/op
```

### How Interpreter Correctness Is Verified
1. **3M+ Instruction-by-Instruction Differential Fuzzing (`TestDiffUnicorn`)**: Feeds identical randomized register, SIMD vector, and memory states into both `interp` and Unicorn for single random AArch64 encodings and compares all 31 GP registers, `SP`/`PC`/`NZCV`, all 32 128-bit `V0..V31` registers, and touched memory (**0 mismatches across >3,000,000 instructions**).
2. **Bit-Exact Bionic `libm` Sweep (`TestLibmAgainstUnicorn`)**: Runs 2,116 transcendental math test vectors through real AOSP `libm.so` on both `interp` and Unicorn (**0 bit differences**).
3. **Production Obfuscated Workload Parity**: Produces byte-identical signature headers across all 3 engines on a commercial VM-obfuscated `.so` (~2.9M dynamic instructions / 39,891 unique encodings; see [PERF.md](internal/arm64/PERF.md)).

---

## unidbg → gonidbg Migration Cheatsheet

| `unidbg` (Java) | `gonidbg` (Go) |
|---|---|
| `AndroidEmulatorBuilder.for64Bit().setProcessName(...).build()` | `emulator.New(emulator.Config{ProcessName: "..."})` |
| `vm.loadLibrary(new File("libfoo.so"), true)` | `e.LoadLibrary("libfoo.so")` or `Config{SOPath: "libfoo.so"}` |
| `vm.setJni(new AbstractJni() { ... })` | `Config{JNI: MyJni{}}` (embed `dvm.AbstractJni`) |
| `DalvikModule.callJNI_OnLoad(emulator)` | Automatic in `LoadLibrary` / `New` (per-module `DT_INIT`, `init_array`, `JNI_OnLoad`) |
| `module.callFunction(emulator, "sym", args...)` | `e.CallSymbol("sym", args...)` (`>8` args spill automatically) |
| `module.callFunction(emulator, 0x1234, args...)` | `e.CallOffset(mod /*or nil*/, 0x1234, args...)` |
| `DvmClass.callStaticJniMethodObject(emu, "sign(Ljava/lang/String;)[B", ...)` | `e.CallNativeStatic("pkg/Cls", "sign", "(Ljava/lang/String;)[B", emulator.ArgString(...))` |
| `DvmObject.callJniMethod(emu, "run(I)I", 42)` | `e.CallNativeInstance(ref, "pkg/Cls", "run", "(I)I", emulator.ArgInt(42))` |
| `vm.addFilterFoundClass(...)` | `e.SetFoundClassFilter([]string{"..."})` |
| APK / DEX class metadata loading | `Config{DexPath: "app.apk"}` or `e.LoadDex("classes.dex")` |
| `IOResolver` file redirection | `e.AddFile("/guest/path", bytes)` or `Config{FileResolver: fn}` |
| `SystemPropertyHook` | `e.SetProperty("ro.build...", "...")`, `Config.Properties`, or `Config.PropertyProvider` |
| `HookZz.replace` / `Dobby.replace` | `e.Replace(addr, fn)` / `e.ReplaceSymbol(name, fn)` (reversible via `Unreplace`) |
| `HookZz.wrap` / inline instruction hook | `e.HookAddr(addr, fn)` / `e.HookSymbol(name, fn)` / `e.HookRange(...)` |
| `emulator.traceRead` / `traceWrite` | `e.HookMemRead(lo, hi, fn)` / `e.HookMemWrite(lo, hi, fn)` |
| `emulator.traceCode` | `e.Trace(lo, hi)` or `e.TraceWith(w, emulator.TraceConfig{Disasm: true})` |
| `emulator.attach()` console debugger | `dbg, _ := e.NewDebugger(); dbg.BreakSymbol("...")` or CLI `-debug` |
| Context save/restore & worker pool | `e.Snapshot()` + `e.Restore(snap)`, or `emulator.NewPool(size, cfg, initFn)` |
| Call timeout & cancellation | `Config.CallTimeout`, `e.CallFuncContext(ctx, addr, ...)`, `e.RunThreadsContext(ctx)`, `pool.Do(ctx, fn)` |

---

## Repository Layout

```text
gonidbg/
├── emulator/              Public API: Emulator, Config, Pool, Snapshot, Hook, Disasm, Debugger, TraceWith
├── dvm/                   Public Dalvik/ART model: VM, Class, Object, Jni, AbstractJni, VaList, DEX/APK loader
├── internal/
│   ├── arm64/             Zero-dependency pure-Go AArch64 CPU, ARMv8 Crypto, disassembler & 3-level paged memory
│   ├── emu/               CPU Backend interface & registry: interp (pure Go), unicorn (cgo), dynarmic (cgo/C++20 JIT)
│   ├── loader/            AArch64 ELF parser (packed relocs / RELR / sectionless PT_DYNAMIC) & dynamic linker
│   ├── kernel/            65+ Linux/AArch64 syscalls, fd table, pipes, file-backed mmap & deterministic clock/PRNG
│   ├── memory/            Page-granular guest virtual address allocator (mmap / munmap / mprotect)
│   └── vfs/               Android virtual filesystem (live /proc/self/maps, sysroot mapping, AddFile & FileResolver)
├── cmd/
│   ├── gonidbg/           All-in-one CLI: runner, JNI inspector (-info), disasm, tracer, debugger & benchmarker
│   ├── elfscan/           Static ELF import classifier, weak-sym & stripped-section-header analyzer
│   ├── loadplan/          ELF segment load plan & relocation histogram printer
│   ├── bsmoke/            CPU backend interrupt, mmap & context self-test
│   └── ucthread/          Minimal Windows Unicorn dedicated-thread self-test
├── examples/
│   ├── native/            Self-contained AArch64 test/demo shared library (C source + prebuilt native.so)
│   ├── run/               End-to-end API walkthrough
│   └── douyin/            Reference architecture for a commercial obfuscated .so (bring your own .so)
└── assets/android/sdk23/  Bundled AOSP Android 6.0 (API 23) arm64 bionic sysroot (libc/libm/libdl/libz/libc++/libcrypto)
```

---

## Building & Testing

See **[BUILD.md](BUILD.md)** for full external-engine build instructions (`zig` as a zero-setup C/C++ cross-compiler, Windows VEH thread-pump details, static `dynarmic` builds, and fully static Linux `musl` release binaries).

```bash
# Pure Go (zero external dependencies — builds and passes end-to-end anywhere):
CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test ./...
CGO_ENABLED=0 go test -bench=. -benchmem ./emulator ./internal/arm64

# External CPU backends (after configuring cgo env per BUILD.md or sourcing ./env.ps1):
go test -tags unicorn  ./emulator
go test -tags dynarmic ./emulator

# Instruction-by-instruction differential fuzzing (interp vs Unicorn):
GONIDBG_DIFF_N=100000 go test -tags unicorn -run TestDiffUnicorn ./internal/emu
```

> **Prebuilt Static Binaries**: Download the single-file Linux x86-64 `musl` static binary with **dynarmic** + **interp** compiled in directly from [Releases](https://github.com/sisi0318/gonidbg/releases) (~7 MB, zero runtime `.so` or libc dependencies).

---

## Credits, License & Disclaimer

### Credits & License
- **[unidbg](https://github.com/zhkl0228/unidbg)** (Apache-2.0): pioneered offline Android/iOS native library emulation and inspired this project.
- **[Unicorn Engine](https://github.com/unicorn-engine/unicorn)** (GPLv2): optional dynamically loaded CPU backend and differential verification reference.
- **[dynarmic](https://github.com/lioncash/dynarmic)** (0BSD): optional statically linked ARM64 C++20 JIT backend.
- **AOSP Bionic & Sysroot Libraries** (Apache-2.0 / BSD): bundled under `assets/android/sdk23/`; see [NOTICE](NOTICE).

`gonidbg`'s own source code is licensed under **Apache-2.0** (see [LICENSE](LICENSE)). The Unicorn backend is loaded dynamically at runtime (`dlopen`/`LoadLibrary`) to respect GPLv2 library boundaries, while both the pure-Go `interp` backend and the statically linked `dynarmic` (0BSD) backend carry zero copyleft obligations.

### Disclaimer
`gonidbg` is a generic emulation framework intended for security research, reverse-engineering education, and compatibility testing of native libraries you are authorized to analyze. This repository contains no proprietary third-party code or binaries—only the emulation runtime and a tiny test library compiled from source in `examples/native/`. Use responsibly and in compliance with applicable laws.
