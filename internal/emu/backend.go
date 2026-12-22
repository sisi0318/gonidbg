// Package emu defines the CPU backend abstraction and holds its engines. The
// interface mirrors the surface unidbg's com.github.unidbg.arm.backend.Backend
// exposes and that unidbg uses: register access, guest memory
// map/read/write/protect, code hooks, and run/stop.
//
// Like unidbg, the engine is selectable. Each one registers itself (see
// registry.go):
//
//	(always)        -> "interp", the pure-Go AArch64 interpreter (interp.go)
//	-tags unicorn   -> Unicorn2 via cgo, runtime-loaded libunicorn (unicorn_cgo.go)
//	-tags dynarmic  -> dynarmic JIT, statically linked C++ (dynarmic_cgo.go)
//
// Build with several to choose at run time (arg / $GONIDBG_ENGINE). Everything
// else in this module is written against this interface, and because the
// interpreter needs no C toolchain, a pure-Go build is fully functional.
package emu

import (
	"errors"
	"fmt"
	"os"
	"runtime/debug"
)

// ErrNoBackend is returned when no CPU backend is registered. The interpreter
// registers itself unconditionally, so a normal build never produces it.
var ErrNoBackend = errors.New("emu: no CPU backend registered")

// Prot bits for mem_map / mem_protect (match Unicorn UC_PROT_*).
const (
	ProtNone  = 0
	ProtRead  = 1
	ProtWrite = 2
	ProtExec  = 4
	ProtAll   = ProtRead | ProtWrite | ProtExec
)

// Reg is an abstract ARM64 register id. Each backend translates it to its own
// numbering (e.g. unicorn.ARM64_REG_*). Keeping it abstract avoids baking
// engine-specific enum values into the rest of the code.
type Reg int

const (
	RegX0 Reg = iota
	RegX1
	RegX2
	RegX3
	RegX4
	RegX5
	RegX6
	RegX7
	RegX8
	RegX9
	RegX10
	RegX11
	RegX12
	RegX13
	RegX14
	RegX15
	RegX16
	RegX17
	RegX18
	RegX19
	RegX20
	RegX21
	RegX22
	RegX23
	RegX24
	RegX25
	RegX26
	RegX27
	RegX28
	RegX29
	RegX30
	RegSP
	RegPC
	RegNZCV
	RegTPIDR_EL0
	// Scalar 64-bit floating-point / SIMD low-half registers D0..D7 (AAPCS64
	// float/double argument and return registers; writing Di zeroes upper 64 bits
	// of Vi per architectural scalar write rules).
	RegD0
	RegD1
	RegD2
	RegD3
	RegD4
	RegD5
	RegD6
	RegD7
)

const (
	RegFP = RegX29
	RegLR = RegX30
)

// CodeHookFunc fires for each hooked instruction/range. addr is the guest PC,
// size the instruction size. Mirrors the host app's CodeHook.hook(...).
type CodeHookFunc func(b Backend, addr uint64, size uint32)

// IntrSVC is the exception number every engine reports for an SVC instruction,
// with PC already past it. Any other number is a trap (BRK, HLT, ...), with PC
// on the instruction.
const IntrSVC = 2

// InterruptHookFunc fires on SVC/exception; see IntrSVC for intno. The syscall
// handler registers one of these to service guest syscalls.
type InterruptHookFunc func(b Backend, intno uint32)

// Backend is the CPU + memory engine. A Unicorn2 cgo wrapper implements it.
type Backend interface {
	// Registers
	RegRead(reg Reg) (uint64, error)
	RegWrite(reg Reg, val uint64) error
	// ReadGPRegs returns the whole general-purpose register file in one call:
	// [0..30] = x0..x30, [31] = sp, [32] = pc, [33] = nzcv. Cheap enough to call
	// per instruction (used by the full instruction tracer); individual RegReads
	// would be far too slow across the cgo boundary.
	ReadGPRegs() ([34]uint64, error)

	// Memory
	MemMap(addr, size uint64, prot int) error
	MemUnmap(addr, size uint64) error
	MemProtect(addr, size uint64, prot int) error
	MemWrite(addr uint64, data []byte) error
	// MemRead reads size bytes. Implementations must reject size > MaxMemReadLen
	// rather than allocating first — see that constant.
	MemRead(addr uint64, size uint64) ([]byte, error)

	// Hooks
	HookCode(start, end uint64, fn CodeHookFunc) (HookHandle, error)
	HookInterrupt(fn InterruptHookFunc) (HookHandle, error)
	HookMemInvalid(fn func(b Backend, typ int, addr uint64, size int, value int64) bool) (HookHandle, error)
	// HookMemRead fires on every valid memory READ in [start,end] with (addr,size).
	HookMemRead(start, end uint64, fn func(b Backend, addr uint64, size int)) (HookHandle, error)
	// HookMemWrite fires on every valid memory WRITE in [start,end] with (addr,size,value).
	HookMemWrite(start, end uint64, fn func(b Backend, addr uint64, size int, value int64)) (HookHandle, error)

	// Execution
	Start(begin, until uint64) error
	// StartCount runs at most `count` instructions (0 = unlimited), then returns
	// — used by the cooperative scheduler to preempt a thread slice. Backends
	// without an instruction limit may treat it as unlimited.
	StartCount(begin, until, count uint64) error
	Stop() error

	// SaveContext snapshots the entire guest CPU register file (all GP + SIMD
	// registers, SP, PC, PSTATE, TPIDR) into an opaque handle; RestoreContext
	// reloads it. Used to suspend and resume guest threads (fibers). A backend
	// that can't do this returns an error and the scheduler degrades to a
	// single-slice (non-resumable) run.
	SaveContext() (CPUContext, error)
	RestoreContext(CPUContext) error

	// FlushCache invalidates the engine's translated/JIT'd code cache. Call after
	// writing new code into an executable region (self-modifying code / Replace),
	// otherwise a previously executed block keeps running its stale translation.
	FlushCache() error

	Close() error
}

// guardHook contains a panic raised inside a hook callback. Defer it at the top
// of every //export'ed trampoline.
//
// Those trampolines are called from C, and a Go panic unwinding through a cgo
// frame aborts the process — there is no Go stack for it to unwind into. The
// hook bodies reach the whole syscall table and the JNI dispatcher, so a single
// index-out-of-range down there would take the host down with no recovery
// point; in a pooled server that is every in-flight request, not just the one
// that tripped it. On Windows it is worse than a crash: the abort skips the
// engine thread's SetEvent(done), so anything waiting on it hangs forever.
//
// A panicking hook stops the engine instead, which reaches the caller as a
// failed emulation.
func guardHook(be Backend, what string) {
	r := recover()
	if r == nil {
		return
	}
	fmt.Fprintf(os.Stderr, "gonidbg: panic in %s hook: %v\n%s\n", what, r, debug.Stack())
	if be != nil {
		_ = be.Stop()
	}
}

// MaxMemReadLen bounds MemRead's host-side allocation.
//
// Several syscall paths hand MemRead a length straight out of a guest register
// (write, writev, and anything reading a guest-supplied buffer). Allocating
// before the engine gets a chance to reject the range means a bogus length —
// trivially produced by obfuscated code, or by a corrupted length field — is a
// multi-GiB make(), and that is a fatal runtime error no recover() can catch,
// not an error the caller can handle. 256 MiB is well above any legitimate
// read; the largest in-tree is an 8 MiB heap dump.
const MaxMemReadLen = 256 << 20

// HookHandle lets a hook be removed.
type HookHandle interface{ Remove() error }

// CodeHookCapable is implemented by backends whose HookCode really delivers a
// callback per instruction. A backend that does not implement it still accepts
// HookCode, but never calls back: dynarmic is a block JIT with no
// per-instruction hook, so it returns a no-op handle rather than failing.
// Features built on code hooks (inline hooks, the tracer, the debugger) must
// gate on HasCodeHooks instead of assuming they work.
type CodeHookCapable interface {
	CodeHooksSupported() bool
}

// HasCodeHooks reports whether b delivers per-instruction code hooks.
func HasCodeHooks(b Backend) bool {
	ch, ok := b.(CodeHookCapable)
	return ok && ch.CodeHooksSupported()
}

// CPUContext is an opaque, backend-specific snapshot of the full guest CPU
// register file (see Backend.SaveContext). Free releases it.
type CPUContext interface{ Free() error }

// MemSnapshot is an opaque backend-managed memory snapshot (e.g. dirty-page
// copy-on-write on the pure-Go interpreter).
type MemSnapshot interface{ Free() }

// MemSnapshotter is optionally implemented by backends that can snapshot and
// restore their guest address space faster than bulk MemRead/MemWrite.
type MemSnapshotter interface {
	SnapshotMem() (MemSnapshot, error)
	RestoreMem(MemSnapshot) error
}

// VecReader is optionally implemented by backends that can read all 32
// 128-bit SIMD/FP registers V0..V31 in one call (used by the debugger).
type VecReader interface {
	ReadVecRegs() ([32][2]uint64, error)
}

// SliceRunner is optionally implemented by backends that can bound a run by
// instruction count at no cost to the code they execute (the thread scheduler
// uses it to preempt a guest thread that makes no syscalls). Unicorn is not one:
// it counts through a per-instruction hook, which would slow down every later
// run as well.
type SliceRunner interface {
	// StartSlice is Start limited to about count instructions. expired reports
	// that the limit is what ended the run; the guest can be resumed from its PC.
	StartSlice(begin, until, count uint64) (expired bool, err error)
}

// FastCaller is optionally implemented by backends to collapse setting X0..X7
// (up to len(args)), setting LR = until, running [addr, until), and reading
// back (X0, PC) into a single backend operation.
type FastCaller interface {
	FastCall(addr, until uint64, args []uint64) (x0, pc uint64, err error)
}
