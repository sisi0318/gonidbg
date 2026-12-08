//go:build unicorn

// Real CPU backend: emu.Backend over libunicorn via the runtime-load command-
// pump shim (uc_shim.*). On Windows the engine lives on a dedicated C thread
// (the shim marshals every call to it) so unicorn's on-fault page commits are
// serviced by unicorn's VEH rather than crashed by Go's exception handler. On
// Linux the shim calls unicorn directly. Build:
//
//	CGO_ENABLED=1 CC="zig cc" \
//	CGO_CFLAGS="-IC:/ucvendor/include -fno-sanitize=undefined -fno-stack-protector" \
//	CGO_CFLAGS_ALLOW='.*' go build -tags unicorn ./...
package emu

/*
#include "uc_shim.h"
*/
import "C"

import (
	"fmt"
	"sync"
	"sync/atomic"
	"unsafe"
)

var loadOnce struct {
	sync.Once
	err error
}

func ensureLoaded() error {
	loadOnce.Do(func() {
		if rc := C.ucs_load(nil); rc != 0 {
			loadOnce.err = fmt.Errorf("emu: ucs_load failed rc=%d (set GONIDBG_UNICORN to the lib path)", int(rc))
		}
	})
	return loadOnce.err
}

// callback registry: cbid -> registration; C trampolines echo cbid back.
var (
	cbMu  sync.Mutex
	cbSeq uint64
	cbReg = map[uint64]*hookReg{}
)

type hookReg struct {
	be    *unicornBackend
	code  CodeHookFunc
	intr  InterruptHookFunc
	mem   func(Backend, int, uint64, int, int64) bool
	memrd func(Backend, uint64, int)
	memwr func(Backend, uint64, int, int64)
}

func registerCB(h *hookReg) uint64 {
	cbMu.Lock()
	defer cbMu.Unlock()
	cbSeq++
	cbReg[cbSeq] = h
	return cbSeq
}
func unregisterCB(id uint64) { cbMu.Lock(); delete(cbReg, id); cbMu.Unlock() }
func lookupCB(id uint64) *hookReg {
	cbMu.Lock()
	defer cbMu.Unlock()
	return cbReg[id]
}

//export goCodeHook
func goCodeHook(cbid C.uint64_t, addr C.uint64_t, size C.uint32_t) {
	e := lookupCB(uint64(cbid))
	if e == nil || e.code == nil {
		return
	}
	defer guardHook(e.be, "code")
	e.code(e.be, uint64(addr), uint32(size))
}

//export goIntrHook
func goIntrHook(cbid C.uint64_t, intno C.uint32_t) {
	e := lookupCB(uint64(cbid))
	if e == nil || e.intr == nil {
		return
	}
	defer guardHook(e.be, "interrupt")
	e.intr(e.be, uint32(intno))
}

//export goMemHook
func goMemHook(cbid C.uint64_t, typ C.int, addr C.uint64_t, size C.int, value C.int64_t) C.int {
	e := lookupCB(uint64(cbid))
	if e == nil {
		return 0
	}
	defer guardHook(e.be, "memory")
	if e.memrd != nil { // valid-read hook (ranged); return value ignored by unicorn
		e.memrd(e.be, uint64(addr), int(size))
		return 0
	}
	if e.memwr != nil { // valid-write hook (ranged); value = bytes being written
		e.memwr(e.be, uint64(addr), int(size), int64(value))
		return 0
	}
	if e.mem == nil {
		return 0
	}
	if e.mem(e.be, int(typ), uint64(addr), int(size), int64(value)) {
		return 1
	}
	return 0
}

func init() { Register("unicorn", newUnicornBackend) }

type unicornBackend struct {
	e   *C.ucs_engine
	cbs []uint64

	// Unicorn decides at translation time whether a block calls code/memory
	// hooks, so a hook added after a block was translated never fires there —
	// e.g. HookAddr or a tracer installed on a warm emulator sees nothing of the
	// code the previous call already ran. Adding a hook therefore flushes the TB
	// cache. Flushing from inside a hook callback (a TB may be mid-execution) is
	// not safe, so while the engine runs the flush is deferred to the next
	// top-level Start.
	depth        atomic.Int32 // nested Start/StartCount calls in progress
	pendingFlush atomic.Bool
}

// CodeHooksSupported: unicorn calls code hooks per instruction.
func (b *unicornBackend) CodeHooksSupported() bool { return true }

// hookAdded makes a newly added code/memory hook visible to already-translated
// code (see the depth field).
func (b *unicornBackend) hookAdded() {
	if b.depth.Load() != 0 {
		b.pendingFlush.Store(true)
		return
	}
	_ = b.FlushCache()
}

func (b *unicornBackend) start(begin, until, count uint64) C.uc_err {
	if b.depth.Add(1) == 1 && b.pendingFlush.Swap(false) {
		_ = b.FlushCache()
	}
	defer b.depth.Add(-1)
	return C.ucs_emu_start(b.e, C.uint64_t(begin), C.uint64_t(until), 0, C.size_t(count))
}

func newUnicornBackend() (Backend, error) {
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	var cerr C.uc_err
	e := C.ucs_new(&cerr)
	if e == nil {
		return nil, ucErr("ucs_new", cerr)
	}
	return &unicornBackend{e: e}, nil
}

func ucErr(op string, e C.uc_err) error {
	return fmt.Errorf("emu: %s: %s", op, C.GoString(C.ucs_strerror(e)))
}

var ucXRegs = [31]C.int{
	C.UC_ARM64_REG_X0, C.UC_ARM64_REG_X1, C.UC_ARM64_REG_X2, C.UC_ARM64_REG_X3,
	C.UC_ARM64_REG_X4, C.UC_ARM64_REG_X5, C.UC_ARM64_REG_X6, C.UC_ARM64_REG_X7,
	C.UC_ARM64_REG_X8, C.UC_ARM64_REG_X9, C.UC_ARM64_REG_X10, C.UC_ARM64_REG_X11,
	C.UC_ARM64_REG_X12, C.UC_ARM64_REG_X13, C.UC_ARM64_REG_X14, C.UC_ARM64_REG_X15,
	C.UC_ARM64_REG_X16, C.UC_ARM64_REG_X17, C.UC_ARM64_REG_X18, C.UC_ARM64_REG_X19,
	C.UC_ARM64_REG_X20, C.UC_ARM64_REG_X21, C.UC_ARM64_REG_X22, C.UC_ARM64_REG_X23,
	C.UC_ARM64_REG_X24, C.UC_ARM64_REG_X25, C.UC_ARM64_REG_X26, C.UC_ARM64_REG_X27,
	C.UC_ARM64_REG_X28, C.UC_ARM64_REG_X29, C.UC_ARM64_REG_X30,
}

var ucDRegs = [8]C.int{
	C.UC_ARM64_REG_D0, C.UC_ARM64_REG_D1, C.UC_ARM64_REG_D2, C.UC_ARM64_REG_D3,
	C.UC_ARM64_REG_D4, C.UC_ARM64_REG_D5, C.UC_ARM64_REG_D6, C.UC_ARM64_REG_D7,
}

func regMap(r Reg) C.int {
	switch {
	case r >= RegX0 && r <= RegX30:
		return ucXRegs[r-RegX0]
	case r == RegSP:
		return C.UC_ARM64_REG_SP
	case r == RegPC:
		return C.UC_ARM64_REG_PC
	case r == RegNZCV:
		return C.UC_ARM64_REG_NZCV
	case r == RegTPIDR_EL0:
		return C.UC_ARM64_REG_TPIDR_EL0
	case r >= RegD0 && r <= RegD7:
		return ucDRegs[r-RegD0]
	default:
		return C.UC_ARM64_REG_INVALID
	}
}

func (b *unicornBackend) RegRead(r Reg) (uint64, error) {
	var v C.uint64_t
	if e := C.ucs_reg_read(b.e, regMap(r), &v); e != C.UC_ERR_OK {
		return 0, ucErr("reg_read", e)
	}
	return uint64(v), nil
}

func (b *unicornBackend) RegWrite(r Reg, val uint64) error {
	if e := C.ucs_reg_write(b.e, regMap(r), C.uint64_t(val)); e != C.UC_ERR_OK {
		return ucErr("reg_write", e)
	}
	return nil
}

func (b *unicornBackend) ReadGPRegs() ([34]uint64, error) {
	var out [34]uint64
	if e := C.ucs_read_gpregs(b.e, (*C.uint64_t)(unsafe.Pointer(&out[0]))); e != C.UC_ERR_OK {
		return out, ucErr("read_gpregs", e)
	}
	return out, nil
}

func (b *unicornBackend) ReadVecRegs() ([32][2]uint64, error) {
	var out [32][2]uint64
	if e := C.ucs_read_vecregs(b.e, (*C.uint64_t)(unsafe.Pointer(&out[0][0]))); e != C.UC_ERR_OK {
		return out, ucErr("read_vecregs", e)
	}
	return out, nil
}

func (b *unicornBackend) MemMap(addr, size uint64, prot int) error {
	if e := C.ucs_mem_map(b.e, C.uint64_t(addr), C.size_t(size), C.uint32_t(prot)); e != C.UC_ERR_OK {
		return ucErr("mem_map", e)
	}
	return nil
}

func (b *unicornBackend) MemUnmap(addr, size uint64) error {
	if e := C.ucs_mem_unmap(b.e, C.uint64_t(addr), C.size_t(size)); e != C.UC_ERR_OK {
		return ucErr("mem_unmap", e)
	}
	return nil
}

func (b *unicornBackend) MemProtect(addr, size uint64, prot int) error {
	if e := C.ucs_mem_protect(b.e, C.uint64_t(addr), C.size_t(size), C.uint32_t(prot)); e != C.UC_ERR_OK {
		return ucErr("mem_protect", e)
	}
	return nil
}

func (b *unicornBackend) MemWrite(addr uint64, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if e := C.ucs_mem_write(b.e, C.uint64_t(addr), unsafe.Pointer(&data[0]), C.size_t(len(data))); e != C.UC_ERR_OK {
		return ucErr("mem_write", e)
	}
	return nil
}

func (b *unicornBackend) MemRead(addr uint64, size uint64) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}
	if size > MaxMemReadLen {
		return nil, fmt.Errorf("mem_read @0x%x: size %d exceeds MaxMemReadLen (%d)", addr, size, uint64(MaxMemReadLen))
	}
	buf := make([]byte, size)
	if e := C.ucs_mem_read(b.e, C.uint64_t(addr), unsafe.Pointer(&buf[0]), C.size_t(size)); e != C.UC_ERR_OK {
		return nil, ucErr("mem_read", e)
	}
	return buf, nil
}

func (b *unicornBackend) HookCode(start, end uint64, fn CodeHookFunc) (HookHandle, error) {
	id := registerCB(&hookReg{be: b, code: fn})
	var hh C.uint64_t
	if e := C.ucs_hook_code(b.e, &hh, C.uint64_t(start), C.uint64_t(end), C.uint64_t(id)); e != C.UC_ERR_OK {
		unregisterCB(id)
		return nil, ucErr("hook_code", e)
	}
	b.cbs = append(b.cbs, id)
	b.hookAdded()
	return &ucHook{b, uint64(hh), id}, nil
}

func (b *unicornBackend) HookInterrupt(fn InterruptHookFunc) (HookHandle, error) {
	id := registerCB(&hookReg{be: b, intr: fn})
	var hh C.uint64_t
	if e := C.ucs_hook_intr(b.e, &hh, C.uint64_t(id)); e != C.UC_ERR_OK {
		unregisterCB(id)
		return nil, ucErr("hook_intr", e)
	}
	b.cbs = append(b.cbs, id)
	return &ucHook{b, uint64(hh), id}, nil
}

func (b *unicornBackend) HookMemInvalid(fn func(Backend, int, uint64, int, int64) bool) (HookHandle, error) {
	id := registerCB(&hookReg{be: b, mem: fn})
	var hh C.uint64_t
	if e := C.ucs_hook_mem_invalid(b.e, &hh, C.uint64_t(id)); e != C.UC_ERR_OK {
		unregisterCB(id)
		return nil, ucErr("hook_mem", e)
	}
	b.cbs = append(b.cbs, id)
	return &ucHook{b, uint64(hh), id}, nil
}

func (b *unicornBackend) HookMemRead(start, end uint64, fn func(Backend, uint64, int)) (HookHandle, error) {
	id := registerCB(&hookReg{be: b, memrd: fn})
	var hh C.uint64_t
	if e := C.ucs_hook_mem_read(b.e, &hh, C.uint64_t(start), C.uint64_t(end), C.uint64_t(id)); e != C.UC_ERR_OK {
		unregisterCB(id)
		return nil, ucErr("hook_mem_read", e)
	}
	b.cbs = append(b.cbs, id)
	b.hookAdded()
	return &ucHook{b, uint64(hh), id}, nil
}

func (b *unicornBackend) HookMemWrite(start, end uint64, fn func(Backend, uint64, int, int64)) (HookHandle, error) {
	id := registerCB(&hookReg{be: b, memwr: fn})
	var hh C.uint64_t
	if e := C.ucs_hook_mem_write(b.e, &hh, C.uint64_t(start), C.uint64_t(end), C.uint64_t(id)); e != C.UC_ERR_OK {
		unregisterCB(id)
		return nil, ucErr("hook_mem_write", e)
	}
	b.cbs = append(b.cbs, id)
	b.hookAdded()
	return &ucHook{b, uint64(hh), id}, nil
}

func (b *unicornBackend) Start(begin, until uint64) error {
	if e := b.start(begin, until, 0); e != C.UC_ERR_OK {
		return ucErr("emu_start", e)
	}
	return nil
}

func (b *unicornBackend) FastCall(addr, until uint64, args []uint64) (uint64, uint64, error) {
	if b.depth.Add(1) == 1 && b.pendingFlush.Swap(false) {
		_ = b.FlushCache()
	}
	defer b.depth.Add(-1)
	var aptr *C.uint64_t
	n := len(args)
	if n > 8 {
		n = 8
	}
	if n > 0 {
		aptr = (*C.uint64_t)(unsafe.Pointer(&args[0]))
	}
	var x0, pc C.uint64_t
	if e := C.ucs_fast_call(b.e, C.uint64_t(addr), C.uint64_t(until), aptr, C.int(n), &x0, &pc); e != C.UC_ERR_OK {
		return uint64(x0), uint64(pc), ucErr("emu_start", e)
	}
	return uint64(x0), uint64(pc), nil
}

func (b *unicornBackend) StartCount(begin, until, count uint64) error {
	if e := b.start(begin, until, count); e != C.UC_ERR_OK {
		return ucErr("emu_start", e)
	}
	return nil
}

func (b *unicornBackend) Stop() error {
	if e := C.ucs_emu_stop(b.e); e != C.UC_ERR_OK {
		return ucErr("emu_stop", e)
	}
	return nil
}

// ucContext wraps a uc_context* (engine-allocated full CPU snapshot).
type ucContext struct {
	b   *unicornBackend
	ptr unsafe.Pointer
}

func (c *ucContext) Free() error {
	if c.ptr != nil {
		C.ucs_context_free(c.b.e, c.ptr)
		c.ptr = nil
	}
	return nil
}

func (b *unicornBackend) SaveContext() (CPUContext, error) {
	var cerr C.uc_err
	p := C.ucs_context_alloc(b.e, &cerr)
	if p == nil || cerr != C.UC_ERR_OK {
		return nil, ucErr("context_alloc", cerr)
	}
	if e := C.ucs_context_save(b.e, p); e != C.UC_ERR_OK {
		C.ucs_context_free(b.e, p)
		return nil, ucErr("context_save", e)
	}
	return &ucContext{b: b, ptr: p}, nil
}

func (b *unicornBackend) RestoreContext(ctx CPUContext) error {
	c, ok := ctx.(*ucContext)
	if !ok || c.ptr == nil {
		return fmt.Errorf("emu: invalid CPU context")
	}
	if e := C.ucs_context_restore(b.e, c.ptr); e != C.UC_ERR_OK {
		return ucErr("context_restore", e)
	}
	return nil
}

func (b *unicornBackend) FlushCache() error {
	if b.depth.Load() != 0 {
		b.pendingFlush.Store(true)
		return nil
	}
	if e := C.ucs_flush_tb(b.e); e != C.UC_ERR_OK {
		return ucErr("flush_tb", e)
	}
	return nil
}

func (b *unicornBackend) Close() error {
	for _, id := range b.cbs {
		unregisterCB(id)
	}
	if b.e != nil {
		C.ucs_free(b.e)
		b.e = nil
	}
	return nil
}

type ucHook struct {
	b  *unicornBackend
	hh uint64
	id uint64
}

func (h *ucHook) Remove() error {
	unregisterCB(h.id)
	if e := C.ucs_hook_del(h.b.e, C.uint64_t(h.hh)); e != C.UC_ERR_OK {
		return ucErr("hook_del", e)
	}
	return nil
}
