package emulator

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"

	"github.com/sisi0318/gonidbg/internal/arm64"
	"github.com/sisi0318/gonidbg/internal/emu"
)

// Guest memory protection bits (mirror the CPU backend's UC_PROT_*).
const (
	ProtNone  = emu.ProtNone
	ProtRead  = emu.ProtRead
	ProtWrite = emu.ProtWrite
	ProtExec  = emu.ProtExec
	ProtAll   = emu.ProtAll
)

// Alloc maps a fresh guest region with the given protection and returns its base.
func (e *Emulator) Alloc(size uint64, prot int) uint64 {
	a := e.mem.Mmap(size, prot, "alloc")
	_ = e.be.MemMap(a, (size+0xfff)&^0xfff, prot)
	return a
}

// Malloc maps a fresh read/write guest region and returns its base.
func (e *Emulator) Malloc(size uint64) uint64 { return e.Alloc(size, ProtRead|ProtWrite) }

// Free unmaps a guest region previously allocated at base addr via Alloc,
// Malloc, WriteScratch, or WriteCStringAlloc, returning its virtual address
// pages to the arena free-gap pool for reuse. Returns true if freed.
func (e *Emulator) Free(addr uint64) bool {
	if addr == 0 || e.closed() {
		return false
	}
	r, ok := e.mem.Find(addr)
	if !ok || r.Addr != addr {
		return false
	}
	e.mem.Munmap(r.Addr, r.Size)
	_ = e.be.MemUnmap(r.Addr, r.Size)
	return true
}

// WriteScratch copies bytes into a fresh RW region and returns the address.
func (e *Emulator) WriteScratch(data []byte) uint64 {
	a := e.Alloc(uint64(len(data))+16, ProtRead|ProtWrite)
	_ = e.be.MemWrite(a, data)
	return a
}

// WriteBytes writes raw bytes to guest memory at addr.
func (e *Emulator) WriteBytes(addr uint64, data []byte) error {
	if e.patchable && !e.codeTouched && e.readOnlyAt(addr) {
		e.codeTouched = true
	}
	return e.be.MemWrite(addr, data)
}

// readOnlyAt reports whether addr is in a module segment mapped without write
// permission.
func (e *Emulator) readOnlyAt(addr uint64) bool {
	m := e.ModuleAt(addr)
	if m == nil {
		return false
	}
	for _, s := range m.Img.Segments {
		if rel := addr - m.Base; rel >= pageDown(s.Vaddr) && rel < pageUp(s.Vaddr+s.MemSz) {
			return s.Flags&elf.PF_W == 0
		}
	}
	return false
}

// ReadBytes reads n bytes from guest memory at addr.
func (e *Emulator) ReadBytes(addr, n uint64) ([]byte, error) { return e.be.MemRead(addr, n) }

// WriteCString writes s followed by a NUL terminator at addr.
func (e *Emulator) WriteCString(addr uint64, s string) error {
	return e.WriteBytes(addr, append([]byte(s), 0))
}

// WriteCStringAlloc allocates a region, writes s+NUL, and returns its address.
func (e *Emulator) WriteCStringAlloc(s string) uint64 { return e.WriteScratch(append([]byte(s), 0)) }

// ReadU8 / ReadU16 / ReadU32 / ReadU64 read little-endian integers from guest memory.
func (e *Emulator) ReadU8(addr uint64) (uint8, error) {
	b, err := e.be.MemRead(addr, 1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (e *Emulator) ReadU16(addr uint64) (uint16, error) {
	b, err := e.be.MemRead(addr, 2)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(b), nil
}

func (e *Emulator) ReadU32(addr uint64) (uint32, error) {
	b, err := e.be.MemRead(addr, 4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (e *Emulator) ReadU64(addr uint64) (uint64, error) {
	b, err := e.be.MemRead(addr, 8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}

// WriteU8 / WriteU16 / WriteU32 / WriteU64 write little-endian integers to guest memory.
func (e *Emulator) WriteU8(addr uint64, v uint8) error {
	return e.WriteBytes(addr, []byte{v})
}

func (e *Emulator) WriteU16(addr uint64, v uint16) error {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	return e.WriteBytes(addr, b[:])
}

func (e *Emulator) WriteU32(addr uint64, v uint32) error {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return e.WriteBytes(addr, b[:])
}

func (e *Emulator) WriteU64(addr uint64, v uint64) error {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return e.WriteBytes(addr, b[:])
}

// ReadCStr reads a NUL-terminated string from guest memory.
func (e *Emulator) ReadCStr(addr uint64) (string, error) {
	if addr == 0 {
		return "", nil
	}
	var out []byte
	for {
		// Never read across a page boundary in one go: the string may end on
		// this page while the next one is unmapped, and a read that touches an
		// unmapped page fails as a whole. Fixed 64-byte reads did exactly that
		// for any string within 64 bytes of the end of a mapping.
		cur := addr + uint64(len(out))
		b, err := e.be.MemRead(cur, min(256, 0x1000-cur&0xfff))
		if err != nil {
			if len(out) > 0 {
				return string(out), nil
			}
			return "", err
		}
		if i := bytes.IndexByte(b, 0); i >= 0 {
			return string(append(out, b[:i]...)), nil
		}
		out = append(out, b...)
		if len(out) > 1<<20 {
			return string(out), nil
		}
	}
}

// ReadCString is an alias for ReadCStr (unidbg-style naming).
func (e *Emulator) ReadCString(addr uint64) (string, error) { return e.ReadCStr(addr) }

// ---- disassembly -----------------------------------------------------------

// DisasmInsn is one disassembled AArch64 instruction from guest memory.
type DisasmInsn struct {
	Addr   uint64
	Raw    uint32
	Text   string
	Symbol string
}

func (d DisasmInsn) String() string {
	return fmt.Sprintf("0x%08x (%s): %08x  %s", d.Addr, d.Symbol, d.Raw, d.Text)
}

// Disasm disassembles count AArch64 instructions starting at guest addr using
// gonidbg's built-in pure-Go disassembler.
func (e *Emulator) Disasm(addr uint64, count int) ([]DisasmInsn, error) {
	if e.closed() {
		return nil, errClosed
	}
	if count <= 0 {
		return nil, nil
	}
	rawBytes, err := e.be.MemRead(addr, uint64(count)*4)
	if err != nil {
		return nil, err
	}
	out := make([]DisasmInsn, 0, count)
	for i := 0; i+4 <= len(rawBytes); i += 4 {
		pc := addr + uint64(i)
		w := binary.LittleEndian.Uint32(rawBytes[i : i+4])
		out = append(out, DisasmInsn{
			Addr:   pc,
			Raw:    w,
			Text:   arm64.Disasm(w, pc),
			Symbol: e.NearestSym(pc),
		})
	}
	return out, nil
}

// ---- function replacement (native hook) -----------------------------------

// Hook is the context passed to Replace and inline Hook* callbacks.
type Hook struct{ e *Emulator }

// Emu returns the emulator, for memory access inside a hook callback.
func (h *Hook) Emu() *Emulator { return h.e }

// Arg returns integer argument / register Xi (0-based, X0..X7).
func (h *Hook) Arg(i int) uint64 {
	if i < 0 || i > 7 {
		return 0
	}
	v, _ := h.e.be.RegRead(emu.RegX0 + emu.Reg(i))
	return v
}

// Reg returns register Xi for any i in 0..30 (plus 31=SP, 32=PC, 33=NZCV).
func (h *Hook) Reg(i int) uint64 {
	switch {
	case i >= 0 && i <= 30:
		v, _ := h.e.be.RegRead(emu.RegX0 + emu.Reg(i))
		return v
	case i == 31:
		v, _ := h.e.be.RegRead(emu.RegSP)
		return v
	case i == 32:
		v, _ := h.e.be.RegRead(emu.RegPC)
		return v
	case i == 33:
		v, _ := h.e.be.RegRead(emu.RegNZCV)
		return v
	default:
		return 0
	}
}

// SetReg writes register Xi for any i in 0..30 (plus 31=SP, 32=PC, 33=NZCV).
func (h *Hook) SetReg(i int, v uint64) {
	switch {
	case i >= 0 && i <= 30:
		_ = h.e.be.RegWrite(emu.RegX0+emu.Reg(i), v)
	case i == 31:
		h.e.topSPValid = false
		_ = h.e.be.RegWrite(emu.RegSP, v)
	case i == 32:
		_ = h.e.be.RegWrite(emu.RegPC, v)
	case i == 33:
		_ = h.e.be.RegWrite(emu.RegNZCV, v)
	}
}

// SetArg sets register Xi (0..7) — e.g. to rewrite an argument from an inline hook.
func (h *Hook) SetArg(i int, v uint64) {
	if i >= 0 && i <= 7 {
		_ = h.e.be.RegWrite(emu.RegX0+emu.Reg(i), v)
	}
}

// PC / SP / LR read those registers.
func (h *Hook) PC() uint64 { v, _ := h.e.be.RegRead(emu.RegPC); return v }
func (h *Hook) SP() uint64 { v, _ := h.e.be.RegRead(emu.RegSP); return v }
func (h *Hook) LR() uint64 { v, _ := h.e.be.RegRead(emu.RegLR); return v }

// SetPC redirects execution (e.g. skip an instruction, jump elsewhere).
func (h *Hook) SetPC(v uint64) { _ = h.e.be.RegWrite(emu.RegPC, v) }

// Return short-circuits the hooked function from an inline HookAddr callback by
// writing ret to X0 and jumping immediately to LR.
func (h *Hook) Return(ret uint64) {
	_ = h.e.be.RegWrite(emu.RegX0, ret)
	_ = h.e.be.RegWrite(emu.RegPC, h.LR())
}

// ReplaceFunc is a Go stand-in for a native function; its return value is X0.
type ReplaceFunc func(h *Hook) uint64

// Replace makes calls to the function at addr run fn instead (the entry is
// overwritten with an `svc #0; ret` trampoline, preserving the original 8 bytes
// so Unreplace can restore the native implementation). Works across all three
// CPU backends (interp, unicorn, dynarmic).
func (e *Emulator) Replace(addr uint64, fn ReplaceFunc) {
	e.linkTouched()
	if _, already := e.origBytes[addr]; !already {
		if old, err := e.be.MemRead(addr, 8); err == nil && len(old) == 8 {
			cp := make([]byte, 8)
			copy(cp, old)
			e.origBytes[addr] = cp
		}
	}
	e.replaced[addr] = func(em *Emulator, b emu.Backend) {
		ret := fn(&Hook{em})
		_ = b.RegWrite(emu.RegX0, ret)
	}
	_ = e.WriteBytes(addr, []byte{0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6})
	_ = e.be.FlushCache()
}

// ReplaceSymbol is Replace by exported symbol name.
func (e *Emulator) ReplaceSymbol(name string, fn ReplaceFunc) error {
	addr, ok := e.Sym(name)
	if !ok {
		return fmt.Errorf("symbol %q not found", name)
	}
	e.Replace(addr, fn)
	return nil
}

// Unreplace removes a Replace hook at addr and restores the original 8 bytes of
// guest code (or canonical host stub). Returns true if a hook was removed.
func (e *Emulator) Unreplace(addr uint64) bool {
	if _, ok := e.replaced[addr]; !ok {
		return false
	}
	e.linkTouched()
	delete(e.replaced, addr)
	if orig, ok := e.origBytes[addr]; ok {
		_ = e.WriteBytes(addr, orig)
		delete(e.origBytes, addr)
		_ = e.be.FlushCache()
	}
	return true
}

// UnreplaceSymbol removes a Replace hook by exported symbol name.
func (e *Emulator) UnreplaceSymbol(name string) error {
	addr, ok := e.Sym(name)
	if !ok {
		return fmt.Errorf("symbol %q not found", name)
	}
	if !e.Unreplace(addr) {
		return fmt.Errorf("symbol %q is not replaced", name)
	}
	return nil
}

// ---- inline hooks ----------------------------------------------------------

// installedHook is an entry of Emulator.hooks.
type installedHook struct{ h emu.HookHandle }

// trackHook records h as installed and returns the function that removes it,
// which may be called more than once.
func (e *Emulator) trackHook(h emu.HookHandle) (remove func()) {
	if e.hooks == nil {
		e.hooks = map[*installedHook]struct{}{}
	}
	ih := &installedHook{h}
	e.hooks[ih] = struct{}{}
	return func() { e.removeHook(ih) }
}

func (e *Emulator) removeHook(ih *installedHook) {
	if _, ok := e.hooks[ih]; !ok || e.closed() {
		return
	}
	delete(e.hooks, ih)
	_ = ih.h.Remove()
}

// HookAddr installs an inline hook that fires every time guest PC reaches addr
// (mid-function, not just at the entry like Replace). Supported on interp and
// unicorn backends.
func (e *Emulator) HookAddr(addr uint64, fn func(h *Hook)) (func(), error) {
	if !emu.HasCodeHooks(e.be) {
		return nil, fmt.Errorf("HookAddr: inline hooks need an engine with per-instruction hooks (current %q); use Replace for entry hooks", e.engine)
	}
	h, err := e.be.HookCode(addr, addr, func(b emu.Backend, a uint64, size uint32) {
		fn(&Hook{e})
	})
	if err != nil {
		return nil, err
	}
	return e.trackHook(h), nil
}

// HookSymbol is HookAddr by exported symbol name.
func (e *Emulator) HookSymbol(name string, fn func(h *Hook)) (func(), error) {
	addr, ok := e.Sym(name)
	if !ok {
		return nil, fmt.Errorf("symbol %q not found", name)
	}
	return e.HookAddr(addr, fn)
}

// lastOf turns the end of a range [start, end) into the inclusive bound the
// engines use. start > end is their notation for "everywhere" and stays as is.
func lastOf(start, end uint64) uint64 {
	if end > start {
		return end - 1
	}
	return end
}

// HookRange installs a per-instruction hook over [start,end); fn gets the Hook
// and the current PC. Supported on interp and unicorn backends.
func (e *Emulator) HookRange(start, end uint64, fn func(h *Hook, addr uint64)) (func(), error) {
	if !emu.HasCodeHooks(e.be) {
		return nil, fmt.Errorf("HookRange needs an engine with per-instruction hooks (current %q)", e.engine)
	}
	h, err := e.be.HookCode(start, lastOf(start, end), func(b emu.Backend, a uint64, size uint32) {
		fn(&Hook{e}, a)
	})
	if err != nil {
		return nil, err
	}
	return e.trackHook(h), nil
}

// HookMemRead fires on every valid memory READ in [start,end].
func (e *Emulator) HookMemRead(start, end uint64, fn func(h *Hook, addr uint64, size int)) (func(), error) {
	if !emu.HasCodeHooks(e.be) {
		return nil, fmt.Errorf("HookMemRead needs an engine with memory hooks (current %q)", e.engine)
	}
	h, err := e.be.HookMemRead(start, end, func(b emu.Backend, addr uint64, size int) {
		fn(&Hook{e}, addr, size)
	})
	if err != nil {
		return nil, err
	}
	return e.trackHook(h), nil
}

// HookMemWrite fires on every valid memory WRITE in [start,end].
func (e *Emulator) HookMemWrite(start, end uint64, fn func(h *Hook, addr uint64, size int, value int64)) (func(), error) {
	if !emu.HasCodeHooks(e.be) {
		return nil, fmt.Errorf("HookMemWrite needs an engine with memory hooks (current %q)", e.engine)
	}
	h, err := e.be.HookMemWrite(start, end, func(b emu.Backend, addr uint64, size int, value int64) {
		fn(&Hook{e}, addr, size, value)
	})
	if err != nil {
		return nil, err
	}
	return e.trackHook(h), nil
}

// ---- tracing ---------------------------------------------------------------

// Trace prints every executed instruction's PC (with nearest symbol and
// disassembly) in [start,end). Returns a remover.
func (e *Emulator) Trace(start, end uint64) (func(), error) {
	if !emu.HasCodeHooks(e.be) {
		return nil, fmt.Errorf("Trace needs an engine with per-instruction hooks (current %q)", e.engine)
	}
	h, err := e.be.HookCode(start, lastOf(start, end), func(b emu.Backend, addr uint64, size uint32) {
		if raw, ok := e.insnAt(addr); ok {
			fmt.Printf("[trace] 0x%x  %-32s  %08x  %s\n", addr, e.NearestSym(addr), raw, arm64.Disasm(raw, addr))
		} else {
			fmt.Printf("[trace] 0x%x  %s\n", addr, e.NearestSym(addr))
		}
	})
	if err != nil {
		return nil, err
	}
	return e.trackHook(h), nil
}
