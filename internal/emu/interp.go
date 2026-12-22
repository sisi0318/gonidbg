// Pure-Go CPU backend: emu.Backend over the internal/arm64 interpreter.
//
// Unlike the unicorn and dynarmic backends this file carries no build tag and
// no cgo, so it is compiled into every build and a plain
//
//	CGO_ENABLED=0 go build ./...
//
// produces a binary that can actually run guest code. It registers as engine
// "interp"; the other two are preferred when compiled in (see registry.go).
package emu

import (
	"fmt"

	"github.com/sisi0318/gonidbg/internal/arm64"
)

func init() { Register("interp", newInterpBackend) }

type interpBackend struct {
	c *arm64.CPU
}

func newInterpBackend() (Backend, error) { return &interpBackend{c: arm64.New()}, nil }

// CodeHooksSupported: the interpreter calls code hooks per instruction.
func (b *interpBackend) CodeHooksSupported() bool { return true }

func (b *interpBackend) RegRead(r Reg) (uint64, error) {
	c := b.c
	switch {
	case r >= RegX0 && r <= RegX30:
		return c.X(int(r - RegX0)), nil
	case r == RegSP:
		return c.SP(), nil
	case r == RegPC:
		return c.PC, nil
	case r == RegNZCV:
		return uint64(c.NZCV), nil
	case r == RegTPIDR_EL0:
		return c.TPIDR, nil
	case r >= RegD0 && r <= RegD7:
		return c.V[r-RegD0][0], nil
	}
	return 0, fmt.Errorf("emu(interp): reg_read: bad register id %d", int(r))
}

func (b *interpBackend) RegWrite(r Reg, val uint64) error {
	c := b.c
	switch {
	case r >= RegX0 && r <= RegX30:
		c.SetX(int(r-RegX0), val)
	case r == RegSP:
		c.SetSP(val)
	case r == RegPC:
		c.PC = val
	case r == RegNZCV:
		c.NZCV = uint32(val) & 0xf0000000
	case r == RegTPIDR_EL0:
		c.TPIDR = val
	case r >= RegD0 && r <= RegD7:
		c.V[r-RegD0] = arm64.Vec{val, 0}
	default:
		return fmt.Errorf("emu(interp): reg_write: bad register id %d", int(r))
	}
	return nil
}

func (b *interpBackend) ReadVecRegs() ([32][2]uint64, error) {
	var out [32][2]uint64
	for i, v := range b.c.V {
		out[i] = [2]uint64{v[0], v[1]}
	}
	return out, nil
}

func (b *interpBackend) ReadGPRegs() ([34]uint64, error) {
	return b.c.ReadGPRegs(), nil
}

func (b *interpBackend) MemMap(addr, size uint64, prot int) error {
	return b.c.Mem.Map(addr, size, prot)
}

func (b *interpBackend) MemUnmap(addr, size uint64) error { return b.c.Mem.Unmap(addr, size) }

func (b *interpBackend) MemProtect(addr, size uint64, prot int) error {
	return b.c.Mem.Protect(addr, size, prot)
}

func (b *interpBackend) MemWrite(addr uint64, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	return b.c.Mem.HostWrite(addr, data)
}

func (b *interpBackend) MemRead(addr uint64, size uint64) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}
	if size > MaxMemReadLen {
		return nil, fmt.Errorf("mem_read @0x%x: size %d exceeds MaxMemReadLen (%d)", addr, size, uint64(MaxMemReadLen))
	}
	buf := make([]byte, size)
	if err := b.c.Mem.HostRead(addr, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// Hook callbacks are wrapped in guardHook so a panic in a syscall or JNI
// handler stops emulation and surfaces as a failed call, exactly as it does on
// the cgo backends (where an unguarded panic would abort the process).
func (b *interpBackend) HookCode(start, end uint64, fn CodeHookFunc) (HookHandle, error) {
	rm := b.c.AddCodeHook(start, end, func(addr uint64, size uint32) {
		defer guardHook(b, "code")
		fn(b, addr, size)
	})
	return funcHook(rm), nil
}

func (b *interpBackend) HookInterrupt(fn InterruptHookFunc) (HookHandle, error) {
	rm := b.c.AddInterruptHook(func(intno uint32) {
		defer guardHook(b, "interrupt")
		fn(b, intno)
	})
	return funcHook(rm), nil
}

func (b *interpBackend) HookMemInvalid(fn func(Backend, int, uint64, int, int64) bool) (HookHandle, error) {
	rm := b.c.Mem.AddInvalidHook(func(kind int, addr uint64, size int, value int64) (handled bool) {
		defer guardHook(b, "memory")
		return fn(b, kind, addr, size, value)
	})
	return funcHook(rm), nil
}

func (b *interpBackend) HookMemRead(start, end uint64, fn func(Backend, uint64, int)) (HookHandle, error) {
	rm := b.c.Mem.AddReadHook(start, end, func(addr uint64, size int, _ int64) {
		defer guardHook(b, "memory")
		fn(b, addr, size)
	})
	return funcHook(rm), nil
}

func (b *interpBackend) HookMemWrite(start, end uint64, fn func(Backend, uint64, int, int64)) (HookHandle, error) {
	rm := b.c.Mem.AddWriteHook(start, end, func(addr uint64, size int, value int64) {
		defer guardHook(b, "memory")
		fn(b, addr, size, value)
	})
	return funcHook(rm), nil
}

func (b *interpBackend) Start(begin, until uint64) error { return b.StartCount(begin, until, 0) }

func (b *interpBackend) FastCall(addr, until uint64, args []uint64) (uint64, uint64, error) {
	c := b.c
	n := len(args)
	if n > 8 {
		n = 8
	}
	for i := 0; i < n; i++ {
		c.SetX(i, args[i])
	}
	c.SetX(30, until)
	c.PC = addr
	if err := c.Run(until, 0); err != nil {
		return 0, c.PC, fmt.Errorf("emu(interp): %w", err)
	}
	return c.X(0), c.PC, nil
}

func (b *interpBackend) StartCount(begin, until, count uint64) error {
	b.c.PC = begin
	if err := b.c.Run(until, count); err != nil {
		return fmt.Errorf("emu(interp): %w", err)
	}
	return nil
}

// StartSlice implements SliceRunner.
func (b *interpBackend) StartSlice(begin, until, count uint64) (expired bool, err error) {
	first := b.c.InsnCount()
	err = b.StartCount(begin, until, count)
	return err == nil && b.c.PC != until && b.c.InsnCount()-first >= count, err
}

func (b *interpBackend) Stop() error { b.c.Stop(); return nil }

type interpContext struct{ x *arm64.Context }

func (c *interpContext) Free() error { c.x = nil; return nil }

func (b *interpBackend) SaveContext() (CPUContext, error) {
	return &interpContext{x: b.c.SaveContext()}, nil
}

func (b *interpBackend) RestoreContext(ctx CPUContext) error {
	c, ok := ctx.(*interpContext)
	if !ok || c.x == nil {
		return fmt.Errorf("emu(interp): invalid CPU context")
	}
	b.c.RestoreContext(c.x)
	return nil
}

type interpMemSnap struct{ s *arm64.MemSnapshot }

func (m *interpMemSnap) Free() { m.s = nil }

func (b *interpBackend) SnapshotMem() (MemSnapshot, error) {
	return &interpMemSnap{s: b.c.Mem.SnapshotPages()}, nil
}

func (b *interpBackend) RestoreMem(ms MemSnapshot) error {
	im, ok := ms.(*interpMemSnap)
	if !ok || im.s == nil {
		return fmt.Errorf("emu(interp): invalid memory snapshot")
	}
	b.c.Mem.RestorePages(im.s)
	return nil
}

// FlushCache drops every decoded instruction. The interpreter also drops them
// automatically on any write to the page they came from, so this is only
// needed to match the other backends' contract.
func (b *interpBackend) FlushCache() error { b.c.Mem.DropCode(); return nil }

// Close releases the guest address space and the decoded instructions. The
// backend stays safe to call afterwards -- every access reports unmapped
// memory -- which is friendlier than the cgo backends, where a use after close
// reaches a freed engine.
func (b *interpBackend) Close() error {
	b.c.Release()
	return nil
}

// funcHook adapts a remover closure to HookHandle.
type funcHook func()

func (h funcHook) Remove() error {
	h()
	return nil
}
