package emulator

import "github.com/sisi0318/gonidbg/internal/emu"

// closedBackend takes the engine's place after Emulator.Close, so that a stray
// use of the emulator (a deferred cleanup, a goroutine that still holds it)
// fails with errClosed instead of dereferencing nil or reaching a freed engine.
type closedBackend struct{}

func (closedBackend) RegRead(emu.Reg) (uint64, error)         { return 0, errClosed }
func (closedBackend) RegWrite(emu.Reg, uint64) error          { return errClosed }
func (closedBackend) ReadGPRegs() (r [34]uint64, _ error)     { return r, errClosed }
func (closedBackend) MemMap(uint64, uint64, int) error        { return errClosed }
func (closedBackend) MemUnmap(uint64, uint64) error           { return errClosed }
func (closedBackend) MemProtect(uint64, uint64, int) error    { return errClosed }
func (closedBackend) MemWrite(uint64, []byte) error           { return errClosed }
func (closedBackend) MemRead(uint64, uint64) ([]byte, error)  { return nil, errClosed }
func (closedBackend) Start(uint64, uint64) error              { return errClosed }
func (closedBackend) StartCount(uint64, uint64, uint64) error { return errClosed }
func (closedBackend) Stop() error                             { return errClosed }
func (closedBackend) SaveContext() (emu.CPUContext, error)    { return nil, errClosed }
func (closedBackend) RestoreContext(emu.CPUContext) error     { return errClosed }
func (closedBackend) FlushCache() error                       { return errClosed }
func (closedBackend) Close() error                            { return nil }

func (closedBackend) HookCode(uint64, uint64, emu.CodeHookFunc) (emu.HookHandle, error) {
	return nil, errClosed
}

func (closedBackend) HookInterrupt(emu.InterruptHookFunc) (emu.HookHandle, error) {
	return nil, errClosed
}

func (closedBackend) HookMemInvalid(func(emu.Backend, int, uint64, int, int64) bool) (emu.HookHandle, error) {
	return nil, errClosed
}

func (closedBackend) HookMemRead(uint64, uint64, func(emu.Backend, uint64, int)) (emu.HookHandle, error) {
	return nil, errClosed
}

func (closedBackend) HookMemWrite(uint64, uint64, func(emu.Backend, uint64, int, int64)) (emu.HookHandle, error) {
	return nil, errClosed
}
