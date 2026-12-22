package emulator

import (
	"bufio"
	"fmt"
	"io"
	"os"

	"github.com/sisi0318/gonidbg/internal/arm64"
	"github.com/sisi0318/gonidbg/internal/emu"
)

// Full instruction-stream tracer: logs every executed guest instruction in a
// chosen range with its PC, raw 32-bit opcode, optional AArch64 disassembly,
// register-file deltas since the previous traced instruction, and symbol
// annotations for calls and syscalls.

var gpRegNames = [34]string{
	"x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
	"x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19", "x20",
	"x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
	"sp", "pc", "nzcv",
}

const gpIdxPC = 32

// Package-level trace knobs retained for backward compatibility with existing
// scripts using TraceInsns. Prefer TraceWith + TraceConfig for concurrent or
// multi-instance runs.
var (
	TraceGate bool
	TraceMax  uint64
	traceN    uint64
	SnapAt    uint64
	SnapLo    uint64
	SnapHi    uint64
)

// TraceConfig parameterizes a concurrency-safe per-instance instruction trace
// installed via Emulator.TraceWith.
type TraceConfig struct {
	// Start and End bound the guest VA range [Start, End) to trace.
	// If Start == 0 && End == 0, defaults to MainModule's load span (or all code if no MainModule).
	Start uint64
	End   uint64
	// Base is subtracted from PC in the emitted trace (0 = absolute VAs, or MainModule.Base).
	Base uint64
	// MaxInsns caps the number of traced instructions (0 = unlimited).
	MaxInsns uint64
	// Disasm appends the decoded AArch64 assembly mnemonic and operands to each line.
	Disasm bool
	// Gate, if non-nil, filters which instructions are recorded.
	Gate func(pc uint64) bool
}

type insnTracer struct {
	e          *Emulator
	w          *bufio.Writer
	base       uint64
	prev       [34]uint64
	started    bool
	buf        []byte
	useGlobals bool
	cfg        TraceConfig
	count      uint64
}

// TraceInsns installs a full instruction tracer over [start, end) and writes the
// trace to w using the package-level TraceGate / TraceMax / SnapAt globals.
// Resets the instruction counter at attachment time.
func (e *Emulator) TraceInsns(w io.Writer, start, end, base uint64) (func(), error) {
	if !emu.HasCodeHooks(e.be) {
		return nil, fmt.Errorf("TraceInsns: full instruction trace needs an engine with per-instruction hooks (current %q)", e.engine)
	}
	traceN = 0
	t := &insnTracer{
		e:          e,
		w:          bufio.NewWriterSize(w, 1<<20),
		base:       base,
		buf:        make([]byte, 0, 320),
		useGlobals: true,
	}
	fmt.Fprintf(t.w, "# gonidbg instruction trace  base=0x%x range=[0x%x,0x%x)\n", base, start, end)
	h, err := e.be.HookCode(start, lastOf(start, end), func(b emu.Backend, addr uint64, size uint32) {
		t.onInsn(addr)
	})
	if err != nil {
		return nil, err
	}
	remove := e.trackHook(h)
	return func() {
		remove()
		_ = t.w.Flush()
	}, nil
}

// TraceWith installs a concurrency-safe per-instance instruction tracer driven
// solely by cfg (ignoring package globals). Returns a stop function that
// removes the hook and flushes w.
func (e *Emulator) TraceWith(w io.Writer, cfg TraceConfig) (func(), error) {
	if !emu.HasCodeHooks(e.be) {
		return nil, fmt.Errorf("TraceWith: instruction trace needs an engine with per-instruction hooks (current %q)", e.engine)
	}
	start, end, base := cfg.Start, cfg.End, cfg.Base
	if start == 0 && end == 0 {
		if e.main != nil {
			start = e.main.Base
			end = e.main.Base + e.main.Img.LoadSpan
			if base == 0 {
				base = e.main.Base
			}
		} else {
			start, end = 1, 0 // global code hook
		}
	}
	t := &insnTracer{
		e:    e,
		w:    bufio.NewWriterSize(w, 1<<20),
		base: base,
		buf:  make([]byte, 0, 320),
		cfg:  cfg,
	}
	fmt.Fprintf(t.w, "# gonidbg instruction trace  base=0x%x range=[0x%x,0x%x)\n", base, start, end)
	h, err := e.be.HookCode(start, lastOf(start, end), func(b emu.Backend, addr uint64, size uint32) {
		t.onInsn(addr)
	})
	if err != nil {
		return nil, err
	}
	remove := e.trackHook(h)
	return func() {
		remove()
		_ = t.w.Flush()
	}, nil
}

func (t *insnTracer) onInsn(pc uint64) {
	if t.useGlobals {
		if !TraceGate {
			return
		}
		if TraceMax != 0 && traceN >= TraceMax {
			return
		}
		traceN++
		if SnapAt != 0 && traceN == SnapAt {
			var b []byte
			for a := SnapLo; a < SnapHi; a += 0x1000 {
				pg, err := t.e.ReadBytes(a, 0x1000)
				if err != nil {
					pg = make([]byte, 0x1000)
				}
				b = append(b, pg...)
			}
			_ = os.WriteFile("med_snap.bin", b, 0644)
			fmt.Printf("[SNAP] dumped [%#x,%#x) at traceN=%d\n", SnapLo, SnapHi, traceN)
		}
	} else {
		if t.cfg.Gate != nil && !t.cfg.Gate(pc) {
			return
		}
		if t.cfg.MaxInsns != 0 && t.count >= t.cfg.MaxInsns {
			return
		}
		t.count++
	}

	regs, err := t.e.be.ReadGPRegs()
	if err != nil {
		return
	}
	var op uint32
	if b, err := t.e.be.MemRead(pc, 4); err == nil && len(b) == 4 {
		op = uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
	}

	t.buf = t.buf[:0]
	t.buf = append(t.buf, '0', 'x')
	t.buf = appendHex(t.buf, pc-t.base, 0)
	t.buf = append(t.buf, ' ', ':')
	t.buf = appendHex(t.buf, uint64(op), 8)
	if !t.useGlobals && t.cfg.Disasm {
		asm := arm64.Disasm(op, pc)
		t.buf = append(t.buf, ' ', ' ')
		t.buf = append(t.buf, asm...)
		for pad := len(asm); pad < 28; pad++ {
			t.buf = append(t.buf, ' ')
		}
	}
	t.buf = append(t.buf, ' ')
	for i := 0; i < 34; i++ {
		if i == gpIdxPC {
			continue
		}
		if !t.started || regs[i] != t.prev[i] {
			t.buf = append(t.buf, gpRegNames[i]...)
			t.buf = append(t.buf, '=', '0', 'x')
			t.buf = appendHex(t.buf, regs[i], 16)
			t.buf = append(t.buf, ',')
		}
	}
	t.buf = append(t.buf, '\n')
	_, _ = t.w.Write(t.buf)

	t.annotate(pc, op, regs)

	t.prev = regs
	t.started = true
}

func (t *insnTracer) annotate(pc uint64, op uint32, regs [34]uint64) {
	switch {
	case op&0xFC000000 == 0x94000000: // BL imm26
		off := int64(int32(op<<6) >> 6)
		target := uint64(int64(pc) + off*4)
		fmt.Fprintf(t.w, "sym:call 0x%x %s\n", target-t.base, t.e.NearestSym(target))
	case op&0xFFFFFC1F == 0xD63F0000: // BLR Xn
		n := (op >> 5) & 0x1f
		var target uint64
		if n < 31 {
			target = regs[n]
		}
		fmt.Fprintf(t.w, "sym:call x%d 0x%x %s\n", n, target, t.e.NearestSym(target))
	case op == 0xD4000001: // SVC #0
		fmt.Fprintf(t.w, "sym:svc x8=%d (%s)\n", regs[8], t.e.NearestSym(pc))
	}
}

func appendHex(b []byte, val uint64, width int) []byte {
	var tmp [16]byte
	i := len(tmp)
	for {
		i--
		tmp[i] = "0123456789abcdef"[val&0xf]
		val >>= 4
		if val == 0 {
			break
		}
	}
	for n := len(tmp) - i; n < width; n++ {
		b = append(b, '0')
	}
	return append(b, tmp[i:]...)
}
