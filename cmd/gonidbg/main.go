// gonidbg: command-line runner, inspector, tracer, benchmarker, and interactive
// debugger for Android AArch64 native shared libraries (.so).
//
// Basic call (compatible with integer/hex positional arguments):
//
//	gonidbg examples/native/native.so add 2 3
//	gonidbg examples/native/native.so +0x7d8 10 20
//
// Typed arguments:
//
//	str:<text>   allocate NUL-terminated string in guest memory and pass ptr
//	hex:<bytes>  allocate raw hex bytes in guest memory and pass ptr
//	buf:<size>   allocate <size> zeroed RW bytes, pass ptr, and hexdump after call
//	jnienv       pass guest JNIEnv*
//	javavm       pass guest JavaVM*
//
// Inspection, disassembly, tracing, debugging, and benchmarking:
//
//	gonidbg -info target.so
//	gonidbg -disasm 16 examples/native/native.so fib 10
//	gonidbg -debug examples/native/native.so add 2 3
//	gonidbg -trace trace.log -trace-disasm examples/native/native.so fib 8
//	gonidbg -bench 1000 examples/native/native.so add 2 3
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sisi0318/gonidbg/emulator"
)

type propFlag map[string]string

func (p propFlag) String() string { return "" }
func (p propFlag) Set(s string) error {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return fmt.Errorf("expected key=value, got %q", s)
	}
	p[s[:eq]] = s[eq+1:]
	return nil
}

type outBuffer struct {
	label string
	addr  uint64
	size  uint64
}

// main only exits; the work is in run so that its deferred cleanup — closing
// the emulator, and above all flushing the instruction trace — happens on the
// failure paths too. Calling os.Exit from inside skipped it, which left -trace
// with an empty file exactly when the traced call had failed.
func main() { os.Exit(run()) }

func run() int {
	engine := flag.String("engine", "", "CPU engine: interp | unicorn | dynarmic (default: auto / $GONIDBG_ENGINE)")
	assets := flag.String("assets", "", "android sdk23 asset root (auto-located if empty)")
	dexPath := flag.String("dex", "", "optional classes.dex or .apk/.zip for JNI metadata resolution")
	procName := flag.String("proc", "", "emulated Android package/process name")
	verbose := flag.Bool("v", false, "verbose syscall / JNI / linker logging")
	strace := flag.Bool("strace", false, "log serviced Linux syscalls with decoded paths and errno names")
	jnitrace := flag.Bool("jnitrace", false, "log JNIEnv upcalls with Java signatures and decoded return previews")
	logcat := flag.Bool("logcat", false, "print Android liblog (__android_log_print) messages")
	infoOnly := flag.Bool("info", false, "boot library, list modules / RegisterNatives / JNI exports / stub hits, and exit")
	disasmN := flag.Int("disasm", 0, "disassemble N instructions at target entry point before running")
	noCall := flag.Bool("no-call", false, "skip invoking target function (use with -disasm)")
	debugMode := flag.Bool("debug", false, "attach interactive console debugger and break at target entry")
	tracePath := flag.String("trace", "", "write full instruction trace to FILE ('-' for stdout)")
	traceDis := flag.Bool("trace-disasm", false, "include AArch64 mnemonics in -trace output")
	traceMax := flag.Uint64("trace-max", 0, "cap number of traced instructions (0 = unlimited)")
	retStr := flag.Bool("ret-str", false, "dereference return value X0 as a NUL-terminated C string")
	hexdumpN := flag.Uint64("hexdump", 0, "hex+ASCII dump N bytes at return pointer X0")
	benchN := flag.Int("bench", 0, "benchmark N warm Snapshot/Restore + Call iterations")
	epoch := flag.Int64("epoch", 0, "pin guest Unix clock to fixed timestamp (seconds)")
	seed := flag.Int64("seed", 0, "pin guest getrandom PRNG seed for deterministic replay")
	props := propFlag{}
	flag.Var(props, "prop", "set Android system property key=value (repeatable)")

	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: gonidbg [flags] <lib.so> [<symbol|+0xoffset|mod+0xoffset> [args...]]")
		fmt.Fprintln(os.Stderr, "\nargument forms: <int|0xhex> | str:<text> | hex:<bytes> | buf:<size> | jnienv | javavm")
		fmt.Fprintln(os.Stderr, "\nflags:")
		flag.PrintDefaults()
	}
	flag.Parse()

	args := flag.Args()
	if len(args) < 1 || (!*infoOnly && len(args) < 2) {
		flag.Usage()
		return 2
	}
	soPath := args[0]

	cfg := emulator.Config{
		SOPath:      soPath,
		AssetRoot:   *assets,
		DexPath:     *dexPath,
		ProcessName: *procName,
		Engine:      *engine,
		Properties:  props,
		Verbose:     *verbose,
		Epoch:       *epoch,
		RandSeed:    *seed,
	}
	if *strace {
		cfg.Strace = os.Stdout
	}
	if *jnitrace {
		cfg.JNITrace = os.Stdout
	}
	if *logcat {
		cfg.Logcat = func(prio int, tag, msg string) {
			const prioChars = "??VDIWEF"
			ch := byte('I')
			if prio >= 0 && prio < len(prioChars) {
				ch = prioChars[prio]
			}
			fmt.Printf("[logcat] %c/%s: %s\n", ch, tag, msg)
		}
	}

	t0 := time.Now()
	e, err := emulator.New(cfg)
	bootDur := time.Since(t0)
	if err != nil {
		fmt.Fprintln(os.Stderr, "boot:", err)
		return 1
	}
	defer e.Close()
	fmt.Printf("engine=%s  loaded=%s  (boot %s)\n", e.Engine(), soPath, bootDur.Round(time.Microsecond))

	if *infoOnly {
		printInfo(e)
		return 0
	}

	targetSpec := args[1]
	targetAddr, err := resolveTarget(e, targetSpec)
	if err != nil {
		fmt.Fprintln(os.Stderr, "target:", err)
		return 2
	}

	if *disasmN > 0 {
		insns, derr := e.Disasm(targetAddr, *disasmN)
		if derr != nil {
			fmt.Fprintln(os.Stderr, "disasm:", derr)
			return 1
		}
		for _, in := range insns {
			fmt.Printf("  0x%08x  %-30s  %08x  %s\n", in.Addr, in.Symbol, in.Raw, in.Text)
		}
		if *noCall {
			return 0
		}
	}

	callArgs, outBufs, err := prepareArgs(e, args[2:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}

	if *benchN > 0 {
		runBench(e, targetSpec, targetAddr, args[2:], *benchN, bootDur)
		return 0
	}

	if *tracePath != "" {
		var tw io.Writer
		var tf *os.File
		if *tracePath == "-" {
			tw = os.Stdout
		} else {
			tf, err = os.Create(*tracePath)
			if err != nil {
				fmt.Fprintln(os.Stderr, "trace file:", err)
				return 1
			}
			defer tf.Close()
			tw = tf
		}
		stopTrace, terr := e.TraceWith(tw, emulator.TraceConfig{
			Disasm:   *traceDis,
			MaxInsns: *traceMax,
		})
		if terr != nil {
			fmt.Fprintln(os.Stderr, "trace:", terr)
			return 1
		}
		defer stopTrace()
	}

	if *debugMode {
		dbg, derr := e.NewDebugger()
		if derr != nil {
			fmt.Fprintln(os.Stderr, "debug:", derr)
			return 1
		}
		defer dbg.Detach()
		dbg.Break(targetAddr)
	}

	ret, err := e.CallFunc(targetAddr, callArgs...)
	if err != nil {
		fmt.Fprintln(os.Stderr, "call:", err)
		return 1
	}
	fmt.Printf("%s(%v) = %d  (0x%x)\n", targetSpec, callArgs, int64(ret), ret)

	if *retStr && ret != 0 {
		if s, serr := e.ReadCStr(ret); serr == nil {
			fmt.Printf("  *(char*)0x%x = %q\n", ret, s)
		}
	}
	if *hexdumpN > 0 && ret != 0 {
		dumpGuestBytes(e, "return", ret, *hexdumpN)
	}
	for _, ob := range outBufs {
		dumpGuestBytes(e, ob.label, ob.addr, ob.size)
	}
	return 0
}

func resolveTarget(e *emulator.Emulator, spec string) (uint64, error) {
	if strings.HasPrefix(spec, "+") {
		m := e.MainModule()
		if m == nil {
			return 0, fmt.Errorf("no main module for offset %q", spec)
		}
		off, err := strconv.ParseUint(spec[1:], 0, 64)
		if err != nil {
			return 0, fmt.Errorf("bad offset %q: %w", spec, err)
		}
		return m.Base + off, nil
	}
	if plus := strings.IndexByte(spec, '+'); plus > 0 {
		modName, offStr := spec[:plus], spec[plus+1:]
		if m := e.FindModule(modName); m != nil {
			off, err := strconv.ParseUint(offStr, 0, 64)
			if err != nil {
				return 0, fmt.Errorf("bad offset in %q: %w", spec, err)
			}
			return m.Base + off, nil
		}
	}
	if addr, ok := e.Sym(spec); ok {
		return addr, nil
	}
	if strings.HasPrefix(spec, "0x") || strings.HasPrefix(spec, "0X") {
		if addr, err := strconv.ParseUint(spec, 0, 64); err == nil {
			return addr, nil
		}
	}
	return 0, fmt.Errorf("symbol %q not found", spec)
}

func prepareArgs(e *emulator.Emulator, rawArgs []string) ([]uint64, []outBuffer, error) {
	var callArgs []uint64
	var bufs []outBuffer
	for i, a := range rawArgs {
		a = strings.TrimSpace(a)
		switch {
		case strings.EqualFold(a, "jnienv"):
			callArgs = append(callArgs, e.JNIEnv())
		case strings.EqualFold(a, "javavm"):
			callArgs = append(callArgs, e.JavaVM())
		case strings.HasPrefix(a, "str:"):
			callArgs = append(callArgs, e.WriteCStringAlloc(a[4:]))
		case strings.HasPrefix(a, "hex:"):
			b, err := hex.DecodeString(strings.TrimPrefix(a[4:], "0x"))
			if err != nil {
				return nil, nil, fmt.Errorf("bad hex arg %q: %w", a, err)
			}
			callArgs = append(callArgs, e.WriteScratch(b))
		case strings.HasPrefix(a, "buf:"):
			sz, err := strconv.ParseUint(a[4:], 0, 64)
			if err != nil || sz == 0 {
				return nil, nil, fmt.Errorf("bad buf:<size> arg %q", a)
			}
			ptr := e.Malloc(sz)
			callArgs = append(callArgs, ptr)
			bufs = append(bufs, outBuffer{label: fmt.Sprintf("arg[%d]", i), addr: ptr, size: sz})
		default:
			if strings.HasPrefix(a, "-") {
				sv, err := strconv.ParseInt(a, 0, 64)
				if err != nil {
					return nil, nil, fmt.Errorf("bad integer arg %q: %w", a, err)
				}
				callArgs = append(callArgs, uint64(sv))
			} else {
				uv, err := strconv.ParseUint(a, 0, 64)
				if err != nil {
					return nil, nil, fmt.Errorf("bad integer arg %q: %w", a, err)
				}
				callArgs = append(callArgs, uv)
			}
		}
	}
	return callArgs, bufs, nil
}

func printInfo(e *emulator.Emulator) {
	fmt.Printf("\n== Loaded Modules (%d) ==\n", len(e.Modules()))
	for _, m := range e.Modules() {
		fmt.Printf("  %-22s  base=0x%08x  end=0x%08x  size=%6d KiB  exports=%d\n",
			m.Name, m.Base, m.End(), m.Size()/1024, len(m.Img.Exports))
	}

	natives := e.RegisteredNatives()
	fmt.Printf("\n== RegisterNatives JNI Methods (%d) ==\n", len(natives))
	for _, nm := range natives {
		loc := fmt.Sprintf("0x%x", nm.Addr)
		if nm.Module != "" {
			loc = fmt.Sprintf("%s+0x%x (0x%x)", nm.Module, nm.Offset, nm.Addr)
		}
		fmt.Printf("  %s.%s%s  ->  %s\n", nm.Class, nm.Name, nm.Sig, loc)
	}

	if m := e.MainModule(); m != nil {
		var jniSyms []string
		for name := range m.Img.Exports {
			if strings.HasPrefix(name, "Java_") || strings.HasPrefix(name, "JNI_") {
				jniSyms = append(jniSyms, name)
			}
		}
		sort.Strings(jniSyms)
		if len(jniSyms) > 0 {
			fmt.Printf("\n== Exported JNI Symbols in %s (%d) ==\n", m.Name, len(jniSyms))
			for _, name := range jniSyms {
				off := m.Img.Exports[name]
				fmt.Printf("  +0x%-8x  %s\n", off, name)
			}
		}
	}

	hits := e.StubHits()
	if len(hits) > 0 {
		fmt.Printf("\n== Unresolved Stubs Hit During Init (%d) ==\n", len(hits))
		names := make([]string, 0, len(hits))
		for k := range hits {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Printf("  %-32s  %d call(s)\n", name, hits[name])
		}
	}

	unimpl := e.UnimplementedSyscalls()
	if len(unimpl) > 0 {
		fmt.Printf("\n== Unimplemented Syscalls Hit During Init (%d) ==\n", len(unimpl))
		nums := make([]uint64, 0, len(unimpl))
		for nr := range unimpl {
			nums = append(nums, nr)
		}
		sort.Slice(nums, func(i, j int) bool { return nums[i] < nums[j] })
		for _, nr := range nums {
			fmt.Printf("  syscall #%-4d  %d call(s)\n", nr, unimpl[nr])
		}
	}
}

func dumpGuestBytes(e *emulator.Emulator, label string, addr, size uint64) {
	data, err := e.ReadBytes(addr, size)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hexdump %s @0x%x: %v\n", label, addr, err)
		return
	}
	fmt.Printf("== %s @ 0x%x (%d bytes) ==\n", label, addr, len(data))
	for i := 0; i < len(data); i += 16 {
		end := i + 16
		if end > len(data) {
			end = len(data)
		}
		chunk := data[i:end]
		var hc, ac strings.Builder
		for j := 0; j < 16; j++ {
			if j < len(chunk) {
				fmt.Fprintf(&hc, "%02x ", chunk[j])
				if chunk[j] >= 0x20 && chunk[j] < 0x7f {
					ac.WriteByte(chunk[j])
				} else {
					ac.WriteByte('.')
				}
			} else {
				hc.WriteString("   ")
			}
		}
		fmt.Printf("  0x%08x  %s |%s|\n", addr+uint64(i), hc.String(), ac.String())
	}
}

func runBench(e *emulator.Emulator, spec string, addr uint64, rawArgs []string, n int, bootDur time.Duration) {
	ts := time.Now()
	snap, err := e.Snapshot()
	snapDur := time.Since(ts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "snapshot:", err)
		os.Exit(1)
	}
	defer snap.Free()

	durs := make([]time.Duration, n)
	var lastRet uint64
	startAll := time.Now()
	for i := 0; i < n; i++ {
		ti := time.Now()
		if err := e.Restore(snap); err != nil {
			fmt.Fprintf(os.Stderr, "restore[%d]: %v\n", i, err)
			os.Exit(1)
		}
		cArgs, _, err := prepareArgs(e, rawArgs)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		ret, err := e.CallFunc(addr, cArgs...)
		if err != nil {
			fmt.Fprintf(os.Stderr, "call[%d]: %v\n", i, err)
			os.Exit(1)
		}
		durs[i] = time.Since(ti)
		lastRet = ret
	}
	total := time.Since(startAll)
	sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
	avg := time.Duration(float64(total) / float64(n))
	p50 := durs[n/2]
	p99 := durs[(n*99)/100]
	var qpsStr string
	if total > 0 {
		qpsStr = fmt.Sprintf("%.0f calls/s", float64(n)/total.Seconds())
	} else {
		qpsStr = ">1000000 calls/s (increase -bench N for higher timer precision)"
	}

	fmt.Printf("benchmark %s (%d iterations, total=%s, last ret=%d / 0x%x):\n",
		spec, n, total.Round(time.Microsecond), int64(lastRet), lastRet)
	fmt.Printf("  cold boot:     %s\n", bootDur.Round(time.Microsecond))
	fmt.Printf("  snapshot:      %s\n", snapDur.Round(time.Microsecond))
	fmt.Printf("  restore+call:  avg=%s  p50=%s  p99=%s  (%s)\n",
		avg.Round(time.Nanosecond), p50.Round(time.Nanosecond), p99.Round(time.Nanosecond), qpsStr)
}
