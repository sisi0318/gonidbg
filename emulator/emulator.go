// Package emulator is gonidbg's high-level API: a full-featured Android AArch64
// native library (.so) emulator in pure Go (plus optional Unicorn / dynarmic
// engines). It boots an emulated AArch64 Android process, maps + links real
// bionic (libc/libm/libdl + auto-resolved DT_NEEDED dependencies) and your
// target .so into guest memory, services Linux syscalls and the ~232-slot
// JNI/JavaVM surface, and lets you call native functions by symbol, offset, or
// JNI signature, inspect/hook execution, and snapshot/pool instances.
//
// Typical use:
//
//	e, err := emulator.New(emulator.Config{SOPath: "libfoo.so"})
//	if err != nil {
//		log.Fatal(err)
//	}
//	defer e.Close()
//	ret, err := e.CallSymbol("add", 2, 3) // -> 5
//
// It is engine-agnostic and JVM-free: a single Go binary, sub-millisecond
// dirty-page snapshot restores, and zero external Go module dependencies.
package emulator

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"github.com/sisi0318/gonidbg/internal/loader"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
)

// Config controls how an Emulator boots.
type Config struct {
	// AssetRoot is the directory containing android/sdk23/... (bionic libs +
	// synthetic /proc, properties, tzdata). Empty = auto-locate via
	// Locate("assets"); if no such directory is found, the copy embedded in the
	// binary is unpacked into the user cache directory and used.
	AssetRoot string
	// SOPath is an optional "main" shared object to load+init at boot (its
	// DT_NEEDED dependencies, DT_INIT/init_array, and JNI_OnLoad run). Empty =
	// boot bionic only; load libraries yourself with LoadLibrary.
	SOPath string
	// JNI is the Java callback handler the guest's JNIEnv calls dispatch to.
	// nil = dvm.AbstractJni{} (everything returns null/0). Implement dvm.Jni (or
	// embed dvm.AbstractJni and override a few methods) to model the Java side.
	JNI dvm.Jni
	// DexPath optionally loads a classes.dex or .apk/.zip archive at boot so
	// FindClass/GetMethodID/GetFieldID/IsInstanceOf resolve against real class,
	// interface, method, and field metadata instead of being synthesized.
	DexPath string
	// ProcessName is the emulated process name reported via /proc/self/* etc.
	ProcessName string
	// Pid reported to the guest (getpid/gettid/...). 0 = a default (28859).
	Pid int
	// Engine selects the CPU backend: "interp" | "unicorn" | "dynarmic" | ""
	// (auto / $GONIDBG_ENGINE / fastest compiled in).
	Engine string
	// Properties supplies static Android system property values for
	// __system_property_get (checked before PropertyProvider). Additional values
	// can be set dynamically with Emulator.SetProperty.
	Properties map[string]string
	// PropertyProvider, if set, answers the loaded .so's __system_property_get(key)
	// calls: return (value, true) to supply a value, or ("", false) for "unset".
	PropertyProvider func(key string) (string, bool)
	// FileResolver, if set, is consulted for guest file opens before built-in VFS
	// mappings: return (content, true, nil) to supply a file, (nil, true, err)
	// to force an error, or (nil, false, nil) to fall through. Mirrors unidbg's
	// IOResolver.
	FileResolver func(path string) ([]byte, bool, error)
	// DisableAutoNeeded disables automatic resolution and loading of DT_NEEDED
	// shared libraries from the target .so's directory and sdk23 sysroot.
	DisableAutoNeeded bool
	// Logcat, if non-nil, receives formatted messages emitted by the guest via
	// Android's liblog (__android_log_print / __android_log_vprint / __android_log_write).
	// prio follows Android's ANDROID_LOG_* constants (3=D, 4=I, 5=W, 6=E, 7=F).
	Logcat func(prio int, tag, msg string)
	// Strace, if non-nil, logs every serviced Linux syscall with decoded path/fd
	// arguments and symbolic errno names (independent of Verbose).
	Strace io.Writer
	// JNITrace, if non-nil, logs every JNIEnv upcall with Java signatures and
	// decoded string/array return previews (independent of Verbose).
	JNITrace io.Writer
	// Verbose logs each syscall / JNI call / unresolved import.
	Verbose bool
	// Epoch, if non-zero, pins the guest clock (gettimeofday/clock_gettime) to this
	// fixed Unix time (seconds) instead of the host clock — for deterministic,
	// reproducible runs. It moves only when the calling guest thread sleeps or a
	// wait of its times out, by exactly that long.
	Epoch int64
	// RandSeed, if non-zero, pins getrandom to a ChaCha8 stream seeded with it
	// instead of host entropy. Leave zero for real randomness.
	RandSeed int64
	// MaxSyscalls bounds how many Linux syscalls one guest call may make before
	// it is stopped as a runaway. Zero means the default (200000); negative
	// means no limit. Waits, sleeps and yields are counted separately, against
	// the same limit.
	MaxSyscalls int
	// CallTimeout, if positive, is the longest a top-level guest call (CallFunc,
	// CallSymbol, CallNative*, an initializer, JNI_OnLoad) or a RunThreads may
	// run before emulation is stopped and the call fails with ErrCallTimeout.
	// Zero means no limit: a guest that loops forever then never returns.
	CallTimeout time.Duration
}

const defaultPid = 28859

// Memory layout (guest), kept clear of each other and of the mmap arena.
const (
	moduleBase = 0x12000000 // modules loaded from here, upward
	stubBase   = 0x60000000 // svc trampolines for unresolved imports
	stubSize   = 0x00100000
	stackBase  = 0xC0000000 // 8 MiB stack
	stackSize  = 0x00800000
	tlsBase    = 0xD0000000 // thread-local storage block
	tlsSize    = 0x00010000
	sentinel   = 0xFFFFFF00 // LR for top-level calls; emu stops when PC hits it
)

// Module is one loaded shared object.
type Module struct {
	Name   string
	Base   uint64
	Img    *loader.Image
	path   string
	sysLib bool
	deps   []*Module
	init   initState
}

// initState records what of a module's initialization has run, and how it went.
type initState struct {
	done    bool  // DT_INIT + init_array were run (or are running)
	err     error // why they failed
	jniDone bool  // JNI_OnLoad was called
	jniErr  error
}

// Sym looks up an exported symbol within this specific module (ignoring global
// symbol precedence across other loaded libraries).
func (m *Module) Sym(name string) (uint64, bool) {
	if m == nil || m.Img == nil {
		return 0, false
	}
	off, ok := m.Img.Exports[name]
	if !ok {
		return 0, false
	}
	return m.Base + off, true
}

// Size returns the page-aligned memory span of the module.
func (m *Module) Size() uint64 {
	if m == nil || m.Img == nil {
		return 0
	}
	return (m.Img.LoadSpan + 0xfff) &^ 0xfff
}

// End returns m.Base + m.Size().
func (m *Module) End() uint64 { return m.Base + m.Size() }

// Path returns the host path from which the module was loaded, if any.
func (m *Module) Path() string {
	if m == nil {
		return ""
	}
	return m.path
}

func (m *Module) guestPath(procName string) string {
	if m.sysLib {
		return "/system/lib64/" + m.Name
	}
	if procName == "" {
		procName = "com.gonidbg.app"
	}
	return "/data/app/" + procName + "-1/lib/arm64/" + m.Name
}

// Emulator is one isolated guest process.
type Emulator struct {
	cfg    Config
	engine string // resolved CPU engine name ("interp" / "unicorn" / "dynarmic")
	be     emu.Backend
	mem    *memory.Space
	vm     *dvm.VM
	fs     *vfs.VFS
	kctx   *kernel.Context

	modules  []*Module
	loading  map[string]bool   // cycle guard for recursive DT_NEEDED loads
	main     *Module           // the Config.SOPath module, if any
	syms     map[string]uint64 // global export table
	nextBase uint64
	nextStub uint64
	stubs    map[uint64]string // svc addr -> import/JNI name
	stubHits map[string]int
	scCount  int // syscalls in current CallFunc (runaway guard)
	schedOps int // same, for the ones the scheduler services (waits, sleeps, yields)
	// callDepth counts CallFunc invocations in progress. It is above zero when a
	// host callback (a Replace hook, a JNI handler, dlopen running a library's
	// initializers) calls back into guest code while an outer call is suspended.
	callDepth int
	// linkGen identifies the current state of the module table and the symbol,
	// stub and host-function maps (everything linkSnapshot captures). It changes
	// on every mutation and is never reused — linkSeq only counts up — so
	// Restore can tell in O(1) whether that state moved since a snapshot.
	linkGen, linkSeq uint64
	// interrupt holds why the watchdog stopped the top-level call in progress
	// (context cancelled, CallTimeout elapsed); nil while nothing fired.
	interrupt atomic.Pointer[error]
	// hooks lists the inline hooks that are installed, so that a Pool can remove
	// the ones a lease left behind.
	hooks map[*installedHook]struct{}
	// patchable is set by the first Snapshot; from then on a host write to
	// read-only module memory sets codeTouched, which tells Restore that it has
	// to compare that memory too (engines without emu.MemSnapshotter only).
	patchable, codeTouched bool
	// leaseCtx bounds every call on a Pool worker to the context it was
	// acquired with. nil outside a lease.
	leaseCtx context.Context
	// stopNote says why the emulator itself stopped the running call (a trap
	// instruction, the syscall budget); it ends up in that call's error.
	stopNote string
	// topSP is the stack pointer top-level calls start from, read lazily and
	// reused while topSPValid (a call that returns leaves SP where it found
	// it). A call that fails is rewound to it. Anything that moves SP outside a
	// call clears topSPValid.
	topSP      uint64
	topSPValid bool

	jniEnv       uint64         // guest JNIEnv* (points to a stub function table)
	javaVM       uint64         // guest JavaVM*
	getEnvStub   uint64         // JavaVM->GetEnv svc stub (special-cased)
	jniDispatch  map[uint64]int // JNIEnv stub addr -> JNINativeInterface index
	classRefs    map[string]dvm.Ref
	classMeta    *dvm.Class             // java/lang/Class
	natives      map[string]uint64      // "class.name+sig" -> registered native fn ptr
	methods      map[dvm.Ref]*methodRef // jmethodID -> (class, method)
	fields       map[dvm.Ref]*fieldRef  // jfieldID -> (class, field)
	staticFields map[string]uint64
	classFilter  map[string]bool    // FindClass allow-set (nil = allow all)
	arrayPins    map[uint64]dvm.Ref // Get*ArrayElements ptr -> array ref (copy-back)
	jniScratch   map[uint64]bool    // GetString*Chars ptrs eligible for Free on Release*
	mainJNI      jniThread          // pending exception and local references of the main thread
	globalRefs   map[dvm.Ref]uint8  // global references -> refGlobal / refWeakGlobal

	hostByName map[string]hostFn // libc/libdl funcs we implement in Go
	hostStubs  map[string]uint64 // canonical stub address per hostByName
	hostImpl   map[uint64]hostFn // svc addr -> host impl
	replaced   map[uint64]hostFn // user Replace()d functions (svc addr -> Go impl)
	origBytes  map[uint64][]byte // original 8 bytes saved before Replace()
	props      map[string]string // dynamic SetProperty overrides
	atRandom   uint64            // guest ptr to 16 "random" bytes (AT_RANDOM)

	// dynamic linker (dlopen / dlsym / dlerror / dladdr) state
	dlErr      string
	dlErrBuf   uint64
	dlStrCache map[string]uint64

	// cooperative scheduler state (see scheduler.go)
	fibers      []*fiber // pthread_create'd threads
	nextFiberID int
	slice       sliceState    // the slice in progress (zero on the main thread)
	hostWaiters []*hostWaiter // threads waiting on a futex without being suspended
	schedNow    time.Duration // virtual time that orders sleeps and timeouts
	stuckWaits  int           // consecutive waits no thread could have ended
}

// hostFn is a native function implemented on the Go side (args in X0.., ret X0).
type hostFn func(e *Emulator, b emu.Backend)

// Modules returns the loaded modules in load order.
func (e *Emulator) Modules() []*Module { return e.modules }

// MainModule returns the Config.SOPath module (nil if none was given).
func (e *Emulator) MainModule() *Module { return e.main }

// FindModule locates an already-loaded module by name, basename, SONAME, or
// Android sysroot filename alias (libc++.so <-> libcpp.so, libstdc++.so <-> libstdcpp.so).
func (e *Emulator) FindModule(name string) *Module {
	base := filepath.Base(name)
	alt := sysLibAlias(base)
	for _, m := range e.modules {
		if m.Name == name || m.Name == base || (alt != "" && m.Name == alt) {
			return m
		}
		if m.Img != nil && m.Img.Soname != "" && (m.Img.Soname == name || m.Img.Soname == base) {
			return m
		}
	}
	return nil
}

// ModuleAt returns the loaded module whose address span contains addr, or nil.
func (e *Emulator) ModuleAt(addr uint64) *Module {
	for _, m := range e.modules {
		if addr >= m.Base && addr < m.Base+m.Img.LoadSpan {
			return m
		}
	}
	return nil
}

// VM returns the fake Dalvik VM (class registry + handle table).
func (e *Emulator) VM() *dvm.VM { return e.vm }

// AddFile injects or replaces an in-memory file in the guest VFS at guestPath
// (e.g. "/data/local/tmp/config.json"). Pass nil data to remove an injected file.
func (e *Emulator) AddFile(guestPath string, data []byte) {
	e.fs.PutFile(guestPath, data)
}

// SetProperty sets or overrides an Android system property visible to the
// guest's __system_property_get calls (even if called after New).
func (e *Emulator) SetProperty(key, val string) {
	if e.props == nil {
		e.props = map[string]string{}
	}
	e.props[key] = val
	if _, ok := e.hostByName["__system_property_get"]; !ok {
		e.installHostFn("__system_property_get", hostSystemPropertyGet)
	}
}

// GetProperty resolves a system property using the same precedence as
// __system_property_get: SetProperty -> Config.Properties -> Config.PropertyProvider.
func (e *Emulator) GetProperty(key string) (string, bool) {
	if v, ok := e.props[key]; ok {
		return v, true
	}
	if v, ok := e.cfg.Properties[key]; ok {
		return v, true
	}
	if e.cfg.PropertyProvider != nil {
		return e.cfg.PropertyProvider(key)
	}
	return "", false
}

// StubHits returns a snapshot of how many times each unresolved import stub
// was invoked (useful for diagnosing missing symbols in reverse engineering).
func (e *Emulator) StubHits() map[string]int {
	out := make(map[string]int, len(e.stubHits))
	for k, v := range e.stubHits {
		out[k] = v
	}
	return out
}

// UnimplementedSyscalls returns a map of unimplemented syscall numbers -> hit counts.
func (e *Emulator) UnimplementedSyscalls() map[uint64]int {
	if e.kctx == nil {
		return nil
	}
	return e.kctx.UnimplementedHits()
}

// SetStrace attaches or detaches a live syscall trace writer.
func (e *Emulator) SetStrace(w io.Writer) {
	e.cfg.Strace = w
	if e.kctx != nil {
		e.kctx.Strace = w
	}
}

// SetJNITrace attaches or detaches a live JNI upcall trace writer.
func (e *Emulator) SetJNITrace(w io.Writer) {
	e.cfg.JNITrace = w
}

// SetLogcat attaches or detaches a callback for Android liblog output.
func (e *Emulator) SetLogcat(fn func(prio int, tag, msg string)) {
	e.cfg.Logcat = fn
}

// SetFoundClassFilter restricts which classes FindClass reports as found: a
// class not on the list resolves to NULL with a pending exception (like
// unidbg's vm.addFilterFoundClass). Pass nil/empty to allow all classes.
func (e *Emulator) SetFoundClassFilter(names []string) {
	if len(names) == 0 {
		e.classFilter = nil
		return
	}
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	e.classFilter = m
}

// LoadDex parses a classes.dex or an .apk/.zip archive (all classes*.dex entries)
// and registers its classes/interfaces/methods/fields into the VM.
func (e *Emulator) LoadDex(path string) (int, error) { return e.vm.LoadDexFile(path) }

// GuestExited reports whether the guest called exit/exit_group and its code.
func (e *Emulator) GuestExited() (bool, int) { return e.kctx.Exited, e.kctx.ExitCode }

// Engine reports which CPU engine this emulator is running on ("interp" /
// "unicorn" / "dynarmic").
func (e *Emulator) Engine() string { return e.engine }

// New boots an emulator: prepares the address space, maps bionic, and (if
// Config.SOPath is set) loads + initializes the main library and its dependencies.
func New(cfg Config) (_ *Emulator, err error) {
	if cfg.AssetRoot == "" {
		cfg.AssetRoot = Locate("assets")
		if !hasSysroot(cfg.AssetRoot) {
			// Nothing usable on disk: fall back to the copy inside the binary.
			dir, err := embeddedAssetRoot()
			if err != nil {
				return nil, fmt.Errorf("no assets/ directory with android/sdk23 found, and unpacking the embedded one failed: %w", err)
			}
			cfg.AssetRoot = dir
		}
	}
	engine, err := emu.Resolve(cfg.Engine)
	if err != nil {
		return nil, fmt.Errorf("backend: %w", err)
	}
	be, err := emu.NewNamed(engine)
	if err != nil {
		return nil, fmt.Errorf("backend(%s): %w", engine, err)
	}
	defer func() {
		if err != nil {
			_ = be.Close()
		}
	}()
	pid := cfg.Pid
	if pid == 0 {
		pid = defaultPid
	}
	e := &Emulator{
		cfg:          cfg,
		engine:       engine,
		be:           be,
		mem:          memory.NewSpace(),
		vm:           dvm.NewVM(),
		fs:           vfs.New(cfg.AssetRoot, pid, cfg.ProcessName),
		loading:      map[string]bool{},
		syms:         map[string]uint64{},
		nextBase:     moduleBase,
		nextStub:     stubBase,
		stubs:        map[uint64]string{},
		stubHits:     map[string]int{},
		hostByName:   map[string]hostFn{},
		hostStubs:    map[string]uint64{},
		hostImpl:     map[uint64]hostFn{},
		replaced:     map[uint64]hostFn{},
		origBytes:    map[uint64][]byte{},
		props:        map[string]string{},
		dlStrCache:   map[string]uint64{},
		jniDispatch:  map[uint64]int{},
		classRefs:    map[string]dvm.Ref{},
		natives:      map[string]uint64{},
		methods:      map[dvm.Ref]*methodRef{},
		fields:       map[dvm.Ref]*fieldRef{},
		arrayPins:    map[uint64]dvm.Ref{},
		jniScratch:   map[uint64]bool{},
		staticFields: map[string]uint64{},
	}
	// These three are mapped on the engine directly, below; tell the mmap arena
	// (which starts at 0x40000000) so it grows around them instead of into them.
	e.mem.Reserve(stubBase, stubSize, "stubs")
	e.mem.Reserve(stackBase, stackSize, "stack")
	e.mem.Reserve(tlsBase, tlsSize, "tls")
	e.fs.SetMapsGen(e.formatMaps)
	if cfg.FileResolver != nil {
		e.fs.SetFallback(cfg.FileResolver)
	}
	e.classMeta = e.vm.ResolveClass("java/lang/Class")
	if cfg.JNI != nil {
		e.vm.SetJni(cfg.JNI)
	} else {
		e.vm.SetJni(dvm.AbstractJni{})
	}
	if cfg.DexPath != "" {
		nc, derr := e.vm.LoadDexFile(cfg.DexPath)
		if derr != nil {
			return nil, fmt.Errorf("load dex: %w", derr)
		}
		if cfg.Verbose {
			fmt.Printf("[dex] %s -> %d classes\n", cfg.DexPath, nc)
		}
	}
	e.kctx = &kernel.Context{
		B:        be,
		Mem:      e.mem,
		VFS:      e.fs,
		Pid:      pid,
		Verbose:  cfg.Verbose,
		Strace:   cfg.Strace,
		Epoch:    cfg.Epoch,
		RandSeed: cfg.RandSeed,
	}

	// Reserve fixed regions before registerHostFns (which allocates AT_RANDOM / stubs).
	if err := be.MemMap(stubBase, stubSize, emu.ProtAll); err != nil {
		return nil, fmt.Errorf("map stubs: %w", err)
	}
	if err := be.MemMap(stackBase, stackSize, emu.ProtRead|emu.ProtWrite); err != nil {
		return nil, fmt.Errorf("map stack: %w", err)
	}
	if err := be.MemMap(tlsBase, tlsSize, emu.ProtRead|emu.ProtWrite); err != nil {
		return nil, fmt.Errorf("map tls: %w", err)
	}
	registerHostFns(e)
	// SP near top of stack (16-aligned).
	_ = be.RegWrite(emu.RegSP, stackBase+stackSize-0x200)

	// bionic TLS: TPIDR_EL0 -> slot array; slot[TLS_SLOT_THREAD_ID] -> a mapped
	// pthread_internal_t (zeroed, with tid populated).
	const (
		tlsSlotSelf     = 0 // __get_tls()[0] = tls base
		tlsSlotThreadID = 1 // -> pthread_internal_t*
		pthreadStruct   = tlsBase + 0x1000
	)
	_ = be.RegWrite(emu.RegTPIDR_EL0, tlsBase)
	_ = putU64(be, tlsBase+tlsSlotSelf*8, tlsBase)
	_ = putU64(be, tlsBase+tlsSlotThreadID*8, pthreadStruct)
	_ = e.WriteU32(pthreadStruct+0x10, uint32(pid))

	// Route SVC: distinguish import-stub calls (by PC) from real syscalls.
	if _, err := be.HookInterrupt(e.onInterrupt); err != nil {
		return nil, err
	}
	// Diagnose unmapped/protected accesses during bring-up.
	if _, err := be.HookMemInvalid(func(b emu.Backend, typ int, addr uint64, size int, val int64) bool {
		pc, _ := b.RegRead(emu.RegPC)
		if e.cfg.Verbose {
			fmt.Printf("[mem] INVALID access type=%d addr=0x%x size=%d value=0x%x pc=0x%x (%s)\n",
				typ, addr, size, uint64(val), pc, e.NearestSym(pc))
		}
		return false
	}); err != nil {
		return nil, err
	}

	if err := e.boot(); err != nil {
		return nil, err
	}
	return e, nil
}

// boot maps core bionic libraries, binds canonical host overrides into the
// global symbol table, and (if configured) loads + initializes Config.SOPath.
func (e *Emulator) boot() error {
	lib := filepath.Join(e.cfg.AssetRoot, "android", "sdk23", "lib64")
	for _, l := range []string{"libc.so", "libm.so", "libdl.so"} {
		m, err := e.loadModuleInternal(filepath.Join(lib, l), l, true)
		if err != nil {
			return fmt.Errorf("load %s: %w", l, err)
		}
		// Core bionic libraries require kernel/linker preinit structures we
		// replace on the host side, so mark their init_array as already handled.
		m.init.done = true
	}
	// Ensure every host-implemented symbol points to its canonical stub in e.syms
	// so e.Sym("dlopen"), dlsym(RTLD_DEFAULT, "dlopen"), and e.ReplaceSymbol("dlopen", ...)
	// all target the exact same interceptable stub address as PLT/GOT relocations.
	for name, fn := range e.hostByName {
		e.ensureHostStub(name, fn)
	}
	if e.cfg.SOPath == "" {
		return nil
	}
	m, err := e.LoadLibrary(e.cfg.SOPath)
	if err != nil {
		return err
	}
	e.main = m
	return nil
}

// linkTouched records a change to the state linkSnapshot captures.
func (e *Emulator) linkTouched() {
	e.linkSeq++
	e.linkGen = e.linkSeq
}

func (e *Emulator) ensureHostStub(name string, fn hostFn) uint64 {
	e.linkTouched()
	if a, ok := e.hostStubs[name]; ok {
		e.hostImpl[a] = fn
		e.syms[name] = a
		return a
	}
	a := e.makeStub("host:" + name)
	e.hostStubs[name] = a
	e.hostImpl[a] = fn
	e.syms[name] = a
	return a
}

func (e *Emulator) installHostFn(name string, fn hostFn) {
	e.linkTouched()
	e.hostByName[name] = fn
	e.ensureHostStub(name, fn)
}

// LoadLibrary maps + links a shared object (and any resolvable DT_NEEDED
// dependencies), runs its initializers (DT_INIT + init_array in dependency
// order) and, if THIS module exports JNI_OnLoad, invokes JNI_OnLoad(JavaVM*, 0).
// If e.main is not yet set, the first user library loaded via LoadLibrary
// becomes MainModule().
//
// Like System.loadLibrary, loading a library again does not run anything a
// second time; it returns the module, or the error its initialization ended in.
func (e *Emulator) LoadLibrary(path string) (*Module, error) {
	m, err := e.LoadModule(path, filepath.Base(path))
	if err != nil {
		return nil, err
	}
	if e.main == nil && !m.sysLib {
		e.linkTouched()
		e.main = m
	}
	if err := e.RunInit(m); err != nil {
		return nil, err
	}
	if jni, ok := m.Sym("JNI_OnLoad"); ok && !m.init.jniDone {
		e.linkTouched()
		m.init.jniDone = true
		if _, err := e.CallFunc(jni, e.JavaVM(), 0); err != nil {
			m.init.jniErr = fmt.Errorf("JNI_OnLoad (%s): %w", m.Name, err)
		} else if exited, code := e.GuestExited(); exited {
			m.init.jniErr = fmt.Errorf("guest exit_group(%d) during JNI_OnLoad (%s)", code, m.Name)
		}
	}
	if m.init.jniErr != nil {
		return nil, m.init.jniErr
	}
	return m, nil
}

// LoadModule maps + links a shared object from disk and records its exports
// (without running DT_INIT/init_array or JNI_OnLoad).
func (e *Emulator) LoadModule(path, name string) (*Module, error) {
	return e.loadModuleInternal(path, name, false)
}

// LoadModuleBytes maps + links an in-memory ELF shared object and records its
// exports (without running DT_INIT/init_array).
func (e *Emulator) LoadModuleBytes(raw []byte, name string) (*Module, error) {
	img, err := loader.ParseBytes(name, raw)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", name, err)
	}
	return e.linkImage(img, "", name, false)
}

func (e *Emulator) loadModuleInternal(path, name string, sysLib bool) (*Module, error) {
	cleanPath := filepath.Clean(path)
	for _, existing := range e.modules {
		if existing.path != "" && filepath.Clean(existing.path) == cleanPath {
			return existing, nil
		}
	}
	img, err := loader.Parse(path)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", name, err)
	}
	return e.linkImage(img, path, name, sysLib)
}

func (e *Emulator) linkImage(img *loader.Image, path, name string, sysLib bool) (*Module, error) {
	if img.Machine != elf.EM_AARCH64 {
		// Its relocation types would be read as AArch64 ones that share the number.
		return nil, fmt.Errorf("load %s: built for %v; only AArch64 (arm64-v8a) libraries can be loaded", name, img.Machine)
	}
	e.loading[name] = true
	if img.Soname != "" {
		e.loading[img.Soname] = true
	}
	defer func() {
		delete(e.loading, name)
		if img.Soname != "" {
			delete(e.loading, img.Soname)
		}
	}()

	var deps []*Module
	if !sysLib && !e.cfg.DisableAutoNeeded {
		for _, needed := range img.Needed {
			if dep := e.FindModule(needed); dep != nil {
				deps = append(deps, dep)
				continue
			}
			if e.loading[needed] {
				continue
			}
			depPath, depSys := e.locateNeeded(needed, path)
			if depPath == "" {
				if e.cfg.Verbose {
					fmt.Printf("[link] DT_NEEDED %s (for %s) not found on disk — unresolved imports will stub\n", needed, name)
				}
				continue
			}
			depMod, err := e.loadModuleInternal(depPath, needed, depSys)
			if err != nil {
				if e.cfg.Verbose {
					fmt.Printf("[link] DT_NEEDED %s load failed (%v) — continuing\n", needed, err)
				}
				continue
			}
			deps = append(deps, depMod)
		}
	}

	e.linkTouched()
	base := e.nextBase
	span := (img.LoadSpan + 0xfff) &^ 0xfff
	e.nextBase = base + span + 0x100000 // 1 MiB guard gap between modules

	if err := img.Apply(e.be, base, e.resolveSymbol); err != nil {
		return nil, fmt.Errorf("link %s: %w", name, err)
	}
	for n, off := range img.Exports {
		if fn, isHost := e.hostByName[n]; isHost {
			stub := e.ensureHostStub(n, fn)
			if off+8 <= img.LoadSpan {
				addr := base + off
				fnCopy := fn
				e.hostImpl[addr] = func(em *Emulator, b emu.Backend) {
					if rep, ok := em.replaced[stub]; ok {
						rep(em, b)
						return
					}
					fnCopy(em, b)
				}
				_ = e.be.MemWrite(addr, []byte{0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6})
			}
			continue
		}
		if _, exists := e.syms[n]; !exists {
			e.syms[n] = base + off
		}
	}
	_ = e.be.FlushCache()
	img.DropLinkData()
	m := &Module{Name: name, Base: base, Img: img, path: path, sysLib: sysLib, deps: deps}
	e.modules = append(e.modules, m)
	if e.cfg.Verbose {
		fmt.Printf("[load] %-20s base=0x%x span=0x%x exports=%d needed=%v\n",
			name, base, span, len(img.Exports), img.Needed)
	}
	return m, nil
}

// sysLibAlias translates Android SONAMEs whose characters cannot be stored
// cleanly on all filesystems / git checkouts onto our bundled sdk23 filenames.
func sysLibAlias(name string) string {
	switch name {
	case "libc++.so":
		return "libcpp.so"
	case "libcpp.so":
		return "libc++.so"
	case "libstdc++.so":
		return "libstdcpp.so"
	case "libstdcpp.so":
		return "libstdc++.so"
	}
	return ""
}

func (e *Emulator) locateNeeded(needed, parentPath string) (hostPath string, sysLib bool) {
	base := filepath.Base(needed)
	if parentPath != "" {
		cand := filepath.Join(filepath.Dir(parentPath), base)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, false
		}
	}
	sysDir := filepath.Join(e.cfg.AssetRoot, "android", "sdk23", "lib64")
	for _, fname := range []string{base, sysLibAlias(base)} {
		if fname == "" {
			continue
		}
		cand := filepath.Join(sysDir, fname)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, true
		}
	}
	return "", false
}

// resolveSymbol satisfies loader.Resolver: host override, global export, else a svc stub.
func (e *Emulator) resolveSymbol(name string, weak bool) (uint64, bool) {
	if fn, ok := e.hostByName[name]; ok {
		return e.ensureHostStub(name, fn), true
	}
	if a, ok := e.syms[name]; ok {
		return a, true
	}
	if weak {
		// Leave undefined weak symbols NULL so guest `if (&sym) sym();` probes
		// take the fallback branch instead of hitting a no-op stub.
		return 0, false
	}
	return e.makeStub(name), true
}

// makeStub emits `svc #0 ; ret` at a fresh stub address (traps to onInterrupt,
// which returns to the caller). Used for unresolved imports and JNI table slots.
func (e *Emulator) makeStub(name string) uint64 {
	e.linkTouched()
	a := e.nextStub
	e.nextStub += 8
	_ = e.be.MemWrite(a, []byte{0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6})
	e.stubs[a] = name
	return a
}

// SetupJNI builds a JavaVM + JNIEnv in guest memory: both are pointers to
// function tables filled with svc stubs, so any vm->/env-> call traps to Go.
func (e *Emulator) SetupJNI() uint64 {
	const envSlots = 256 // > 232 JNINativeInterface entries
	envTable := e.Alloc(envSlots*8, emu.ProtRead|emu.ProtWrite)
	for i := 0; i < envSlots; i++ {
		stub := e.makeStub(fmt.Sprintf("JNIEnv[%d]", i))
		e.jniDispatch[stub] = i
		_ = putU64(e.be, envTable+uint64(i)*8, stub)
	}
	envPtr := e.Alloc(8, emu.ProtRead|emu.ProtWrite)
	_ = putU64(e.be, envPtr, envTable)
	e.jniEnv = envPtr

	const vmSlots = 16 // JNIInvokeInterface
	vmTable := e.Alloc(vmSlots*8, emu.ProtRead|emu.ProtWrite)
	for i := 0; i < vmSlots; i++ {
		_ = putU64(e.be, vmTable+uint64(i)*8, e.makeStub(fmt.Sprintf("JavaVM[%d]", i)))
	}
	e.getEnvStub = e.makeStub("JavaVM!GetEnv")
	_ = putU64(e.be, vmTable+4*8, e.getEnvStub) // AttachCurrentThread
	_ = putU64(e.be, vmTable+6*8, e.getEnvStub) // GetEnv
	_ = putU64(e.be, vmTable+7*8, e.getEnvStub) // AttachCurrentThreadAsDaemon
	vmPtr := e.Alloc(8, emu.ProtRead|emu.ProtWrite)
	_ = putU64(e.be, vmPtr, vmTable)
	e.javaVM = vmPtr
	return vmPtr
}

// JavaVM returns the guest JavaVM*, building the JNI tables on first use.
func (e *Emulator) JavaVM() uint64 {
	if e.javaVM == 0 {
		e.SetupJNI()
	}
	return e.javaVM
}

// JNIEnv returns the guest JNIEnv* (a pointer to the function table), building
// the JNI tables on first use.
func (e *Emulator) JNIEnv() uint64 {
	if e.jniEnv == 0 {
		e.SetupJNI()
	}
	return e.jniEnv
}

// Sym returns a resolved global symbol address.
func (e *Emulator) Sym(name string) (uint64, bool) { a, ok := e.syms[name]; return a, ok }

// insnAt reads the 4-byte instruction at addr.
func (e *Emulator) insnAt(addr uint64) (uint32, bool) {
	raw, err := e.be.MemRead(addr, 4)
	if err != nil || len(raw) < 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(raw), true
}

// defaultMaxSyscalls is the per-call syscall budget when Config.MaxSyscalls is 0.
const defaultMaxSyscalls = 200000

func (e *Emulator) syscallLimit() int {
	switch n := e.cfg.MaxSyscalls; {
	case n == 0:
		return defaultMaxSyscalls
	case n < 0:
		return 0
	default:
		return n
	}
}

// logf reports why the emulator is about to stop a call. The reason also goes
// into the error the call returns, so it is only printed in verbose mode — a
// library has no business writing to its host's stdout unasked.
func (e *Emulator) logf(format string, args ...any) {
	if e.cfg.Verbose {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}
}

// onInterrupt handles SVC: a stub call (replaced fn, JNI slot, host fn, or
// unresolved import) or a real Linux syscall.
func (e *Emulator) onInterrupt(b emu.Backend, intno uint32) {
	pc, _ := b.RegRead(emu.RegPC)
	if intno != emu.IntrSVC {
		insn, _ := e.insnAt(pc)
		e.stopNote = fmt.Sprintf("non-syscall exception %d (insn %#08x)", intno, insn)
		e.logf("[cpu] non-syscall exception at pc=0x%x (insn=%#08x intno=%d) %s — stopping",
			pc, insn, intno, e.NearestSym(pc))
		_ = b.Stop()
		return
	}
	svc := pc - 4
	if svc == e.getEnvStub { // JavaVM->GetEnv / AttachCurrentThread*
		envpp, _ := b.RegRead(emu.RegX1)
		_ = putU64(b, envpp, e.jniEnv)
		_ = b.RegWrite(emu.RegX0, 0) // JNI_OK
		return
	}
	if fn, ok := e.replaced[svc]; ok { // user Replace()d function (checked before hostImpl!)
		fn(e, b)
		return
	}
	if idx, ok := e.jniDispatch[svc]; ok { // JNIEnv->function(...)
		e.handleJNI(idx, b)
		return
	}
	if fn, ok := e.hostImpl[svc]; ok { // Go-implemented libc/libdl function
		fn(e, b)
		return
	}
	if name, ok := e.stubs[svc]; ok {
		e.stubHits[name]++
		if e.cfg.Verbose {
			fmt.Printf("[stub] %s() -> 0\n", name)
		}
		_ = b.RegWrite(emu.RegX0, 0)
		return
	}
	num, _ := b.RegRead(emu.RegX8)
	sched := isSchedSyscall(num)
	if !e.canSuspend() { // (a thread that can be suspended is preempted instead, below)
		count := &e.scCount
		if sched {
			// Counted too: a loop that only waits or yields for something that
			// never happens is as much a runaway as any other.
			count = &e.schedOps
		}
		*count++
		if limit := e.syscallLimit(); limit > 0 && *count > limit {
			e.stopNote = fmt.Sprintf("more than %d syscalls in one call (Config.MaxSyscalls)", limit)
			e.logf("[guard] runaway syscalls — stopping emulation")
			_ = b.Stop()
			return
		}
	}
	if !sched || !e.handleSchedSyscall(b, num) {
		e.kctx.Dispatch()
	}
	if e.canSuspend() && e.slice.yield == yieldNone {
		if e.slice.ops++; e.slice.ops > fiberSliceCap {
			e.suspend(b, yieldPreempt)
		}
	}
}

// ErrCallTimeout is returned (wrapped) by a guest call that ran longer than
// Config.CallTimeout.
var ErrCallTimeout = errors.New("guest call timed out")

// CallFunc invokes guest code at addr with any number of integer/pointer args
// (X0..X7, spilling args[8:] onto a 16-byte-aligned AAPCS64 stack frame),
// returning X0. LR is set to a sentinel so emulation stops cleanly on return.
//
// The call is bounded by Config.CallTimeout and, on a Pool worker, by the
// context the worker was acquired with. Use CallFuncContext to pass a context
// directly.
func (e *Emulator) CallFunc(addr uint64, args ...uint64) (uint64, error) {
	return e.callFunc(e.leaseCtx, addr, intArgs(args))
}

// CallFuncContext is CallFunc with a context: when ctx is cancelled or its
// deadline passes while the guest is still running, emulation is stopped and
// the call returns an error wrapping ctx.Err(). Guest state is then wherever
// execution happened to be; Restore a snapshot (or discard the emulator) before
// relying on it again.
func (e *Emulator) CallFuncContext(ctx context.Context, addr uint64, args ...uint64) (uint64, error) {
	return e.callFunc(ctx, addr, intArgs(args))
}

// interrupted reports why the watchdog stopped the call in progress, or nil.
func (e *Emulator) interrupted() error {
	if p := e.interrupt.Load(); p != nil {
		return *p
	}
	return nil
}

// armWatchdog starts the goroutine that stops the engine when ctx ends or
// Config.CallTimeout elapses. It returns nil when there is nothing to watch;
// otherwise the returned function must be called once the run is over — it
// waits for the goroutine, so a late Stop cannot leak into the next call, and
// reports the cause if the watchdog fired.
func (e *Emulator) armWatchdog(ctx context.Context) (disarm func() error, err error) {
	var done <-chan struct{}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		done = ctx.Done()
	}
	timeout := e.cfg.CallTimeout
	if done == nil && timeout <= 0 {
		return nil, nil
	}
	e.interrupt.Store(nil)
	var timer *time.Timer
	var expired <-chan time.Time
	if timeout > 0 {
		timer = time.NewTimer(timeout)
		expired = timer.C
	}
	be := e.be
	quit, exited := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(exited)
		var cause error
		select {
		case <-quit:
			return
		case <-done:
			cause = ctx.Err()
		case <-expired:
			cause = fmt.Errorf("%w after %s", ErrCallTimeout, timeout)
		}
		e.interrupt.Store(&cause)
		// Starting a run clears any earlier stop request, so one that arrives
		// just before the run (or a nested one) begins is lost. Keep asking until
		// the call is over.
		for {
			_ = be.Stop()
			select {
			case <-quit:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	return func() error {
		close(quit)
		<-exited
		if timer != nil {
			timer.Stop()
		}
		cause := e.interrupted()
		e.interrupt.Store(nil)
		return cause
	}, nil
}

// guestArgs are the arguments of a guest call by where AAPCS64 puts them.
type guestArgs struct {
	x     []uint64 // X0..X7
	d     []uint64 // D0..D7, as raw bits
	stack []uint64 // whatever did not fit, in order, one 8-byte slot each
	fpRet bool     // the result is in D0 instead of X0
}

func intArgs(args []uint64) guestArgs {
	n := min(len(args), 8)
	return guestArgs{x: args[:n], stack: args[n:]}
}

func (e *Emulator) callFunc(ctx context.Context, addr uint64, args guestArgs) (ret uint64, err error) {
	if e.closed() {
		return 0, errClosed
	}
	if e.callDepth > 0 {
		// Re-entrant call: we are inside a host callback and the outer guest
		// call is suspended mid-flight. Running the callee moves PC to the
		// sentinel and overwrites LR (and every caller-saved register), so
		// without this the outer call would "return" the moment the callback
		// finished, silently skipping the rest of the guest function.
		if cause := e.interrupted(); cause != nil {
			return 0, fmt.Errorf("call @0x%x: %w", addr, cause)
		}
		saved, err := e.be.SaveContext()
		if err != nil {
			return 0, fmt.Errorf("nested call @0x%x: save context: %w", addr, err)
		}
		savedSC, savedSched := e.scCount, e.schedOps
		defer func() {
			_ = e.be.RestoreContext(saved)
			_ = saved.Free()
			e.scCount, e.schedOps = savedSC, savedSched
			// Starting the nested run cleared any stop request aimed at the outer
			// one; if the watchdog fired meanwhile, ask again.
			if e.interrupted() != nil {
				_ = e.be.Stop()
			}
		}()
	} else {
		// A call that does not return (fault, stop, timeout) leaves SP deep in
		// the callee's frames. Put it back, or every failed call would eat a
		// little more of the stack until the next one overflowed it.
		if !e.topSPValid {
			if sp, rerr := e.be.RegRead(emu.RegSP); rerr == nil {
				e.topSP, e.topSPValid = sp, true
			}
		}
		defer func() {
			if err != nil && e.topSPValid {
				_ = e.be.RegWrite(emu.RegSP, e.topSP)
			}
		}()
		// (Not named err: the deferred functions here must see the result.)
		disarm, armErr := e.armWatchdog(ctx)
		if armErr != nil {
			return 0, fmt.Errorf("call @0x%x: %w", addr, armErr)
		}
		if disarm != nil {
			defer func() {
				// A call that still returned normally beat the watchdog; keep
				// its result.
				if cause := disarm(); cause != nil && err != nil {
					ret, err = 0, fmt.Errorf("call @0x%x: %w", addr, cause)
				}
			}()
		}
	}
	e.callDepth++
	defer func() { e.callDepth-- }()
	if len(args.stack) > 0 {
		origSP, err := e.be.RegRead(emu.RegSP)
		if err != nil {
			return 0, err
		}
		space := (uint64(len(args.stack))*8 + 15) &^ 15 // 16-byte aligned per AAPCS64
		sp := origSP - space
		for i, v := range args.stack {
			if err := putU64(e.be, sp+uint64(i)*8, v); err != nil {
				return 0, err
			}
		}
		if err := e.be.RegWrite(emu.RegSP, sp); err != nil {
			return 0, err
		}
		defer func() { _ = e.be.RegWrite(emu.RegSP, origSP) }()
	}

	for i, v := range args.d {
		if err := e.be.RegWrite(emu.RegD0+emu.Reg(i), v); err != nil {
			return 0, err
		}
	}
	e.scCount, e.schedOps, e.stuckWaits = 0, 0, 0
	e.stopNote = ""
	x0, pc, err := e.runGuest(addr, args.x)
	if err != nil {
		return 0, fmt.Errorf("emu_start @0x%x: %w", addr, err)
	}
	if pc != sentinel {
		if e.kctx.Exited {
			return 0, fmt.Errorf("call @0x%x: guest exited (code %d) before returning", addr, e.kctx.ExitCode)
		}
		if e.stopNote != "" {
			return 0, fmt.Errorf("call @0x%x: stopped at 0x%x (%s): %s", addr, pc, e.NearestSym(pc), e.stopNote)
		}
		return 0, fmt.Errorf("call @0x%x: stopped at 0x%x, not the return sentinel", addr, pc)
	}
	if args.fpRet {
		return e.be.RegRead(emu.RegD0)
	}
	return x0, nil
}

// runGuest runs guest code at addr with regArgs in X0.. and LR on the sentinel,
// and reports X0 and the PC execution stopped at.
func (e *Emulator) runGuest(addr uint64, regArgs []uint64) (x0, pc uint64, err error) {
	if fc, ok := e.be.(emu.FastCaller); ok {
		return fc.FastCall(addr, sentinel, regArgs)
	}
	for i, a := range regArgs {
		if err := e.be.RegWrite(emu.RegX0+emu.Reg(i), a); err != nil {
			return 0, 0, err
		}
	}
	if err := e.be.RegWrite(emu.RegLR, sentinel); err != nil {
		return 0, 0, err
	}
	if err := e.be.Start(addr, sentinel); err != nil {
		return 0, 0, err
	}
	if pc, err = e.be.RegRead(emu.RegPC); err != nil {
		return 0, 0, err
	}
	x0, err = e.be.RegRead(emu.RegX0)
	return x0, pc, err
}

// CallSymbol calls an exported function by name (supports >8 integer args).
func (e *Emulator) CallSymbol(name string, args ...uint64) (uint64, error) {
	addr, ok := e.Sym(name)
	if !ok {
		return 0, fmt.Errorf("symbol %q not found", name)
	}
	return e.CallFunc(addr, args...)
}

// CallOffset calls a function at module base + offset — for non-exported entry
// points located by reverse engineering (unidbg's module.callFunction(offset)).
// A nil module means the main module (Config.SOPath or first LoadLibrary).
func (e *Emulator) CallOffset(m *Module, offset uint64, args ...uint64) (uint64, error) {
	if m == nil {
		m = e.main
	}
	if m == nil {
		return 0, fmt.Errorf("CallOffset: no module (set Config.SOPath or pass a module)")
	}
	return e.CallFunc(m.Base+offset, args...)
}

// NearestSym maps a guest address to "module!symbol+0xNN" in O(log N) time
// using both .dynsym and .symtab symbols.
func (e *Emulator) NearestSym(addr uint64) string {
	m := e.ModuleAt(addr)
	if m == nil {
		return fmt.Sprintf("0x%x", addr)
	}
	rel := addr - m.Base
	symName, symOff, ok := m.Img.ResolveAddr(rel)
	if !ok || symName == "" {
		return fmt.Sprintf("%s+0x%x", m.Name, rel)
	}
	return fmt.Sprintf("%s!%s+0x%x", m.Name, symName, rel-symOff)
}

// RunInit runs a module's DT_NEEDED dependencies' initializers first, then its
// own DT_INIT and init_array (in order), matching the Android dynamic linker.
// Idempotent: each module's initializers run at most once, and if they failed,
// every further call returns that error.
func (e *Emulator) RunInit(m *Module) error {
	if m == nil {
		return nil
	}
	if !m.init.done {
		e.linkTouched()
		m.init.done = true
		m.init.err = e.runInit(m)
	}
	return m.init.err
}

func (e *Emulator) runInit(m *Module) error {
	for _, dep := range m.deps {
		if err := e.RunInit(dep); err != nil {
			return err
		}
	}
	if m.Img.Init != 0 {
		if _, err := e.CallFunc(m.Base + m.Img.Init); err != nil {
			return fmt.Errorf("%s DT_INIT: %w", m.Name, err)
		}
	}
	ptrs, err := e.InitArrayPtrs(m)
	if err != nil {
		return err
	}
	for i, addr := range ptrs {
		if addr == 0 || addr == ^uint64(0) {
			continue
		}
		if _, err := e.CallFunc(addr); err != nil {
			return fmt.Errorf("%s init_array[%d] @0x%x: %w", m.Name, i, addr, err)
		}
	}
	return nil
}

func putU64(be emu.Backend, addr, val uint64) error {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], val)
	return be.MemWrite(addr, b[:])
}

// InitArrayPtrs reads the module's init_array function pointers from guest
// memory AFTER relocation.
func (e *Emulator) InitArrayPtrs(m *Module) ([]uint64, error) {
	var ptrs []uint64
	for i := 0; i < m.Img.InitArrayLen; i++ {
		b, err := e.be.MemRead(m.Base+m.Img.InitArrayAddr+uint64(i)*8, 8)
		if err != nil {
			return nil, err
		}
		ptrs = append(ptrs, binary.LittleEndian.Uint64(b))
	}
	return ptrs, nil
}

// formatMaps renders a realistic Linux /proc/self/maps reflecting every
// currently mapped module segment, heap, mmap allocation, stack, and TLS block.
func (e *Emulator) formatMaps() string {
	type mapEntry struct {
		lo, hi uint64
		perms  string
		off    uint64
		label  string
	}
	var entries []mapEntry
	for _, m := range e.modules {
		gp := m.guestPath(e.cfg.ProcessName)
		for _, s := range m.Img.Segments {
			lo := m.Base + (s.Vaddr &^ 0xfff)
			hi := m.Base + ((s.Vaddr + s.MemSz + 0xfff) &^ 0xfff)
			off := s.Off &^ 0xfff
			entries = append(entries, mapEntry{
				lo:    lo,
				hi:    hi,
				perms: elfPermStr(s.Flags),
				off:   off,
				label: gp,
			})
		}
	}
	if e.kctx != nil {
		if top := e.kctx.BrkTop(); top > kernel.BrkBase {
			entries = append(entries, mapEntry{kernel.BrkBase, top, "rw-p", 0, "[heap]"})
		}
	}
	entries = append(entries, mapEntry{stubBase, stubBase + stubSize, "rwxp", 0, "[anon:stubs]"})
	for _, r := range e.mem.Regions() {
		label := "[anon:" + r.Desc + "]"
		if r.Desc == "" {
			label = "[anon]"
		}
		entries = append(entries, mapEntry{r.Addr, r.Addr + r.Size, protPermStr(r.Prot), 0, label})
	}
	entries = append(entries,
		mapEntry{stackBase, stackBase + stackSize, "rw-p", 0, "[stack]"},
		mapEntry{tlsBase, tlsBase + tlsSize, "rw-p", 0, "[anon:tls]"},
	)
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].lo != entries[j].lo {
			return entries[i].lo < entries[j].lo
		}
		return entries[i].hi < entries[j].hi
	})
	var b strings.Builder
	for _, en := range entries {
		fmt.Fprintf(&b, "%08x-%08x %s %08x 00:00 0          %s\n",
			en.lo, en.hi, en.perms, en.off, en.label)
	}
	return b.String()
}

func elfPermStr(f elf.ProgFlag) string {
	out := [4]byte{'-', '-', '-', 'p'}
	if f&elf.PF_R != 0 {
		out[0] = 'r'
	}
	if f&elf.PF_W != 0 {
		out[1] = 'w'
	}
	if f&elf.PF_X != 0 {
		out[2] = 'x'
	}
	return string(out[:])
}

func protPermStr(p int) string {
	out := [4]byte{'-', '-', '-', 'p'}
	if p&emu.ProtRead != 0 {
		out[0] = 'r'
	}
	if p&emu.ProtWrite != 0 {
		out[1] = 'w'
	}
	if p&emu.ProtExec != 0 {
		out[2] = 'x'
	}
	return string(out[:])
}

// Close releases the backend and any suspended thread contexts. Methods called
// afterwards fail with an error or do nothing.
func (e *Emulator) Close() error {
	if e.closed() {
		return nil
	}
	releaseFibers(e.fibers)
	e.fibers = nil
	be := e.be
	e.be, e.kctx.B = closedBackend{}, closedBackend{}
	return be.Close()
}

var errClosed = fmt.Errorf("emulator: closed")

func (e *Emulator) closed() bool { return e.be == emu.Backend(closedBackend{}) }
