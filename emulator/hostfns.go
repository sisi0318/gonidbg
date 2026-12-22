package emulator

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/sisi0318/gonidbg/internal/emu"
)

const dlGlobalHandle = 0x7fff0001 // returned by dlopen(NULL, ...)

// registerHostFns registers libc and libdl functions we implement in Go because
// bionic's versions depend on kernel/linker bootstrap structures (__libc_init /
// soinfo lists) that we replace on the host side.
func registerHostFns(e *Emulator) {
	// AT_RANDOM target: 16 bytes used by stack-guard / canary setup.
	e.atRandom = e.Alloc(16, emu.ProtRead|emu.ProtWrite)
	_ = e.be.MemWrite(e.atRandom, []byte("gonidbg-randseed"))

	// 256-byte scratch buffer for POSIX dlerror() strings.
	e.dlErrBuf = e.Alloc(256, emu.ProtRead|emu.ProtWrite)

	e.hostByName["getauxval"] = hostGetauxval

	// Cooperative pthread support (backed by scheduler.go fibers).
	e.hostByName["pthread_create"] = hostPthreadCreate
	e.hostByName["pthread_join"] = hostPthreadJoin
	e.hostByName["pthread_detach"] = hostRet0

	// Dynamic linker API (libdl.so): backed directly by gonidbg's loader & module table.
	e.hostByName["dlopen"] = hostDlopen
	e.hostByName["android_dlopen_ext"] = hostDlopen
	e.hostByName["dlsym"] = hostDlsym
	e.hostByName["dlclose"] = hostRet0
	e.hostByName["dlerror"] = hostDlerror
	e.hostByName["dladdr"] = hostDladdr

	// Android liblog sink: __android_log_print / __android_log_vprint /
	// __android_log_buf_print format varargs in real AArch64 bionic vsnprintf,
	// then call __android_log_write / __android_log_buf_write via PLT.
	e.hostByName["__android_log_write"] = hostAndroidLogWrite
	e.hostByName["__android_log_buf_write"] = hostAndroidLogBufWrite

	// __system_property_get: override when the host app supplies static
	// Properties or a PropertyProvider; otherwise leave it to /dev/__properties__.
	if e.cfg.PropertyProvider != nil || len(e.cfg.Properties) > 0 {
		e.hostByName["__system_property_get"] = hostSystemPropertyGet
	}
}

// hostSystemPropertyGet implements __system_property_get(name, value) via
// Emulator.GetProperty (SetProperty -> Config.Properties -> PropertyProvider).
func hostSystemPropertyGet(e *Emulator, b emu.Backend) {
	namePtr, _ := b.RegRead(emu.RegX0)
	buf, _ := b.RegRead(emu.RegX1)
	name, _ := e.ReadCStr(namePtr)
	v, ok := e.GetProperty(name)
	if !ok {
		if buf != 0 {
			_ = e.be.MemWrite(buf, []byte{0})
		}
		_ = b.RegWrite(emu.RegX0, 0)
		return
	}
	if len(v) > 91 { // PROP_VALUE_MAX (92) minus the NUL
		v = v[:91]
	}
	if buf != 0 {
		_ = e.be.MemWrite(buf, append([]byte(v), 0))
	}
	_ = b.RegWrite(emu.RegX0, uint64(len(v)))
}

// hostDlopen implements dlopen(filename, flags) and android_dlopen_ext(filename, flags, ext).
func hostDlopen(e *Emulator, b emu.Backend) {
	namePtr, _ := b.RegRead(emu.RegX0)
	if namePtr == 0 {
		e.dlErr = ""
		_ = b.RegWrite(emu.RegX0, dlGlobalHandle)
		return
	}
	rawName, err := e.ReadCStr(namePtr)
	if err != nil || rawName == "" {
		e.dlErr = "dlopen failed: invalid library path"
		_ = b.RegWrite(emu.RegX0, 0)
		return
	}
	base := filepath.Base(rawName)
	if m := e.FindModule(base); m != nil {
		e.dlErr = ""
		_ = b.RegWrite(emu.RegX0, m.Base)
		return
	}

	const rtldNoLoad = 4
	if flags, _ := b.RegRead(emu.RegX1); flags&rtldNoLoad != 0 {
		// The caller only asks whether the library is loaded.
		e.dlErr = fmt.Sprintf("dlopen failed: library %q is not loaded (RTLD_NOLOAD)", rawName)
		_ = b.RegWrite(emu.RegX0, 0)
		return
	}

	// 1) Try VFS guest path (covers FileResolver, AddFile, and /system/lib64/*).
	guestPath := rawName
	if !strings.HasPrefix(guestPath, "/") {
		guestPath = "/system/lib64/" + base
	}
	if data, verr := e.fs.Read(guestPath); verr == nil {
		m, lerr := e.LoadModuleBytes(data, base)
		if lerr == nil {
			// A library that came from the system image is one, wherever its
			// bytes were read from: /proc/self/maps and dladdr must show it
			// under /system/lib64, not under the app's own lib directory.
			m.sysLib = isSystemLibPath(guestPath)
			_ = e.RunInit(m)
			e.dlErr = ""
			_ = b.RegWrite(emu.RegX0, m.Base)
			return
		}
	}

	// 2) Try locating next to main .so or in sdk23 sysroot on the host.
	parentPath := ""
	if e.main != nil {
		parentPath = e.main.path
	}
	if hostPath, sysLib := e.locateNeeded(base, parentPath); hostPath != "" {
		m, lerr := e.loadModuleInternal(hostPath, base, sysLib)
		if lerr == nil {
			if !sysLib {
				_ = e.RunInit(m)
			} else {
				m.init.done = true
			}
			e.dlErr = ""
			_ = b.RegWrite(emu.RegX0, m.Base)
			return
		}
	}

	e.dlErr = fmt.Sprintf("dlopen failed: library %q not found", rawName)
	if e.cfg.Verbose {
		fmt.Printf("[dlopen] %s -> NULL (%s)\n", rawName, e.dlErr)
	}
	_ = b.RegWrite(emu.RegX0, 0)
}

func isSystemLibPath(guestPath string) bool {
	for _, dir := range []string{"/system/", "/vendor/", "/apex/"} {
		if strings.HasPrefix(guestPath, dir) {
			return true
		}
	}
	return false
}

// hostDlsym implements dlsym(handle, symbol).
func hostDlsym(e *Emulator, b emu.Backend) {
	handle, _ := b.RegRead(emu.RegX0)
	symPtr, _ := b.RegRead(emu.RegX1)
	if symPtr == 0 {
		e.dlErr = "dlsym: null symbol name"
		_ = b.RegWrite(emu.RegX0, 0)
		return
	}
	sym, err := e.ReadCStr(symPtr)
	if err != nil || sym == "" {
		e.dlErr = "dlsym: invalid symbol name"
		_ = b.RegWrite(emu.RegX0, 0)
		return
	}

	// RTLD_NEXT (-1 on Android LP64, -2 on some libc headers): search modules
	// loaded after the calling module first, then fall back to global table.
	if handle == ^uint64(0) || handle == ^uint64(1) {
		lr, _ := b.RegRead(emu.RegLR)
		callerMod := e.ModuleAt(lr)
		seenCaller := callerMod == nil
		for _, m := range e.modules {
			if !seenCaller {
				if m == callerMod {
					seenCaller = true
				}
				continue
			}
			if a, ok := m.Sym(sym); ok {
				e.dlErr = ""
				_ = b.RegWrite(emu.RegX0, a)
				return
			}
		}
	}

	// Specific module handle returned by dlopen: check that module and its
	// direct dependencies before falling back to global scope. Note that a
	// host-overridden symbol (e.hostStubs) wins so ReplaceSymbol hooks still fire.
	if a, ok := e.hostStubs[sym]; ok {
		e.dlErr = ""
		_ = b.RegWrite(emu.RegX0, a)
		return
	}
	if handle != 0 && handle != dlGlobalHandle && handle != ^uint64(0) && handle != ^uint64(1) {
		for _, m := range e.modules {
			if m.Base == handle {
				if a, ok := m.Sym(sym); ok {
					e.dlErr = ""
					_ = b.RegWrite(emu.RegX0, a)
					return
				}
				for _, dep := range m.deps {
					if a, ok := dep.Sym(sym); ok {
						e.dlErr = ""
						_ = b.RegWrite(emu.RegX0, a)
						return
					}
				}
				break
			}
		}
	}

	if a, ok := e.Sym(sym); ok {
		e.dlErr = ""
		_ = b.RegWrite(emu.RegX0, a)
		return
	}

	e.dlErr = fmt.Sprintf("undefined symbol: %s", sym)
	if e.cfg.Verbose {
		fmt.Printf("[dlsym] (0x%x, %q) -> NULL\n", handle, sym)
	}
	_ = b.RegWrite(emu.RegX0, 0)
}

// hostDlerror implements POSIX dlerror(): returns a NUL-terminated error string
// from the most recent failed dl* call and clears the error latch.
func hostDlerror(e *Emulator, b emu.Backend) {
	if e.dlErr == "" {
		_ = b.RegWrite(emu.RegX0, 0)
		return
	}
	msg := e.dlErr
	e.dlErr = ""
	if len(msg) > 255 {
		msg = msg[:255]
	}
	_ = e.WriteCString(e.dlErrBuf, msg)
	_ = b.RegWrite(emu.RegX0, e.dlErrBuf)
}

// hostDladdr implements dladdr(const void* addr, Dl_info* info).
// LP64 Dl_info layout (32 bytes):
//
//	+0x00 const char *dli_fname
//	+0x08 void       *dli_fbase
//	+0x10 const char *dli_sname
//	+0x18 void       *dli_saddr
func hostDladdr(e *Emulator, b emu.Backend) {
	addr, _ := b.RegRead(emu.RegX0)
	info, _ := b.RegRead(emu.RegX1)
	if info == 0 {
		_ = b.RegWrite(emu.RegX0, 0)
		return
	}
	m := e.ModuleAt(addr)
	if m == nil {
		var zero [32]byte
		_ = e.be.MemWrite(info, zero[:])
		_ = b.RegWrite(emu.RegX0, 0)
		return
	}
	fnamePtr := e.internDlStr(m.guestPath(e.cfg.ProcessName))
	var snamePtr, saddr uint64
	if symName, symOff, ok := m.Img.ResolveAddr(addr - m.Base); ok && symName != "" {
		snamePtr = e.internDlStr(symName)
		saddr = m.Base + symOff
	}
	_ = putU64(b, info+0x00, fnamePtr)
	_ = putU64(b, info+0x08, m.Base)
	_ = putU64(b, info+0x10, snamePtr)
	_ = putU64(b, info+0x18, saddr)
	_ = b.RegWrite(emu.RegX0, 1)
}

func (e *Emulator) internDlStr(s string) uint64 {
	if p, ok := e.dlStrCache[s]; ok {
		return p
	}
	p := e.WriteCStringAlloc(s)
	e.dlStrCache[s] = p
	return p
}

// hostPthreadCreate(thread*, attr, start, arg) registers the start routine as a
// scheduler fiber (its own stack, isolated TLS, and CPU context) and returns 0.
func hostPthreadCreate(e *Emulator, b emu.Backend) {
	thr, _ := b.RegRead(emu.RegX0)
	routine, _ := b.RegRead(emu.RegX2)
	arg, _ := b.RegRead(emu.RegX3)
	f := e.newFiber(routine, arg)
	if e.cfg.Verbose {
		fmt.Printf("[pthread_create] fiber %d routine=0x%x (%s) arg=0x%x\n", f.id, routine, e.NearestSym(routine), arg)
	}
	if thr != 0 {
		_ = putU64(b, thr, fiberHandle(f.id))
	}
	_ = b.RegWrite(emu.RegX0, 0)
}

// hostPthreadJoin(thread, void** retval) waits for the thread to finish, running
// it and any others meanwhile, and stores its result. If the thread can never
// finish (it waits for something nobody is left to do) it returns EDEADLK.
func hostPthreadJoin(e *Emulator, b emu.Backend) {
	tid, _ := b.RegRead(emu.RegX0)
	retp, _ := b.RegRead(emu.RegX1)
	var result, rc uint64
	f := e.fiberByHandle(tid)
	if f != nil && f.state != fsDone && f != e.slice.fiber {
		if e.canSuspend() {
			// Suspend the caller; it makes this call again once f is done.
			pc, _ := b.RegRead(emu.RegPC)
			e.slice.join, e.slice.retry = f, pc-4
			e.suspend(b, yieldJoin)
			return
		}
		switch e.blockOn(b, fmt.Sprintf("in pthread_join of thread %d", f.id), noTimeout,
			func() bool { return f.state == fsDone }) {
		case schedAborted, schedExhausted:
			return
		}
	}
	switch {
	case f == nil:
	case f.state == fsDone:
		result = f.ret
		e.forgetFiber(f) // joined: nothing can ask about it again
	default:
		const edeadlk = 35
		rc = edeadlk
		e.logf("[pthread_join] thread %d is blocked for good — returning EDEADLK", f.id)
	}
	if retp != 0 {
		_ = putU64(b, retp, result)
	}
	_ = b.RegWrite(emu.RegX0, rc)
}

func hostRet0(e *Emulator, b emu.Backend) { _ = b.RegWrite(emu.RegX0, 0) }

func logPrioChar(prio int) byte {
	switch prio {
	case 2:
		return 'V'
	case 3:
		return 'D'
	case 4:
		return 'I'
	case 5:
		return 'W'
	case 6:
		return 'E'
	case 7:
		return 'F'
	default:
		return 'I'
	}
}

func (e *Emulator) emitLogcat(prio int, tagPtr, msgPtr uint64) uint64 {
	var msgLen int
	if e.cfg.Logcat == nil && !e.cfg.Verbose {
		if s, err := e.ReadCStr(msgPtr); err == nil {
			msgLen = len(s)
		}
		return uint64(msgLen + 1)
	}
	tag, _ := e.ReadCStr(tagPtr)
	msg, _ := e.ReadCStr(msgPtr)
	msgLen = len(msg)
	clean := strings.TrimRight(msg, "\r\n")
	if e.cfg.Logcat != nil {
		e.cfg.Logcat(prio, tag, clean)
	} else if e.cfg.Verbose {
		fmt.Printf("[logcat] %c/%s: %s\n", logPrioChar(prio), tag, clean)
	}
	return uint64(msgLen + 1)
}

// hostAndroidLogWrite implements __android_log_write(int prio, const char* tag, const char* msg).
func hostAndroidLogWrite(e *Emulator, b emu.Backend) {
	prio, _ := b.RegRead(emu.RegX0)
	tagPtr, _ := b.RegRead(emu.RegX1)
	msgPtr, _ := b.RegRead(emu.RegX2)
	ret := e.emitLogcat(int(int32(prio)), tagPtr, msgPtr)
	_ = b.RegWrite(emu.RegX0, ret)
}

// hostAndroidLogBufWrite implements __android_log_buf_write(int bufID, int prio, const char* tag, const char* msg).
func hostAndroidLogBufWrite(e *Emulator, b emu.Backend) {
	prio, _ := b.RegRead(emu.RegX1)
	tagPtr, _ := b.RegRead(emu.RegX2)
	msgPtr, _ := b.RegRead(emu.RegX3)
	ret := e.emitLogcat(int(int32(prio)), tagPtr, msgPtr)
	_ = b.RegWrite(emu.RegX0, ret)
}

// hostGetauxval implements getauxval(type) without bionic's __libc_auxv.
func hostGetauxval(e *Emulator, b emu.Backend) {
	t, _ := b.RegRead(emu.RegX0)
	var v uint64
	switch t {
	case 4: // AT_PHENT
		v = 56
	case 6: // AT_PAGESZ
		v = 0x1000
	case 11, 12, 13, 14: // AT_UID, AT_EUID, AT_GID, AT_EGID
		v = 10000
	case 16: // AT_HWCAP (kept 0 for deterministic code paths across backends)
		v = 0
	case 17: // AT_CLKTCK
		v = 100
	case 23: // AT_SECURE
		v = 0
	case 25: // AT_RANDOM -> pointer to 16 random bytes
		v = e.atRandom
	case 26: // AT_HWCAP2
		v = 0
	default:
		v = 0
	}
	_ = b.RegWrite(emu.RegX0, v)
}
