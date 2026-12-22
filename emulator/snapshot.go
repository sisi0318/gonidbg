package emulator

import (
	"bytes"
	"debug/elf"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
)

// Snapshot is a full, restorable image of one emulator's mutable guest+host
// state, captured after boot/init. Restoring it rewinds the instance to that
// exact point so a pooled emulator can serve thousands of calls while every
// call runs against pristine post-boot state.
//
// On backends implementing emu.MemSnapshotter (the pure-Go interpreter), memory
// restore tracks dirty 4 KiB pages and runs in O(dirty pages) — typically a few
// microseconds instead of copying the entire 8 MiB stack + writable heap.
//
// Not safe for concurrent use on the same Emulator; see Pool for concurrent
// request dispatch across snapshotted workers.
type Snapshot struct {
	cpu          emu.CPUContext  // full register file (GP + SIMD + SP/PC/PSTATE/TPIDR)
	memSnap      emu.MemSnapshot // fast page-level snapshot (non-nil on interp)
	writable     []memWrite      // fallback region bytes (Unicorn / dynarmic)
	code         []memWrite      // fallback bytes of read-only module and executable memory
	regions      []memRange      // fallback region protections
	layout       []memory.Region // mmap-arena allocator table
	mmapTop      uint64          // mmap-arena cursor
	kstate       kernel.State    // brk / exit latch / fds / FS overlay
	vmstate      dvm.VMState     // JNI object-handle table
	classRefs    map[string]dvm.Ref
	staticFields map[string]uint64
	natives      map[string]uint64
	props        map[string]string
	dlStrCache   map[string]uint64
	locals       localRefs         // JNI local references of the main thread
	globalRefs   map[dvm.Ref]uint8 // JNI global references
	files        vfs.Files         // AddFile
	classFilter  map[string]bool   // SetFoundClassFilter; replaced as a whole, never modified
	fibers       []*fiber          // guest threads that had not been joined yet
	nextFiberID  int
	schedNow     time.Duration
	link         linkSnapshot
}

// linkSnapshot is the module table plus the symbol, stub, host-function and
// function-replacement maps. Guest memory is rewound by Restore, so these have to be rewound with
// it: a library loaded after the snapshot (a guest dlopen, typically) would
// otherwise stay listed with its symbols pointing at pages that no longer
// exist, and the next call into it would fault. Likewise for Replace: the
// trampoline at the function's entry comes and goes with guest memory.
type linkSnapshot struct {
	gen                uint64
	modules            []*Module
	init               []initState // of each module
	main               *Module
	nextBase, nextStub uint64
	syms               map[string]uint64
	stubs              map[uint64]string
	hostByName         map[string]hostFn
	hostStubs          map[string]uint64
	hostImpl           map[uint64]hostFn
	replaced           map[uint64]hostFn
	origBytes          map[uint64][]byte
}

func (e *Emulator) snapshotLink() linkSnapshot {
	ls := linkSnapshot{
		gen:        e.linkGen,
		modules:    slices.Clone(e.modules),
		init:       make([]initState, len(e.modules)),
		main:       e.main,
		nextBase:   e.nextBase,
		nextStub:   e.nextStub,
		syms:       maps.Clone(e.syms),
		stubs:      maps.Clone(e.stubs),
		hostByName: maps.Clone(e.hostByName),
		hostStubs:  maps.Clone(e.hostStubs),
		hostImpl:   maps.Clone(e.hostImpl),
		replaced:   maps.Clone(e.replaced),
		origBytes:  maps.Clone(e.origBytes),
	}
	for i, m := range e.modules {
		ls.init[i] = m.init
	}
	return ls
}

// restoreLink rewinds the link state to ls. The maps are cloned again so the
// snapshot stays reusable; this only runs when the state actually changed.
func (e *Emulator) restoreLink(ls *linkSnapshot) {
	if e.linkGen == ls.gen {
		return
	}
	e.modules = slices.Clone(ls.modules)
	for i, m := range e.modules {
		m.init = ls.init[i]
	}
	e.main = ls.main
	e.nextBase, e.nextStub = ls.nextBase, ls.nextStub
	e.syms = maps.Clone(ls.syms)
	e.stubs = maps.Clone(ls.stubs)
	e.hostByName = maps.Clone(ls.hostByName)
	e.hostStubs = maps.Clone(ls.hostStubs)
	e.hostImpl = maps.Clone(ls.hostImpl)
	e.replaced = maps.Clone(ls.replaced)
	e.origBytes = maps.Clone(ls.origBytes)
	clear(e.loading)
	e.linkGen = ls.gen
}

// modulesNotIn lists the currently loaded modules that ls does not know.
func (e *Emulator) modulesNotIn(ls *linkSnapshot) []*Module {
	if e.linkGen == ls.gen {
		return nil
	}
	var extra []*Module
	for _, m := range e.modules {
		if !slices.Contains(ls.modules, m) {
			extra = append(extra, m)
		}
	}
	return extra
}

type memWrite struct {
	addr uint64
	prot int
	data []byte
}

type memRange struct {
	addr uint64
	size uint64
	prot int
}

func pageDown(x uint64) uint64 { return x &^ 0xfff }
func pageUp(x uint64) uint64   { return (x + 0xfff) &^ 0xfff }

func (e *Emulator) guestRanges() []memRange {
	rs := []memRange{
		{stackBase, stackSize, emu.ProtRead | emu.ProtWrite},
		{tlsBase, tlsSize, emu.ProtRead | emu.ProtWrite},
		{stubBase, stubSize, emu.ProtAll},
	}
	for _, m := range e.modules {
		for _, s := range m.Img.Segments {
			va := m.Base + pageDown(s.Vaddr)
			rs = append(rs, memRange{va, pageUp(s.Vaddr+s.MemSz) - pageDown(s.Vaddr), segProt(s.Flags)})
		}
	}
	if top := e.kctx.BrkTop(); top > kernel.BrkBase {
		rs = append(rs, memRange{kernel.BrkBase, top - kernel.BrkBase, emu.ProtRead | emu.ProtWrite})
	}
	for _, r := range e.mem.Regions() {
		rs = append(rs, memRange{r.Addr, r.Size, r.Prot})
	}
	return rs
}

func segProt(f elf.ProgFlag) int {
	p := 0
	if f&elf.PF_R != 0 {
		p |= emu.ProtRead
	}
	if f&elf.PF_W != 0 {
		p |= emu.ProtWrite
	}
	if f&elf.PF_X != 0 {
		p |= emu.ProtExec
	}
	return p
}

// Snapshot captures the current guest+host state. Take it once right after
// New() (and any Replace/SetProperty/warm-up setup), then Restore before each
// reused call. Guest threads that have not finished are part of it. Call Free
// when discarding the snapshot.
func (e *Emulator) Snapshot() (*Snapshot, error) {
	if e.closed() {
		return nil, errClosed
	}
	if slices.ContainsFunc(e.fibers, func(f *fiber) bool { return f.state == fsRunning }) {
		return nil, fmt.Errorf("snapshot: called from inside a guest thread")
	}
	// Materialize JNI tables before capturing the arena cursor so later JNI use
	// never collides with rewound scratch allocations.
	e.JavaVM()
	e.JNIEnv()

	cpu, err := e.be.SaveContext()
	if err != nil {
		return nil, fmt.Errorf("snapshot: save cpu: %w", err)
	}

	var (
		memSnap  emu.MemSnapshot
		regions  []memRange
		writable []memWrite
		code     []memWrite
	)
	if ms, ok := e.be.(emu.MemSnapshotter); ok {
		memSnap, err = ms.SnapshotMem()
		if err != nil {
			_ = cpu.Free()
			return nil, fmt.Errorf("snapshot: save mem: %w", err)
		}
	} else {
		regions = e.guestRanges()
		for _, r := range regions {
			isWritable := r.prot&emu.ProtWrite != 0
			if !isWritable && r.prot&emu.ProtExec == 0 && e.ModuleAt(r.addr) == nil {
				continue // a reservation (PROT_NONE), possibly huge
			}
			data, err := e.be.MemRead(r.addr, r.size)
			if err != nil {
				continue
			}
			w := memWrite{addr: r.addr, prot: r.prot, data: data}
			if isWritable {
				writable = append(writable, w)
			} else {
				code = append(code, w)
			}
		}
	}

	e.patchable = true

	regs := e.mem.Regions()
	layout := make([]memory.Region, len(regs))
	copy(layout, regs)

	classRefs := make(map[string]dvm.Ref, len(e.classRefs))
	for k, v := range e.classRefs {
		classRefs[k] = v
	}
	staticFields := make(map[string]uint64, len(e.staticFields))
	for k, v := range e.staticFields {
		staticFields[k] = v
	}
	natives := make(map[string]uint64, len(e.natives))
	for k, v := range e.natives {
		natives[k] = v
	}
	props := make(map[string]string, len(e.props))
	for k, v := range e.props {
		props[k] = v
	}
	dlStrCache := make(map[string]uint64, len(e.dlStrCache))
	for k, v := range e.dlStrCache {
		dlStrCache[k] = v
	}

	return &Snapshot{
		cpu:          cpu,
		memSnap:      memSnap,
		writable:     writable,
		code:         code,
		regions:      regions,
		layout:       layout,
		mmapTop:      e.mem.MmapTop(),
		kstate:       e.kctx.Snapshot(),
		vmstate:      e.vm.Snapshot(),
		classRefs:    classRefs,
		staticFields: staticFields,
		natives:      natives,
		props:        props,
		dlStrCache:   dlStrCache,
		locals:       e.mainJNI.refs.clone(),
		globalRefs:   maps.Clone(e.globalRefs),
		files:        e.fs.Files(),
		classFilter:  e.classFilter,
		fibers:       copyFibers(e.fibers),
		nextFiberID:  e.nextFiberID,
		schedNow:     e.schedNow,
		link:         e.snapshotLink(),
	}, nil
}

// Restore rewinds the emulator to snap: guest memory, registers and threads,
// the kernel and JNI state, loaded modules, and what was set up through
// Replace, AddFile, SetProperty and SetFoundClassFilter. It leaves alone what
// only observes the guest: inline hooks, traces, and the Logcat, Strace and
// JNITrace sinks. (A Pool resets those too, between leases.)
func (e *Emulator) Restore(snap *Snapshot) error {
	if snap == nil {
		return fmt.Errorf("restore: nil snapshot")
	}
	if e.closed() {
		return errClosed
	}

	// The contexts of suspended threads are C allocations on Unicorn/dynarmic.
	releaseFibers(e.fibers)
	e.fibers = nil

	if snap.memSnap != nil {
		ms, ok := e.be.(emu.MemSnapshotter)
		if !ok {
			return fmt.Errorf("restore: incompatible memory snapshot backend")
		}
		e.mem.SetLayout(snap.layout, snap.mmapTop)
		e.kctx.Restore(snap.kstate)
		if err := ms.RestoreMem(snap.memSnap); err != nil {
			return fmt.Errorf("restore: mem: %w", err)
		}
	} else {
		// 0) Unmap libraries loaded after the snapshot: they are in neither the
		//    arena table nor snap.regions, so nothing below would remove them.
		for _, m := range e.modulesNotIn(&snap.link) {
			for _, s := range m.Img.Segments {
				lo := m.Base + pageDown(s.Vaddr)
				_ = e.be.MemUnmap(lo, m.Base+pageUp(s.Vaddr+s.MemSz)-lo)
			}
		}
		// 1) Unmap arena regions mapped after the snapshot.
		snapSet := make(map[uint64]uint64, len(snap.layout))
		for _, r := range snap.layout {
			snapSet[r.Addr] = r.Size
		}
		for _, r := range e.mem.Regions() {
			if sz, ok := snapSet[r.Addr]; !ok || sz != r.Size {
				_ = e.be.MemUnmap(r.Addr, r.Size)
			}
		}
		// 2) Restore arena allocator table + cursor.
		e.mem.SetLayout(snap.layout, snap.mmapTop)
		// 3) Restore kernel state (unmaps grown brk pages, rewinds fds).
		e.kctx.Restore(snap.kstate)
		// 4) Re-map any snapshot region unmapped during the call.
		for _, r := range snap.regions {
			_ = e.be.MemMap(r.addr, r.size, r.prot)
		}
		// 5) Restore writable memory bytes.
		for _, w := range snap.writable {
			if err := e.be.MemWrite(w.addr, w.data); err != nil {
				_ = e.be.MemMap(w.addr, uint64(len(w.data)), w.prot)
				if err := e.be.MemWrite(w.addr, w.data); err != nil {
					return fmt.Errorf("restore: write 0x%x: %w", w.addr, err)
				}
			}
		}
		// 6) Undo patches to code. Nothing can have modified it in most runs, so
		//    this is skipped until something might have.
		if e.codeTouched || e.kctx.CodeTouched {
			changed := false
			for _, w := range snap.code {
				if cur, err := e.be.MemRead(w.addr, uint64(len(w.data))); err != nil || !bytes.Equal(cur, w.data) {
					if err := e.be.MemWrite(w.addr, w.data); err != nil {
						return fmt.Errorf("restore: write 0x%x: %w", w.addr, err)
					}
					changed = true
				}
			}
			if changed {
				_ = e.be.FlushCache()
			}
		}
		// 7) Re-apply original page protections.
		for _, r := range snap.regions {
			_ = e.be.MemProtect(r.addr, r.size, r.prot)
		}
	}

	if err := e.be.RestoreContext(snap.cpu); err != nil {
		return fmt.Errorf("restore: cpu: %w", err)
	}
	e.topSPValid = false

	e.restoreLink(&snap.link)
	e.vm.Restore(snap.vmstate)
	e.classRefs = make(map[string]dvm.Ref, len(snap.classRefs))
	for k, v := range snap.classRefs {
		e.classRefs[k] = v
	}
	e.staticFields = make(map[string]uint64, len(snap.staticFields))
	for k, v := range snap.staticFields {
		e.staticFields[k] = v
	}
	e.natives = make(map[string]uint64, len(snap.natives))
	for k, v := range snap.natives {
		e.natives[k] = v
	}
	e.props = make(map[string]string, len(snap.props))
	for k, v := range snap.props {
		e.props[k] = v
	}
	e.dlStrCache = make(map[string]uint64, len(snap.dlStrCache))
	for k, v := range snap.dlStrCache {
		e.dlStrCache[k] = v
	}
	e.dlErr = ""
	e.fs.SetFiles(snap.files)
	e.classFilter = snap.classFilter
	e.fibers = copyFibers(snap.fibers)
	e.nextFiberID = snap.nextFiberID
	e.slice, e.hostWaiters, e.schedNow = sliceState{}, nil, snap.schedNow
	e.scCount, e.schedOps, e.stuckWaits = 0, 0, 0
	e.mainJNI = jniThread{refs: snap.locals.clone()}
	e.globalRefs = maps.Clone(snap.globalRefs)
	e.arrayPins = map[uint64]dvm.Ref{}
	e.jniScratch = map[uint64]bool{}
	return nil
}

// Free releases the snapshot's backend CPU and memory snapshot resources.
func (s *Snapshot) Free() {
	if s == nil {
		return
	}
	if s.cpu != nil {
		_ = s.cpu.Free()
		s.cpu = nil
	}
	if s.memSnap != nil {
		s.memSnap.Free()
		s.memSnap = nil
	}
	releaseFibers(s.fibers)
	s.fibers = nil
}
