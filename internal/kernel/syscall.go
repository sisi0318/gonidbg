// Package kernel emulates the Linux ARM64 syscall interface reached via the
// SVC instruction. The CPU backend's interrupt hook calls Dispatch, which
// reads x8 (syscall number) + x0..x5 (args) and writes the result back to x0 —
// exactly what unidbg's ARM64SyscallHandler does.
package kernel

import (
	crand "crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
)

// BrkBase is the guest program-break heap origin (clear of modules/mmap arena).
const BrkBase = 0x30000000

// AArch64 syscall numbers (asm-generic unistd).
const (
	SYS_getcwd            = 17
	SYS_eventfd2          = 19
	SYS_epoll_create1     = 20
	SYS_epoll_ctl         = 21
	SYS_epoll_pwait       = 22
	SYS_dup               = 23
	SYS_dup3              = 24
	SYS_fcntl             = 25
	SYS_ioctl             = 29
	SYS_mkdirat           = 34
	SYS_unlinkat          = 35
	SYS_renameat          = 38
	SYS_statfs            = 43
	SYS_fstatfs           = 44
	SYS_ftruncate         = 46
	SYS_faccessat         = 48
	SYS_openat            = 56
	SYS_close             = 57
	SYS_pipe2             = 59
	SYS_getdents64        = 61
	SYS_lseek             = 62
	SYS_read              = 63
	SYS_write             = 64
	SYS_readv             = 65
	SYS_writev            = 66
	SYS_pread64           = 67
	SYS_pwrite64          = 68
	SYS_pselect6          = 72
	SYS_ppoll             = 73
	SYS_readlinkat        = 78
	SYS_newfstatat        = 79
	SYS_fstat             = 80
	SYS_fsync             = 82
	SYS_fdatasync         = 83
	SYS_exit              = 93
	SYS_exit_group        = 94
	SYS_set_tid_address   = 96
	SYS_futex             = 98
	SYS_set_robust_list   = 99
	SYS_nanosleep         = 101
	SYS_clock_gettime     = 113
	SYS_clock_getres      = 114
	SYS_clock_nanosleep   = 115
	SYS_ptrace            = 117
	SYS_sched_getaffinity = 123
	SYS_sched_yield       = 124
	SYS_kill              = 129
	SYS_tkill             = 130
	SYS_tgkill            = 131
	SYS_rt_sigaction      = 134
	SYS_rt_sigprocmask    = 135
	SYS_rt_sigtimedwait   = 137
	SYS_getresuid         = 148
	SYS_getresgid         = 150
	SYS_times             = 153
	SYS_getpgid           = 155
	SYS_getsid            = 156
	SYS_uname             = 160
	SYS_getrusage         = 165
	SYS_prctl             = 167
	SYS_gettimeofday      = 169
	SYS_getpid            = 172
	SYS_getppid           = 173
	SYS_getuid            = 174
	SYS_geteuid           = 175
	SYS_getgid            = 176
	SYS_getegid           = 177
	SYS_gettid            = 178
	SYS_sysinfo           = 179
	SYS_socket            = 198
	SYS_bind              = 200
	SYS_connect           = 203
	SYS_getsockname       = 204
	SYS_sendto            = 206
	SYS_recvfrom          = 207
	SYS_setsockopt        = 208
	SYS_getsockopt        = 209
	SYS_brk               = 214
	SYS_munmap            = 215
	SYS_mremap            = 216
	SYS_clone             = 220
	SYS_mmap              = 222
	SYS_mprotect          = 226
	SYS_madvise           = 233
	SYS_prlimit64         = 261
	SYS_renameat2         = 276
	SYS_getrandom         = 278
	SYS_statx             = 291
)

// errno values (negated on return per Linux convention).
const (
	EPERM   = 1
	ENOENT  = 2
	EBADF   = 9
	EAGAIN  = 11
	ENOMEM  = 12
	EACCES  = 13
	EFAULT  = 14
	EEXIST  = 17
	ENOTDIR = 20
	EISDIR  = 21
	EINVAL  = 22
	EFBIG   = 27
	ESPIPE  = 29
	EPIPE   = 32
	ERANGE  = 34
	ENOSYS  = 38

	ENOTEMPTY = 39
)

// maxRWLen is Linux's MAX_RW_COUNT.
const maxRWLen = 0x7ffff000

const atFDCWD = -100

// file kinds in the open-file table.
const (
	fkNormal = iota
	fkNull
	fkZero
	fkRandom
	fkDir
	fkPipeR
	fkPipeW
	fkEvent
	fkEpoll
)

// Context is the state a syscall handler operates on.
type Context struct {
	B       emu.Backend
	Mem     *memory.Space
	VFS     *vfs.VFS
	Pid     int
	Tid     int // active thread id (0 = Pid)
	Verbose bool
	Strace  io.Writer // optional clean strace logger (independent of Verbose)
	// Epoch, if non-zero, pins gettimeofday/clock_gettime to this fixed Unix time
	// (seconds) instead of the host clock — for deterministic, reproducible runs.
	// Only AdvanceClock moves it.
	Epoch int64
	// RandSeed, if non-zero, pins getrandom (and /dev/urandom) to a ChaCha8
	// stream seeded with it instead of host entropy.
	RandSeed int64

	slept  time.Duration // sleeps added to a pinned clock (AdvanceClock)
	brkCur uint64        // current program break (0 = uninitialized)
	Exited bool          // guest called exit/exit_group
	// CodeTouched is set once the guest makes memory writable or executable with
	// mprotect: it may have rewritten code that is mapped read-only otherwise.
	CodeTouched bool
	ExitCode    int

	files      map[int32]*openFile
	nextFd     int32
	pipes      map[int][]byte
	nextPipeID int
	nextOrphan int               // numbers orphanPrefix keys
	wfiles     map[string][]byte // writable in-memory FS overlay
	deleted    map[string]bool   // unlinked paths
	dirs       map[string]bool   // directories created via mkdirat
	unimpl     map[uint64]int    // counts of unimplemented syscall numbers hit
	rng        *rand.ChaCha8     // pinned getrandom stream; nil unless RandSeed is set
}

// UnimplementedHits returns a copy of unimplemented syscall numbers and hit counts.
func (c *Context) UnimplementedHits() map[uint64]int {
	out := make(map[uint64]int, len(c.unimpl))
	for k, v := range c.unimpl {
		out[k] = v
	}
	return out
}

func (c *Context) randRead(buf []byte) error {
	if c.RandSeed == 0 {
		_, err := crand.Read(buf)
		return err
	}
	if c.rng == nil {
		var seed [32]byte
		binary.LittleEndian.PutUint64(seed[:], uint64(c.RandSeed))
		c.rng = rand.NewChaCha8(seed)
	}
	_, err := c.rng.Read(buf)
	return err
}

type openFile struct {
	path     string
	data     []byte // read-only snapshot (VFS files)
	pos      int64
	flags    uint32
	kind     int
	pipeID   int
	eventVal uint64
	writable bool // backed by Context.wfiles[path]
	// unlinkedFrom is the path this file had before it was unlinked while open
	// (path is then an orphanPrefix key).
	unlinkedFrom string
}

// name is the path to show for f (readlink on /proc/self/fd, strace).
func (f *openFile) name() string {
	if f.unlinkedFrom != "" {
		return f.unlinkedFrom + " (deleted)"
	}
	return f.path
}

func (c *Context) fdTable() map[int32]*openFile {
	if c.files == nil {
		c.files = map[int32]*openFile{}
		c.nextFd = 100
	}
	return c.files
}

func (c *Context) allocFd(of *openFile) int32 {
	t := c.fdTable()
	for {
		fd := c.nextFd
		c.nextFd++
		if fd < 3 {
			fd = 100
			c.nextFd = 101
		}
		if _, busy := t[fd]; !busy {
			t[fd] = of
			return fd
		}
	}
}

// State is the mutable per-run kernel state captured by Snapshot and rewound by Restore.
type State struct {
	slept      time.Duration
	brkCur     uint64
	exited     bool
	exitCode   int
	nextFd     int32
	files      map[int32]*openFile
	pipes      map[int][]byte
	nextPipeID int
	nextOrphan int
	wfiles     map[string][]byte
	deleted    map[string]bool
	dirs       map[string]bool
	rng        []byte
}

// Snapshot deep-copies the mutable kernel state.
func (c *Context) Snapshot() State {
	st := State{
		slept:      c.slept,
		brkCur:     c.brkCur,
		exited:     c.Exited,
		exitCode:   c.ExitCode,
		nextFd:     c.nextFd,
		nextPipeID: c.nextPipeID,
		nextOrphan: c.nextOrphan,
		files:      copyFiles(c.files),
		pipes:      copyPipes(c.pipes),
		wfiles:     copyWfiles(c.wfiles),
		deleted:    copyBoolMap(c.deleted),
		dirs:       copyBoolMap(c.dirs),
	}
	if c.rng != nil {
		st.rng, _ = c.rng.MarshalBinary()
	}
	return st
}

// BrkTop returns the page-aligned top of the currently mapped program break.
func (c *Context) BrkTop() uint64 { return brkTopOf(c.brkCur) }

func brkTopOf(brkCur uint64) uint64 {
	if brkCur > BrkBase {
		return pageUp(brkCur)
	}
	return BrkBase
}

// Restore rewinds the mutable kernel state to a prior Snapshot.
func (c *Context) Restore(st State) {
	if cur, tgt := c.BrkTop(), brkTopOf(st.brkCur); cur > tgt {
		_ = c.B.MemUnmap(tgt, cur-tgt)
	}
	c.slept = st.slept
	c.brkCur = st.brkCur
	c.Exited = st.exited
	c.ExitCode = st.exitCode
	c.nextFd = st.nextFd
	c.nextPipeID = st.nextPipeID
	c.nextOrphan = st.nextOrphan
	c.files = copyFiles(st.files)
	c.pipes = copyPipes(st.pipes)
	c.wfiles = copyWfiles(st.wfiles)
	c.deleted = copyBoolMap(st.deleted)
	c.dirs = copyBoolMap(st.dirs)
	switch {
	case st.rng != nil && c.rng != nil:
		_ = c.rng.UnmarshalBinary(st.rng)
	case st.rng != nil && c.rng == nil:
		var seed [32]byte
		c.rng = rand.NewChaCha8(seed)
		_ = c.rng.UnmarshalBinary(st.rng)
	case st.rng == nil:
		c.rng = nil
	}
}

func copyFiles(in map[int32]*openFile) map[int32]*openFile {
	if in == nil {
		return nil
	}
	// Descriptors made by dup share one open file description; keep them
	// sharing in the copy.
	out := make(map[int32]*openFile, len(in))
	seen := make(map[*openFile]*openFile, len(in))
	for k, v := range in {
		cp := seen[v]
		if cp == nil {
			f := *v
			cp = &f
			seen[v] = cp
		}
		out[k] = cp
	}
	return out
}

func copyPipes(in map[int][]byte) map[int][]byte {
	if in == nil {
		return nil
	}
	out := make(map[int][]byte, len(in))
	for k, v := range in {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

func copyWfiles(in map[string][]byte) map[string][]byte {
	if in == nil {
		return nil
	}
	out := make(map[string][]byte, len(in))
	for k, v := range in {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

func copyBoolMap(in map[string]bool) map[string]bool {
	if in == nil {
		return nil
	}
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// Handler implements one syscall. args are x0..x5. Return value goes to x0
// (negative = -errno).
type Handler func(c *Context, args [6]uint64) int64

// table maps syscall number -> handler. futex, nanosleep, clock_nanosleep and
// sched_yield are not here: they block or switch threads, so the emulator's
// scheduler services them before Dispatch.
var table = map[uint64]Handler{
	SYS_getpid:  func(c *Context, _ [6]uint64) int64 { return int64(c.Pid) },
	SYS_getppid: func(c *Context, _ [6]uint64) int64 { return 1 },
	SYS_gettid: func(c *Context, _ [6]uint64) int64 {
		if c.Tid != 0 {
			return int64(c.Tid)
		}
		return int64(c.Pid)
	},
	SYS_getpgid:         func(c *Context, _ [6]uint64) int64 { return int64(c.Pid) },
	SYS_getsid:          func(c *Context, _ [6]uint64) int64 { return int64(c.Pid) },
	SYS_getuid:          func(c *Context, _ [6]uint64) int64 { return 10000 },
	SYS_geteuid:         func(c *Context, _ [6]uint64) int64 { return 10000 },
	SYS_getgid:          func(c *Context, _ [6]uint64) int64 { return 10000 },
	SYS_getegid:         func(c *Context, _ [6]uint64) int64 { return 10000 },
	SYS_getresuid:       sysGetresugid,
	SYS_getresgid:       sysGetresugid,
	SYS_set_tid_address: func(c *Context, _ [6]uint64) int64 { return int64(c.Pid) },
	SYS_set_robust_list: func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_rt_sigaction:    func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_rt_sigprocmask:  func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_rt_sigtimedwait: func(c *Context, _ [6]uint64) int64 { return -EAGAIN },
	SYS_prctl:           func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_madvise:         sysMadvise,
	SYS_fsync:           func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_fdatasync:       func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_ptrace:          func(c *Context, _ [6]uint64) int64 { return -EPERM },
	SYS_kill:            func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_tkill:           func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_tgkill:          func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_ppoll:           func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_pselect6:        func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_epoll_create1:   sysEpollCreate,
	SYS_epoll_ctl:       func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_epoll_pwait:     func(c *Context, _ [6]uint64) int64 { return 0 },

	// Offline sandbox: deny socket creation with -EACCES (like an Android app
	// without android.permission.INTERNET) rather than -ENOSYS, which anti-tamper
	// checks treat as a giveaway of a fake kernel.
	SYS_socket:      func(c *Context, _ [6]uint64) int64 { return -EACCES },
	SYS_bind:        func(c *Context, _ [6]uint64) int64 { return -EBADF },
	SYS_connect:     func(c *Context, _ [6]uint64) int64 { return -EBADF },
	SYS_getsockname: func(c *Context, _ [6]uint64) int64 { return -EBADF },
	SYS_sendto:      func(c *Context, _ [6]uint64) int64 { return -EBADF },
	SYS_recvfrom:    func(c *Context, _ [6]uint64) int64 { return -EBADF },
	SYS_setsockopt:  func(c *Context, _ [6]uint64) int64 { return -EBADF },
	SYS_getsockopt:  func(c *Context, _ [6]uint64) int64 { return -EBADF },

	SYS_mmap:     sysMmap,
	SYS_munmap:   sysMunmap,
	SYS_mremap:   sysMremap,
	SYS_mprotect: sysMprotect,

	SYS_exit:       sysExit,
	SYS_exit_group: sysExit,

	SYS_brk:               sysBrk,
	SYS_openat:            sysOpenat,
	SYS_close:             sysClose,
	SYS_dup:               sysDup,
	SYS_dup3:              sysDup3,
	SYS_fcntl:             sysFcntl,
	SYS_pipe2:             sysPipe2,
	SYS_eventfd2:          sysEventfd2,
	SYS_read:              sysRead,
	SYS_write:             sysWrite,
	SYS_readv:             sysReadv,
	SYS_writev:            sysWritev,
	SYS_pread64:           sysPread64,
	SYS_pwrite64:          sysPwrite64,
	SYS_ftruncate:         sysFtruncate,
	SYS_unlinkat:          sysUnlinkat,
	SYS_renameat:          sysRenameat,
	SYS_renameat2:         sysRenameat,
	SYS_readlinkat:        sysReadlinkat,
	SYS_newfstatat:        sysNewfstatat,
	SYS_fstat:             sysFstat,
	SYS_statfs:            sysStatfs,
	SYS_fstatfs:           sysStatfs,
	SYS_faccessat:         sysFaccessat,
	SYS_mkdirat:           sysMkdirat,
	SYS_lseek:             sysLseek,
	SYS_getcwd:            sysGetcwd,
	SYS_getdents64:        sysGetdents64,
	SYS_clock_gettime:     sysClockGettime,
	SYS_clock_getres:      sysClockGetres,
	SYS_gettimeofday:      sysGettimeofday,
	SYS_times:             sysTimes,
	SYS_getrusage:         sysGetrusage,
	SYS_uname:             sysUname,
	SYS_sysinfo:           sysSysinfo,
	SYS_getrandom:         sysGetrandom,
	SYS_prlimit64:         sysPrlimit64,
	SYS_ioctl:             sysIoctl,
	SYS_statx:             sysStatx,
	SYS_sched_getaffinity: sysSchedGetaffinity,
}

// Names is the reverse map for tracing.
var Names = map[uint64]string{
	SYS_getcwd: "getcwd", SYS_eventfd2: "eventfd2", SYS_epoll_create1: "epoll_create1",
	SYS_epoll_ctl: "epoll_ctl", SYS_epoll_pwait: "epoll_pwait", SYS_dup: "dup",
	SYS_dup3: "dup3", SYS_fcntl: "fcntl", SYS_ioctl: "ioctl", SYS_mkdirat: "mkdirat",
	SYS_unlinkat: "unlinkat", SYS_renameat: "renameat", SYS_statfs: "statfs",
	SYS_fstatfs: "fstatfs", SYS_ftruncate: "ftruncate", SYS_faccessat: "faccessat",
	SYS_openat: "openat", SYS_close: "close", SYS_pipe2: "pipe2",
	SYS_getdents64: "getdents64", SYS_lseek: "lseek", SYS_read: "read",
	SYS_write: "write", SYS_readv: "readv", SYS_writev: "writev",
	SYS_pread64: "pread64", SYS_pwrite64: "pwrite64", SYS_pselect6: "pselect6",
	SYS_ppoll: "ppoll", SYS_readlinkat: "readlinkat", SYS_newfstatat: "newfstatat",
	SYS_fstat: "fstat", SYS_fsync: "fsync", SYS_fdatasync: "fdatasync",
	SYS_exit: "exit", SYS_exit_group: "exit_group", SYS_set_tid_address: "set_tid_address",
	SYS_futex: "futex", SYS_set_robust_list: "set_robust_list", SYS_nanosleep: "nanosleep",
	SYS_clock_gettime: "clock_gettime", SYS_clock_getres: "clock_getres",
	SYS_clock_nanosleep: "clock_nanosleep", SYS_ptrace: "ptrace",
	SYS_sched_getaffinity: "sched_getaffinity", SYS_sched_yield: "sched_yield",
	SYS_kill: "kill", SYS_tkill: "tkill", SYS_tgkill: "tgkill",
	SYS_rt_sigaction: "rt_sigaction", SYS_rt_sigprocmask: "rt_sigprocmask",
	SYS_rt_sigtimedwait: "rt_sigtimedwait", SYS_getresuid: "getresuid",
	SYS_getresgid: "getresgid", SYS_times: "times", SYS_getpgid: "getpgid",
	SYS_getsid: "getsid", SYS_uname: "uname", SYS_getrusage: "getrusage",
	SYS_prctl: "prctl", SYS_gettimeofday: "gettimeofday", SYS_getpid: "getpid",
	SYS_getppid: "getppid", SYS_getuid: "getuid", SYS_geteuid: "geteuid",
	SYS_getgid: "getgid", SYS_getegid: "getegid", SYS_gettid: "gettid",
	SYS_sysinfo: "sysinfo", SYS_socket: "socket", SYS_bind: "bind",
	SYS_connect: "connect", SYS_getsockname: "getsockname", SYS_sendto: "sendto",
	SYS_recvfrom: "recvfrom", SYS_setsockopt: "setsockopt", SYS_getsockopt: "getsockopt",
	SYS_brk: "brk", SYS_munmap: "munmap", SYS_mremap: "mremap", SYS_clone: "clone",
	SYS_mmap: "mmap", SYS_mprotect: "mprotect", SYS_madvise: "madvise",
	SYS_prlimit64: "prlimit64", SYS_renameat2: "renameat2",
	SYS_getrandom: "getrandom", SYS_statx: "statx",
}

// Dispatch reads the syscall number + args from the backend, runs the handler,
// and writes the result to x0.
func (c *Context) Dispatch() {
	num, _ := c.B.RegRead(emu.RegX8)
	var args [6]uint64
	for i, r := range []emu.Reg{emu.RegX0, emu.RegX1, emu.RegX2, emu.RegX3, emu.RegX4, emu.RegX5} {
		args[i], _ = c.B.RegRead(r)
	}
	var straceArgs string
	if c.Strace != nil {
		straceArgs = c.formatStraceArgs(num, args)
	}
	h, ok := table[num]
	var ret int64
	if !ok || h == nil {
		if c.unimpl == nil {
			c.unimpl = map[uint64]int{}
		}
		c.unimpl[num]++
		if c.Verbose {
			fmt.Printf("[syscall] UNIMPLEMENTED #%d (%s) args=%v\n", num, Names[num], args)
		}
		ret = -ENOSYS
	} else {
		ret = h(c, args)
	}
	if c.Strace != nil {
		name := Names[num]
		if name == "" {
			name = fmt.Sprintf("sys_%d", num)
		}
		fmt.Fprintf(c.Strace, "[strace] %s(%s) = %s\n", name, straceArgs, formatStraceRet(num, ret))
	}
	_ = c.B.RegWrite(emu.RegX0, uint64(ret))
}

var errnoNames = map[int64]string{
	EPERM: "EPERM", ENOENT: "ENOENT", EBADF: "EBADF", EAGAIN: "EAGAIN",
	ENOMEM: "ENOMEM", EACCES: "EACCES", EFAULT: "EFAULT", EEXIST: "EEXIST",
	ENOTDIR: "ENOTDIR", EISDIR: "EISDIR", EINVAL: "EINVAL", ESPIPE: "ESPIPE",
	EFBIG: "EFBIG",
	EPIPE: "EPIPE", ERANGE: "ERANGE", ENOSYS: "ENOSYS", ENOTEMPTY: "ENOTEMPTY",
}

func (c *Context) formatStraceArgs(num uint64, a [6]uint64) string {
	switch num {
	case SYS_openat, SYS_faccessat, SYS_newfstatat, SYS_readlinkat, SYS_unlinkat, SYS_mkdirat, SYS_statx:
		p := c.readCStr(a[1])
		return fmt.Sprintf("dirfd=%d, %q, 0x%x", int32(a[0]), p, a[2])
	case SYS_statfs:
		p := c.readCStr(a[0])
		return fmt.Sprintf("%q, 0x%x", p, a[1])
	case SYS_read, SYS_write, SYS_pread64, SYS_pwrite64:
		return fmt.Sprintf("fd=%d, buf=0x%x, len=%d", int32(a[0]), a[1], a[2])
	case SYS_close, SYS_fstat, SYS_fsync, SYS_fdatasync, SYS_dup:
		return fmt.Sprintf("fd=%d", int32(a[0]))
	case SYS_lseek:
		return fmt.Sprintf("fd=%d, off=%d, whence=%d", int32(a[0]), int64(a[1]), a[2])
	case SYS_mmap:
		return fmt.Sprintf("0x%x, len=0x%x, prot=0x%x, flags=0x%x, fd=%d, off=0x%x",
			a[0], a[1], a[2], a[3], int32(a[4]), a[5])
	case SYS_munmap, SYS_mprotect:
		return fmt.Sprintf("0x%x, len=0x%x, 0x%x", a[0], a[1], a[2])
	case SYS_brk:
		return fmt.Sprintf("0x%x", a[0])
	case SYS_getrandom:
		return fmt.Sprintf("buf=0x%x, len=%d, flags=0x%x", a[0], a[1], a[2])
	case SYS_getpid, SYS_gettid, SYS_getppid, SYS_getuid, SYS_geteuid, SYS_getgid, SYS_getegid:
		return ""
	default:
		return fmt.Sprintf("0x%x, 0x%x, 0x%x", a[0], a[1], a[2])
	}
}

func formatStraceRet(num uint64, ret int64) string {
	if ret < 0 && ret >= -4095 {
		if en := errnoNames[-ret]; en != "" {
			return fmt.Sprintf("%d (-%s)", ret, en)
		}
		return fmt.Sprintf("%d", ret)
	}
	if num == SYS_mmap || num == SYS_mremap || num == SYS_brk {
		return fmt.Sprintf("0x%x", uint64(ret))
	}
	return fmt.Sprintf("%d", ret)
}

const (
	mapFixed = 0x10
	mapAnon  = 0x20
)

// Bounds on what one guest request may make the host allocate. Each of these
// sizes comes straight out of a guest register, and an allocation the host
// cannot satisfy is a fatal runtime error, not something a caller can recover
// from — in a pooled server it would take every worker down. They are far
// above anything a real library asks for.
const (
	// maxMapLen bounds one mmap/mremap length. The interpreter keeps a page
	// table entry per mapped guest page, so even PROT_NONE reservations cost
	// host memory in proportion to their size.
	maxMapLen = 4 << 30
	// maxOverlayFile bounds one file in the in-memory writable overlay.
	maxOverlayFile = 64 << 20
	// maxPipeBuf bounds what a pipe may hold unread.
	maxPipeBuf = 16 << 20
	// brkLimit is where the program break stops: the start of the mmap arena.
	brkLimit = memory.MmapBase
)

func sysMmap(c *Context, a [6]uint64) int64 {
	// addr, length, prot, flags, fd, offset
	hint, rawLen := a[0], a[1]
	if rawLen == 0 {
		return -EINVAL
	}
	if rawLen > maxMapLen {
		return -ENOMEM
	}
	length := pageUp(rawLen)
	prot := int(a[2]) & emu.ProtAll
	flags := a[3]
	fd := int32(a[4])
	offset := a[5]

	var backing []byte
	if flags&mapAnon == 0 {
		f := c.fdTable()[fd]
		if f == nil {
			return -EBADF
		}
		data := c.fileData(f)
		if offset < uint64(len(data)) {
			// offset+rawLen can wrap, so clamp the length instead of the end.
			n := min(rawLen, uint64(len(data))-offset)
			backing = data[offset : offset+n]
		}
	}

	var addr uint64
	if flags&mapFixed != 0 && hint != 0 {
		addr = hint &^ 0xfff
		// MAP_FIXED replaces whatever is there, mapped or not.
		c.unmapRange(addr, length)
		if c.Mem != nil {
			desc := "mmap-fixed"
			if flags&mapAnon == 0 {
				desc = descFileMap
			}
			_ = c.Mem.Map(addr, length, prot, desc)
		}
	} else if c.Mem != nil {
		desc := "mmap"
		if flags&mapAnon == 0 {
			desc = descFileMap
		}
		addr = c.Mem.Mmap(length, prot, desc)
	} else {
		addr = 0x40000000
	}
	if err := c.B.MemMap(addr, length, prot|emu.ProtRead); err != nil {
		// Keep the allocator table in step with the engine: a region left
		// behind here would be handed out again as if it were mapped.
		if c.Mem != nil {
			c.Mem.Munmap(addr, length)
		}
		return -ENOMEM
	}
	if len(backing) > 0 {
		_ = c.B.MemWrite(addr, backing)
	}
	if prot&emu.ProtRead == 0 {
		_ = c.B.MemProtect(addr, length, prot)
	}
	return int64(addr)
}

func sysMremap(c *Context, a [6]uint64) int64 {
	if a[1] > maxMapLen {
		return -EINVAL
	}
	if a[2] > maxMapLen {
		return -ENOMEM
	}
	oldAddr := a[0] &^ 0xfff
	oldLen := pageUp(a[1])
	newLen := pageUp(a[2])
	flags := a[3]
	if oldLen == 0 || newLen == 0 {
		return -EINVAL
	}
	if newLen <= oldLen {
		if newLen < oldLen {
			c.unmapRange(oldAddr+newLen, oldLen-newLen)
		}
		return int64(oldAddr)
	}
	const mremapMayMove = 1
	if flags&mremapMayMove == 0 {
		return -ENOMEM
	}
	prot := emu.ProtRead | emu.ProtWrite
	if c.Mem != nil {
		if r, ok := c.Mem.Find(oldAddr); ok {
			prot = r.Prot
		}
	}
	oldData, err := c.B.MemRead(oldAddr, oldLen)
	if err != nil {
		return -EFAULT
	}
	var newAddr uint64
	if c.Mem != nil {
		newAddr = c.Mem.Mmap(newLen, prot, "mremap")
	} else {
		newAddr = oldAddr + oldLen + 0x10000
	}
	if err := c.B.MemMap(newAddr, newLen, prot); err != nil {
		if c.Mem != nil {
			c.Mem.Munmap(newAddr, newLen)
		}
		return -ENOMEM
	}
	_ = c.B.MemWrite(newAddr, oldData)
	c.unmapRange(oldAddr, oldLen)
	return int64(newAddr)
}

func (c *Context) writeOverlay(f *openFile, off int64, d []byte, updatePos bool) int64 {
	w := c.wstore()
	cur := w[f.path]
	end := off + int64(len(d))
	// The file is a contiguous []byte, so writing one byte at offset N
	// allocates N+1 of them; lseek accepts any N. (end < off: the sum wrapped.)
	if off < 0 || end < off || end > maxOverlayFile {
		return -EFBIG
	}
	if have := int64(len(cur)); have < end {
		if int64(cap(cur)) < end {
			// Grow in steps: reallocating to the exact size made a file written in
			// small pieces cost quadratic time and garbage.
			nb := make([]byte, have, min(max(end, 2*have), maxOverlayFile))
			copy(nb, cur)
			cur = nb
		}
		cur = cur[:end]
		clear(cur[have:]) // ftruncate may have left old data beyond the end
	}
	copy(cur[off:end], d)
	w[f.path] = cur
	if c.deleted != nil {
		delete(c.deleted, f.path)
	}
	if updatePos {
		f.pos = end
	}
	return int64(len(d))
}

func sysWrite(c *Context, a [6]uint64) int64 {
	fd, buf, n := a[0], a[1], a[2]
	if n > maxRWLen {
		n = maxRWLen
	}
	sfd := int32(fd)
	if f := c.fdTable()[sfd]; f != nil {
		switch f.kind {
		case fkNull:
			return int64(n)
		case fkEvent:
			if n < 8 {
				return -EINVAL
			}
			d, err := c.B.MemRead(buf, 8)
			if err != nil {
				return -EFAULT
			}
			f.eventVal += binary.LittleEndian.Uint64(d)
			return 8
		case fkPipeW:
			if n == 0 {
				return 0
			}
			d, err := c.B.MemRead(buf, min(n, 1<<20))
			if err != nil {
				return -EFAULT
			}
			if c.pipes == nil {
				c.pipes = map[int][]byte{}
			}
			if len(c.pipes[f.pipeID])+len(d) > maxPipeBuf {
				return -EAGAIN // full, and nothing will ever block to drain it
			}
			c.pipes[f.pipeID] = append(c.pipes[f.pipeID], d...)
			return int64(len(d))
		}
		if f.writable {
			if n == 0 {
				return 0
			}
			d, err := c.B.MemRead(buf, n)
			if err != nil {
				return -EFAULT
			}
			off := f.pos
			if f.flags&oAPPEND != 0 {
				off = int64(len(c.wstore()[f.path]))
			}
			return c.writeOverlay(f, off, d, true)
		}
		return -EBADF
	}
	if sfd < 0 || sfd > 2 {
		return -EBADF
	}
	if c.Verbose && n > 0 && n < 0x10000 {
		if d, err := c.B.MemRead(buf, n); err == nil {
			fmt.Printf("[write fd=%d] %s\n", fd, string(d))
		}
	}
	return int64(n)
}

func sysPwrite64(c *Context, a [6]uint64) int64 {
	fd, buf, n, off := int32(a[0]), a[1], a[2], int64(a[3])
	if off < 0 {
		return -EINVAL
	}
	f := c.fdTable()[fd]
	if f == nil || !f.writable {
		return -EBADF
	}
	if n == 0 {
		return 0
	}
	if n > maxRWLen {
		n = maxRWLen
	}
	d, err := c.B.MemRead(buf, n)
	if err != nil {
		return -EFAULT
	}
	return c.writeOverlay(f, off, d, false)
}

func sysWritev(c *Context, a [6]uint64) int64 {
	fd, iov, cnt := int32(a[0]), a[1], a[2]
	wf := c.fdTable()[fd]
	if wf == nil && (fd < 0 || fd > 2) {
		return -EBADF
	}
	if cnt > 1024 { // IOV_MAX
		return -EINVAL
	}
	total := int64(0)
	// A failure after some bytes went out is reported as a short write.
	fail := func(errno int64) int64 {
		if total == 0 {
			return errno
		}
		return total
	}
	for i := uint64(0); i < cnt; i++ {
		ent, err := c.B.MemRead(iov+i*16, 16)
		if err != nil {
			return fail(-EFAULT)
		}
		base := binary.LittleEndian.Uint64(ent[0:])
		ln := binary.LittleEndian.Uint64(ent[8:])
		// One iovec is written in pieces of at most 1 MiB. It used to be cut to
		// its first 1 MiB with the next iovec written straight after, so the
		// caller saw a short count while the file already held later data at the
		// offset it was about to resume from.
		for ln > 0 {
			if total >= maxRWLen {
				return total
			}
			n := min(ln, 1<<20)
			d, err := c.B.MemRead(base, n)
			if err != nil {
				return fail(-EFAULT)
			}
			if r := c.writevChunk(wf, fd, d); r < 0 {
				return fail(r)
			}
			total += int64(n)
			base += n
			ln -= n
		}
	}
	return total
}

// writevChunk writes one piece of a writev to wf (nil = stdout/stderr) and
// returns 0 or a negative errno.
func (c *Context) writevChunk(wf *openFile, fd int32, d []byte) int64 {
	if wf == nil {
		if c.Verbose {
			fmt.Printf("[writev fd=%d] %s\n", fd, string(d))
		}
		return 0
	}
	switch {
	case wf.kind == fkNull:
	case wf.kind == fkPipeW:
		if c.pipes == nil {
			c.pipes = map[int][]byte{}
		}
		if len(c.pipes[wf.pipeID])+len(d) > maxPipeBuf {
			return -EAGAIN
		}
		c.pipes[wf.pipeID] = append(c.pipes[wf.pipeID], d...)
	case wf.writable:
		off := wf.pos
		if wf.flags&oAPPEND != 0 {
			off = int64(len(c.wstore()[wf.path]))
		}
		if r := c.writeOverlay(wf, off, d, true); r < 0 {
			return r
		}
	default:
		return -EBADF
	}
	return 0
}

func sysReadv(c *Context, a [6]uint64) int64 {
	fd, iov, cnt := a[0], a[1], a[2]
	total := int64(0)
	for i := uint64(0); i < cnt && i < 1024; i++ {
		ent, err := c.B.MemRead(iov+i*16, 16)
		if err != nil {
			if total == 0 {
				return -EFAULT
			}
			break
		}
		base := binary.LittleEndian.Uint64(ent[0:])
		ln := binary.LittleEndian.Uint64(ent[8:])
		if ln == 0 {
			continue
		}
		n := sysRead(c, [6]uint64{fd, base, ln})
		if n < 0 {
			if total == 0 {
				return n
			}
			break
		}
		total += n
		if uint64(n) < ln {
			break
		}
	}
	return total
}

// readCStr reads a NUL-terminated guest path in 64-byte chunks so Windows
// Unicorn doesn't pay one thread-marshal round-trip per character.
func (c *Context) readCStr(addr uint64) string {
	if addr == 0 {
		return ""
	}
	var out []byte
	for len(out) < 4096 {
		cur := addr + uint64(len(out))
		// Stay within the current page so we never fault reading past a page boundary.
		remPage := 0x1000 - (cur & 0xfff)
		chunk := min(uint64(64), remPage)
		b, err := c.B.MemRead(cur, chunk)
		if err != nil {
			// Fallback byte-by-byte in case a mock backend behaves differently.
			b1, err1 := c.B.MemRead(cur, 1)
			if err1 != nil || len(b1) == 0 || b1[0] == 0 {
				break
			}
			out = append(out, b1[0])
			continue
		}
		for _, ch := range b {
			if ch == 0 {
				return string(out)
			}
			out = append(out, ch)
		}
	}
	return string(out)
}

func (c *Context) resolveAt(dirfd uint64, addr uint64) string {
	raw := c.readCStr(addr)
	if raw == "" {
		if df := c.fdTable()[int32(dirfd)]; df != nil {
			return df.path
		}
		return ""
	}
	if strings.HasPrefix(raw, "/") {
		return path.Clean(raw)
	}
	dfd := int32(dirfd)
	if dfd == atFDCWD {
		return path.Clean("/" + raw)
	}
	if df := c.fdTable()[dfd]; df != nil && df.path != "" {
		return path.Clean(df.path + "/" + raw)
	}
	return path.Clean("/" + raw)
}

// open flags (asm-generic).
const (
	oWRONLY = 0x1
	oRDWR   = 0x2
	oCREAT  = 0x40
	oEXCL   = 0x80
	oTRUNC  = 0x200
	oAPPEND = 0x400
	// AArch64 asm/fcntl.h: O_DIRECTORY is 040000. (0x10000, its value on x86,
	// is O_DIRECT here; treating that as O_DIRECTORY too made every
	// open(file, O_DIRECT) fail with ENOTDIR.)
	oDIRECTORY = 0x4000

	// What fcntl(F_SETFL) can change: O_APPEND, O_NONBLOCK, O_ASYNC, O_DIRECT,
	// O_NOATIME.
	oSETFL = oAPPEND | 0x800 | 0x2000 | 0x10000 | 0x40000
)

// orphanPrefix starts the overlay key of a file that was unlinked (or replaced
// by a rename) while still open. The overlay is keyed by path, so the data is
// moved under a key no path can resolve to and stays reachable through the open
// descriptors only, which is what an unlinked inode is.
const orphanPrefix = "\x00unlinked/"

func (c *Context) wstore() map[string][]byte {
	if c.wfiles == nil {
		c.wfiles = map[string][]byte{}
	}
	return c.wfiles
}

func (c *Context) isDir(p string) bool {
	if c.dirs[p] {
		return true
	}
	if c.VFS != nil && c.VFS.IsDir(p) {
		return true
	}
	prefix := p
	if prefix != "/" {
		prefix += "/"
	}
	for k := range c.wfiles {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

func sysOpenat(c *Context, a [6]uint64) int64 {
	p := c.resolveAt(a[0], a[1])
	flags := uint32(a[2])
	if p == "" {
		// An empty (or unreadable) path names nothing. It used to fall through
		// to isDir(""), which is true as soon as the overlay holds any file.
		return -ENOENT
	}

	switch p {
	case "/dev/null":
		return int64(c.allocFd(&openFile{path: p, flags: flags, kind: fkNull}))
	case "/dev/zero":
		return int64(c.allocFd(&openFile{path: p, flags: flags, kind: fkZero}))
	case "/dev/urandom", "/dev/random":
		return int64(c.allocFd(&openFile{path: p, flags: flags, kind: fkRandom}))
	case "/dev/ashmem":
		// Every open is a new anonymous region: a nameless overlay file, which is
		// zero-filled wherever it was not written and goes away with its last
		// descriptor. ioctl accepts the size and name requests as it does any.
		c.nextOrphan++
		key := orphanPrefix + strconv.Itoa(c.nextOrphan)
		c.wstore()[key] = nil
		return int64(c.allocFd(&openFile{path: key, unlinkedFrom: p, flags: flags, writable: true}))
	}

	if c.isDir(p) {
		if flags&(oWRONLY|oRDWR) != 0 {
			return -EISDIR
		}
		fd := c.allocFd(&openFile{path: p, flags: flags, kind: fkDir})
		if c.Verbose {
			fmt.Printf("[openat:dir] %q -> fd=%d\n", p, fd)
		}
		return int64(fd)
	}
	if flags&oDIRECTORY != 0 {
		return -ENOTDIR
	}

	if flags&(oWRONLY|oRDWR|oCREAT) != 0 {
		w := c.wstore()
		_, inOverlay := w[p]
		var seed []byte
		inVFS := false
		if !inOverlay && !c.deleted[p] && c.VFS != nil {
			if orig, err := c.VFS.Read(p); err == nil {
				seed, inVFS = orig, true
			}
		}
		if flags&(oCREAT|oEXCL) == oCREAT|oEXCL && (inOverlay || inVFS) {
			return -EEXIST
		}
		if flags&oCREAT == 0 && !inOverlay && !inVFS {
			// Opening for writing does not create. It used to, and the file then
			// existed for every later stat and access as well.
			if c.Verbose {
				fmt.Printf("[openat:w] %q -> ENOENT\n", p)
			}
			return -ENOENT
		}
		switch {
		case !inOverlay && flags&oTRUNC == 0:
			// Seed from VFS if modifying an existing read-only file without O_TRUNC.
			w[p] = append([]byte(nil), seed...)
		case !inOverlay || flags&oTRUNC != 0:
			w[p] = nil
		}
		if c.deleted != nil {
			delete(c.deleted, p)
		}
		of := &openFile{path: p, flags: flags, writable: true}
		if flags&oAPPEND != 0 {
			of.pos = int64(len(w[p]))
		}
		fd := c.allocFd(of)
		if c.Verbose {
			fmt.Printf("[openat:w] %q -> fd=%d\n", p, fd)
		}
		return int64(fd)
	}

	if w, ok := c.wstore()[p]; ok {
		fd := c.allocFd(&openFile{path: p, flags: flags, writable: true})
		if c.Verbose {
			fmt.Printf("[openat] %q -> fd=%d (%d bytes, overlay)\n", p, fd, len(w))
		}
		return int64(fd)
	}
	if c.deleted[p] || c.VFS == nil {
		return -ENOENT
	}
	data, err := c.VFS.Read(p)
	if err != nil {
		if c.Verbose {
			fmt.Printf("[openat] %q -> ENOENT\n", p)
		}
		return -ENOENT
	}
	fd := c.allocFd(&openFile{path: p, flags: flags, data: data})
	if c.Verbose {
		fmt.Printf("[openat] %q -> fd=%d (%d bytes)\n", p, fd, len(data))
	}
	return int64(fd)
}

func (c *Context) fileData(f *openFile) []byte {
	if f.writable {
		return c.wstore()[f.path]
	}
	return f.data
}

func (c *Context) readFromFile(f *openFile, dst, rawLen uint64, pos int64, updatePos bool) int64 {
	if rawLen > maxRWLen {
		rawLen = maxRWLen
	}
	switch f.kind {
	case fkNull:
		return 0
	case fkDir:
		return -EISDIR
	case fkRandom:
		return sysGetrandom(c, [6]uint64{dst, rawLen})
	case fkZero:
		zeros := make([]byte, min(rawLen, 4096))
		var done uint64
		for done < rawLen {
			b := zeros
			if rem := rawLen - done; rem < uint64(len(b)) {
				b = b[:rem]
			}
			if err := c.B.MemWrite(dst+done, b); err != nil {
				if done == 0 {
					return -EFAULT
				}
				break
			}
			done += uint64(len(b))
		}
		return int64(done)
	case fkEvent:
		if rawLen < 8 {
			return -EINVAL
		}
		if f.eventVal == 0 {
			return -EAGAIN
		}
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], f.eventVal)
		if err := c.B.MemWrite(dst, b[:]); err != nil {
			return -EFAULT
		}
		f.eventVal = 0
		return 8
	case fkPipeR:
		buf := c.pipes[f.pipeID]
		if len(buf) == 0 {
			// Check if any write end still exists.
			hasWriter := false
			for _, of := range c.fdTable() {
				if of.kind == fkPipeW && of.pipeID == f.pipeID {
					hasWriter = true
					break
				}
			}
			if !hasWriter {
				return 0 // EOF
			}
			return -EAGAIN
		}
		n := min(uint64(len(buf)), rawLen)
		if err := c.B.MemWrite(dst, buf[:n]); err != nil {
			return -EFAULT
		}
		c.pipes[f.pipeID] = buf[n:]
		return int64(n)
	}

	if pos < 0 {
		return -EINVAL
	}
	data := c.fileData(f)
	n := int64(rawLen)
	if rem := int64(len(data)) - pos; n > rem {
		n = rem
	}
	if n <= 0 {
		return 0
	}
	if err := c.B.MemWrite(dst, data[pos:pos+n]); err != nil {
		return -EFAULT
	}
	if updatePos {
		f.pos = pos + n
	}
	return n
}

func sysRead(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	return c.readFromFile(f, a[1], a[2], f.pos, true)
}

func sysPread64(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	off := int64(a[3])
	if off < 0 {
		return -EINVAL
	}
	if f.kind == fkPipeR || f.kind == fkPipeW {
		return -ESPIPE
	}
	return c.readFromFile(f, a[1], a[2], off, false)
}

func sysClose(c *Context, a [6]uint64) int64 {
	fd := int32(a[0])
	if fd < 0 || fd > 2 {
		if _, ok := c.fdTable()[fd]; !ok {
			return -EBADF
		}
	}
	c.closeFd(fd)
	return 0
}

// closeFd drops fd from the table, and the data of an unlinked file once its
// last descriptor is gone.
func (c *Context) closeFd(fd int32) {
	t := c.fdTable()
	f := t[fd]
	delete(t, fd)
	if f == nil || !strings.HasPrefix(f.path, orphanPrefix) {
		return
	}
	for _, other := range t {
		if other.path == f.path {
			return
		}
	}
	delete(c.wfiles, f.path)
}

// orphan keeps data, the overlay contents p held until now, reachable for the
// descriptors already open on p after the path stops naming it.
func (c *Context) orphan(p string, data []byte) {
	key := ""
	for _, f := range c.files {
		if !f.writable || f.path != p {
			continue
		}
		if key == "" {
			c.nextOrphan++
			key = orphanPrefix + strconv.Itoa(c.nextOrphan)
			c.wstore()[key] = data
		}
		f.path, f.unlinkedFrom = key, p
	}
}

func sysDup(c *Context, a [6]uint64) int64 {
	oldfd := int32(a[0])
	if oldfd >= 0 && oldfd <= 2 {
		return int64(c.allocFd(&openFile{path: "/dev/null", kind: fkNull}))
	}
	f := c.fdTable()[oldfd]
	if f == nil {
		return -EBADF
	}
	// dup shares the open file description — offset and status flags — with
	// the original; only the descriptor number is new.
	return int64(c.allocFd(f))
}

func sysDup3(c *Context, a [6]uint64) int64 {
	oldfd, newfd := int32(a[0]), int32(a[1])
	if oldfd == newfd || newfd < 0 {
		return -EINVAL
	}
	var src *openFile
	if oldfd >= 0 && oldfd <= 2 {
		src = &openFile{path: "/dev/null", kind: fkNull}
	} else {
		src = c.fdTable()[oldfd]
		if src == nil {
			return -EBADF
		}
	}
	c.closeFd(newfd)
	c.fdTable()[newfd] = src
	return int64(newfd)
}

func sysFcntl(c *Context, a [6]uint64) int64 {
	fd, cmd, arg := int32(a[0]), a[1], a[2]
	f := c.fdTable()[fd]
	if f == nil && (fd < 0 || fd > 2) {
		return -EBADF
	}
	switch cmd {
	case 0, 1030: // F_DUPFD, F_DUPFD_CLOEXEC
		if f == nil {
			f = &openFile{path: "/dev/null", kind: fkNull}
		}
		minFd := int32(arg)
		if minFd < 3 {
			minFd = 3
		}
		t := c.fdTable()
		for cand := minFd; cand < minFd+4096; cand++ {
			if _, busy := t[cand]; !busy {
				t[cand] = f
				return int64(cand)
			}
		}
		return -EINVAL
	case 1, 2: // F_GETFD, F_SETFD
		return 0
	case 3: // F_GETFL
		if f != nil {
			return int64(f.flags)
		}
		return oRDWR
	case 4: // F_SETFL: only the status flags; the access mode is fixed at open
		if f != nil {
			f.flags = f.flags&^oSETFL | uint32(arg)&oSETFL
		}
		return 0
	default:
		return 0
	}
}

func sysPipe2(c *Context, a [6]uint64) int64 {
	c.nextPipeID++
	pid := c.nextPipeID
	if c.pipes == nil {
		c.pipes = map[int][]byte{}
	}
	rfd := c.allocFd(&openFile{path: "pipe:", kind: fkPipeR, pipeID: pid})
	wfd := c.allocFd(&openFile{path: "pipe:", kind: fkPipeW, pipeID: pid})
	var fds [8]byte
	binary.LittleEndian.PutUint32(fds[0:], uint32(rfd))
	binary.LittleEndian.PutUint32(fds[4:], uint32(wfd))
	if err := c.B.MemWrite(a[0], fds[:]); err != nil {
		delete(c.fdTable(), rfd)
		delete(c.fdTable(), wfd)
		return -EFAULT
	}
	return 0
}

func sysEventfd2(c *Context, a [6]uint64) int64 {
	fd := c.allocFd(&openFile{path: "anon_inode:[eventfd]", kind: fkEvent, eventVal: a[0]})
	return int64(fd)
}

func sysEpollCreate(c *Context, _ [6]uint64) int64 {
	return int64(c.allocFd(&openFile{path: "anon_inode:[eventpoll]", kind: fkEpoll}))
}

func sysFtruncate(c *Context, a [6]uint64) int64 {
	fd, length := int32(a[0]), int64(a[1])
	if length < 0 {
		return -EINVAL
	}
	if length > maxOverlayFile {
		return -EFBIG
	}
	f := c.fdTable()[fd]
	if f == nil || !f.writable {
		return -EBADF
	}
	w := c.wstore()
	cur := w[f.path]
	if int64(len(cur)) >= length {
		w[f.path] = cur[:length]
	} else {
		nb := make([]byte, length)
		copy(nb, cur)
		w[f.path] = nb
	}
	return 0
}

// renameDir renames a directory made with mkdirat, carrying along everything
// the overlay holds beneath it.
func (c *Context) renameDir(oldP, newP string) {
	moved := func(p string) (string, bool) {
		if p == oldP {
			return newP, true
		}
		if strings.HasPrefix(p, oldP+"/") {
			return newP + p[len(oldP):], true
		}
		return "", false
	}
	for d := range c.dirs {
		if to, ok := moved(d); ok {
			delete(c.dirs, d)
			c.dirs[to] = true
		}
	}
	for k, data := range c.wfiles {
		if to, ok := moved(k); ok {
			delete(c.wfiles, k)
			c.wfiles[to] = data
		}
	}
	for _, f := range c.files {
		if to, ok := moved(f.path); ok {
			f.path = to
		}
	}
}

func sysUnlinkat(c *Context, a [6]uint64) int64 {
	p := c.resolveAt(a[0], a[1])
	const atRemovedir = 0x200
	dir := c.isDir(p)
	switch rmdir := a[2]&atRemovedir != 0; {
	case dir && !rmdir:
		return -EISDIR // (bionic's remove() then retries as rmdir)
	case dir && len(c.dirEntries(p)) > 2: // besides "." and ".."
		return -ENOTEMPTY
	case dir && !c.dirs[p]:
		return -EACCES // part of the system image
	case !dir && rmdir:
		if _, _, _, ok := c.pathExists(p); ok {
			return -ENOTDIR
		}
		return -ENOENT
	}
	if data, ok := c.wstore()[p]; ok {
		delete(c.wfiles, p)
		c.orphan(p, data) // descriptors open on it keep working
		if c.deleted == nil {
			c.deleted = map[string]bool{}
		}
		c.deleted[p] = true
		return 0
	}
	if c.dirs[p] {
		delete(c.dirs, p)
		return 0
	}
	if c.VFS != nil && !c.deleted[p] && c.VFS.Exists(p) {
		if c.deleted == nil {
			c.deleted = map[string]bool{}
		}
		c.deleted[p] = true
		return 0
	}
	return -ENOENT
}

func sysRenameat(c *Context, a [6]uint64) int64 {
	oldP := c.resolveAt(a[0], a[1])
	newP := c.resolveAt(a[2], a[3])
	if oldP == newP {
		// Renaming a file onto itself does nothing. (It used to store the data
		// under the new name and then delete the old one — the same key.)
		if _, _, _, ok := c.pathExists(oldP); ok {
			return 0
		}
		return -ENOENT
	}
	if data, ok := c.wstore()[oldP]; ok {
		if displaced, had := c.wfiles[newP]; had {
			c.orphan(newP, displaced)
		}
		c.wfiles[newP] = data
		delete(c.wfiles, oldP)
		// Descriptors follow the file to its new name; left on the old one,
		// the next write through them would recreate it.
		for _, f := range c.files {
			if f.writable && f.path == oldP {
				f.path = newP
			}
		}
		if c.deleted == nil {
			c.deleted = map[string]bool{}
		}
		c.deleted[oldP] = true // do not fall back to a read-only copy of it
		delete(c.deleted, newP)
		return 0
	}
	if c.dirs[oldP] {
		c.renameDir(oldP, newP)
		return 0
	}
	if c.VFS != nil && !c.deleted[oldP] {
		if data, err := c.VFS.Read(oldP); err == nil {
			c.wstore()[newP] = append([]byte(nil), data...)
			if c.deleted == nil {
				c.deleted = map[string]bool{}
			}
			c.deleted[oldP] = true
			delete(c.deleted, newP)
			return 0
		}
	}
	return -ENOENT
}

func sysMkdirat(c *Context, a [6]uint64) int64 {
	p := c.resolveAt(a[0], a[1])
	if _, _, _, ok := c.pathExists(p); ok {
		return -EEXIST
	}
	// (A missing parent is not an error: the VFS does not model most of the
	// directories a real device has.)
	if c.dirs == nil {
		c.dirs = map[string]bool{}
	}
	c.dirs[p] = true
	if c.Verbose {
		fmt.Printf("[mkdirat] %q -> 0\n", p)
	}
	return 0
}

func sysLseek(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	if f.kind == fkPipeR || f.kind == fkPipeW {
		return -ESPIPE
	}
	off, whence := int64(a[1]), a[2]
	var next int64
	switch whence {
	case 0: // SEEK_SET
		next = off
	case 1: // SEEK_CUR
		next = f.pos + off
	case 2: // SEEK_END
		next = int64(len(c.fileData(f))) + off
	default:
		return -EINVAL
	}
	if next < 0 {
		return -EINVAL
	}
	f.pos = next
	return f.pos
}

func (c *Context) pathExists(p string) (size int64, isDir bool, mode uint32, ok bool) {
	switch p {
	case "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/ashmem":
		return 0, false, 0x21b6, true // S_IFCHR|0666
	}
	if c.isDir(p) {
		return 4096, true, 0x41ed, true // S_IFDIR|0755
	}
	if w, okW := c.wstore()[p]; okW {
		return int64(len(w)), false, 0x81a4, true
	}
	if c.deleted[p] {
		return 0, false, 0, false
	}
	if c.VFS != nil {
		if n, found := c.VFS.Size(p); found {
			return n, false, 0x81a4, true
		}
		if c.VFS.Exists(p) {
			return 0, false, 0x81a4, true
		}
	}
	return 0, false, 0, false
}

func sysFaccessat(c *Context, a [6]uint64) int64 {
	p := c.resolveAt(a[0], a[1])
	if _, _, _, ok := c.pathExists(p); ok {
		return 0
	}
	return -ENOENT
}

// inoFor derives a stable, non-zero inode number from a guest path.
func inoFor(p string) uint64 {
	// FNV-1a's mixing step with a seed that is NOT the standard offset basis
	// (that is 14695981039346656037; a digit went missing). Left as is on
	// purpose: the result is the inode number guests see, so correcting the
	// constant would change every one of them for no benefit.
	h := uint64(1469598103934665603)
	for i := 0; i < len(p); i++ {
		h = (h ^ uint64(p[i])) * 1099511628211
	}
	if h == 0 {
		h = 1
	}
	return h
}

// writeStat fills a Linux arm64 `struct stat` (128 bytes).
func writeStat(c *Context, addr uint64, size int64, isDir bool, p string) error {
	mode := uint32(0x81a4) // S_IFREG|0644
	if isDir {
		mode = 0x41ed // S_IFDIR|0755
	}
	return writeStatMode(c, addr, size, mode, inoFor(p))
}

// writeStatMode is writeStat with an explicit st_mode (character devices etc.).
func writeStatMode(c *Context, addr uint64, size int64, mode uint32, ino uint64) error {
	var st [128]byte
	binary.LittleEndian.PutUint64(st[0:], 1)                       // st_dev
	binary.LittleEndian.PutUint64(st[8:], ino)                     // st_ino
	binary.LittleEndian.PutUint32(st[16:], mode)                   // st_mode
	binary.LittleEndian.PutUint32(st[20:], 1)                      // st_nlink
	binary.LittleEndian.PutUint32(st[24:], 10000)                  // st_uid
	binary.LittleEndian.PutUint32(st[28:], 10000)                  // st_gid
	binary.LittleEndian.PutUint64(st[48:], uint64(size))           // st_size
	binary.LittleEndian.PutUint32(st[56:], 0x1000)                 // st_blksize
	binary.LittleEndian.PutUint64(st[64:], uint64((size+511)/512)) // st_blocks
	return c.B.MemWrite(addr, st[:])
}

func sysFstat(c *Context, a [6]uint64) int64 {
	fd := int32(a[0])
	f := c.fdTable()[fd]
	if f == nil {
		if fd >= 0 && fd <= 2 {
			if err := writeStatMode(c, a[1], 0, 0x2190, uint64(fd)+1); err != nil {
				return -EFAULT
			}
			return 0
		}
		return -EBADF
	}
	switch f.kind {
	case fkNull, fkZero, fkRandom:
		if err := writeStatMode(c, a[1], 0, 0x21b6, inoFor(f.path)); err != nil {
			return -EFAULT
		}
		return 0
	case fkDir:
		if err := writeStat(c, a[1], 4096, true, f.path); err != nil {
			return -EFAULT
		}
		return 0
	case fkPipeR, fkPipeW:
		if err := writeStatMode(c, a[1], 0, 0x1180, uint64(0x9000+f.pipeID)); err != nil { // S_IFIFO|0600
			return -EFAULT
		}
		return 0
	}
	if err := writeStat(c, a[1], int64(len(c.fileData(f))), false, f.path); err != nil {
		return -EFAULT
	}
	return 0
}

func sysNewfstatat(c *Context, a [6]uint64) int64 {
	const atEmptyPath = 0x1000
	if a[3]&atEmptyPath != 0 && c.readCStr(a[1]) == "" {
		return sysFstat(c, [6]uint64{a[0], a[2]})
	}
	p := c.resolveAt(a[0], a[1])
	size, _, mode, ok := c.pathExists(p)
	if !ok {
		if c.Verbose {
			fmt.Printf("[newfstatat] %q -> ENOENT\n", p)
		}
		return -ENOENT
	}
	if err := writeStatMode(c, a[2], size, mode, inoFor(p)); err != nil {
		return -EFAULT
	}
	if c.Verbose {
		fmt.Printf("[newfstatat] %q -> size=%d mode=%#x\n", p, size, mode)
	}
	return 0
}

// sysStatfs / sysFstatfs fills Linux LP64 `struct statfs` (120 bytes) with
// realistic ext4 metrics so free-space / filesystem-magic checks pass.
func sysStatfs(c *Context, a [6]uint64) int64 {
	var st [120]byte
	put := func(off int, v uint64) { binary.LittleEndian.PutUint64(st[off:], v) }
	put(0, 0xef53)       // f_type = EXT4_SUPER_MAGIC
	put(8, 4096)         // f_bsize
	put(16, 16*1024*256) // f_blocks (16 GiB)
	put(24, 8*1024*256)  // f_bfree  (8 GiB)
	put(32, 8*1024*256)  // f_bavail (8 GiB)
	put(40, 1000000)     // f_files
	put(48, 900000)      // f_ffree
	put(64, 255)         // f_namelen
	put(72, 4096)        // f_frsize
	if err := c.B.MemWrite(a[1], st[:]); err != nil {
		return -EFAULT
	}
	return 0
}

func sysGetresugid(c *Context, a [6]uint64) int64 {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], 10000)
	for i := 0; i < 3; i++ {
		if a[i] != 0 {
			if err := c.B.MemWrite(a[i], b[:]); err != nil {
				return -EFAULT
			}
		}
	}
	return 0
}

func sysExit(c *Context, a [6]uint64) int64 {
	c.Exited = true
	c.ExitCode = int(int32(a[0]))
	if c.Verbose {
		fmt.Printf("[syscall] exit_group(%d) — guest requested exit; stopping\n", c.ExitCode)
	}
	_ = c.B.Stop()
	return 0
}

func sysBrk(c *Context, a [6]uint64) int64 {
	if c.brkCur == 0 {
		c.brkCur = BrkBase
	}
	want := a[0]
	if want == 0 || want < BrkBase || want > brkLimit {
		return int64(c.brkCur)
	}
	switch hi, lo := pageUp(want), pageUp(c.brkCur); {
	case hi > lo:
		if err := c.B.MemMap(lo, hi-lo, emu.ProtRead|emu.ProtWrite); err != nil {
			return int64(c.brkCur)
		}
	case hi < lo:
		// Give the pages back, as Linux does. Leaving them mapped made every
		// later attempt to grow the break fail on the overlap.
		_ = c.B.MemUnmap(hi, lo-hi)
	}
	c.brkCur = want
	return int64(want)
}

// Now is the guest's idea of the current time.
func (c *Context) Now() time.Time {
	if c.Epoch != 0 {
		return time.Unix(c.Epoch, 0).Add(c.slept)
	}
	return time.Now()
}

// AdvanceClock accounts for a sleep of d that the emulator skipped. Only a
// pinned clock needs it: it would otherwise stand still, and a guest that sleeps
// until some time has passed would never get there. The host clock is left alone
// because it moves by itself; adding skipped sleeps to it would make the guest
// run ahead of real time, further with every call.
func (c *Context) AdvanceClock(d time.Duration) {
	if c.Epoch != 0 && d > 0 {
		c.slept += d
	}
}

func sysClockGettime(c *Context, a [6]uint64) int64 {
	now := c.Now()
	var b [16]byte
	binary.LittleEndian.PutUint64(b[0:], uint64(now.Unix()))
	binary.LittleEndian.PutUint64(b[8:], uint64(now.Nanosecond()))
	if err := c.B.MemWrite(a[1], b[:]); err != nil {
		return -EFAULT
	}
	return 0
}

func sysClockGetres(c *Context, a [6]uint64) int64 {
	if a[1] != 0 {
		var b [16]byte
		binary.LittleEndian.PutUint64(b[8:], 1) // 1 ns resolution
		if err := c.B.MemWrite(a[1], b[:]); err != nil {
			return -EFAULT
		}
	}
	return 0
}

func sysGettimeofday(c *Context, a [6]uint64) int64 {
	if a[0] != 0 {
		now := c.Now()
		var b [16]byte
		binary.LittleEndian.PutUint64(b[0:], uint64(now.Unix()))
		binary.LittleEndian.PutUint64(b[8:], uint64(now.Nanosecond()/1000))
		if err := c.B.MemWrite(a[0], b[:]); err != nil {
			return -EFAULT
		}
	}
	return 0
}

func sysTimes(c *Context, a [6]uint64) int64 {
	if a[0] != 0 {
		var tms [32]byte // 4 x clock_t (int64)
		binary.LittleEndian.PutUint64(tms[0:], 10)
		binary.LittleEndian.PutUint64(tms[8:], 2)
		if err := c.B.MemWrite(a[0], tms[:]); err != nil {
			return -EFAULT
		}
	}
	return 100000
}

func sysGetrusage(c *Context, a [6]uint64) int64 {
	if a[1] != 0 {
		var ru [144]byte // sizeof(struct rusage) on LP64
		if err := c.B.MemWrite(a[1], ru[:]); err != nil {
			return -EFAULT
		}
	}
	return 0
}

func sysGetrandom(c *Context, a [6]uint64) int64 {
	dst, n := a[0], a[1]
	if n > maxRWLen {
		n = maxRWLen
	}
	buf := make([]byte, min(n, 4096))
	var done uint64
	for done < n {
		b := buf
		if rem := n - done; rem < uint64(len(b)) {
			b = b[:rem]
		}
		if err := c.randRead(b); err != nil {
			if done == 0 {
				return -EINVAL
			}
			break
		}
		if err := c.B.MemWrite(dst+done, b); err != nil {
			if done == 0 {
				return -EFAULT
			}
			break
		}
		done += uint64(len(b))
	}
	return int64(done)
}

func sysMunmap(c *Context, a [6]uint64) int64 {
	if a[1] == 0 || a[0]&0xfff != 0 || a[1] > maxMapLen {
		return -EINVAL
	}
	c.unmapRange(a[0], pageUp(a[1]))
	return 0
}

// unmapRange removes [addr, addr+size) from the allocator table and from the
// engine.
//
// munmap may cover pages that are not mapped — a range spanning a hole, or one
// that is partly gone already — and simply skips them. The engines do not:
// they reject an unmap that touches any unmapped page. Passing the range
// through whole therefore dropped it from the table while every page in it
// stayed mapped on the engine, and the next mmap handed those addresses out
// again only to fail there. So the engine is asked once per mapped piece.
func (c *Context) unmapRange(addr, size uint64) {
	if c.Mem == nil {
		_ = c.B.MemUnmap(addr, size)
		return
	}
	end := addr + size
	regs := c.Mem.Regions()
	i := sort.Search(len(regs), func(i int) bool { return regs[i].End() > addr })
	tracked := false
	for ; i < len(regs) && regs[i].Addr < end; i++ {
		lo, hi := max(regs[i].Addr, addr), min(regs[i].End(), end)
		_ = c.B.MemUnmap(lo, hi-lo)
		tracked = true
	}
	if !tracked {
		// Not allocator memory (the brk heap, a module segment): best effort.
		_ = c.B.MemUnmap(addr, size)
	}
	c.Mem.Munmap(addr, size)
}

func sysMprotect(c *Context, a [6]uint64) int64 {
	if a[2]&(emu.ProtWrite|emu.ProtExec) != 0 {
		c.CodeTouched = true
	}
	if c.Mem != nil {
		_ = c.Mem.Protect(a[0], a[1], int(a[2]))
	}
	if err := c.B.MemProtect(a[0]&^0xfff, pageUp(a[1]), int(a[2])); err != nil {
		return -EPERM
	}
	return 0
}

func pageUp(x uint64) uint64 { return (x + 0xfff) &^ 0xfff }

// descFileMap tags a file-backed mapping in the Space so madvise can tell it
// from anonymous memory.
const descFileMap = "mmap-file"

const madvDontNeed = 4

var zeroChunk [64 << 10]byte

// sysMadvise implements the one advice value with a visible effect:
// MADV_DONTNEED on private anonymous memory drops the pages, so the next read
// sees zeros. bionic's jemalloc depends on that — it purges freed runs with
// MADV_DONTNEED and then hands them out through calloc() without clearing them
// again. Treating the call as a no-op made calloc() return whatever the previous
// owner of the block had left there.
func sysMadvise(c *Context, a [6]uint64) int64 {
	addr, length := a[0], a[1]
	if int32(a[2]) != madvDontNeed || length == 0 {
		return 0
	}
	if addr&0xfff != 0 {
		return -EINVAL
	}
	end := addr + pageUp(length)
	if end <= addr {
		return -EINVAL
	}
	if c.Mem == nil {
		c.zeroRange(addr, end)
		return 0
	}
	regs := c.Mem.Regions()
	i := sort.Search(len(regs), func(i int) bool { return regs[i].End() > addr })
	for ; i < len(regs) && regs[i].Addr < end; i++ {
		// A file-backed private mapping would revert to the file's contents,
		// which the Space does not keep; leave those pages as they are.
		if regs[i].Desc == descFileMap {
			continue
		}
		c.zeroRange(max(regs[i].Addr, addr), min(regs[i].End(), end))
	}
	return 0
}

// zeroRange clears [lo, hi) in guest memory, skipping anything unmapped.
func (c *Context) zeroRange(lo, hi uint64) {
	for lo < hi {
		n := min(hi-lo, uint64(len(zeroChunk)))
		if c.B.MemWrite(lo, zeroChunk[:n]) != nil && n > 0x1000 {
			// Part of the chunk is unmapped: retry page by page.
			for p := lo; p < lo+n; p += 0x1000 {
				_ = c.B.MemWrite(p, zeroChunk[:0x1000])
			}
		}
		lo += n
	}
}

func sysUname(c *Context, a [6]uint64) int64 {
	var buf [6 * 65]byte
	set := func(i int, s string) { copy(buf[i*65:i*65+64], s) }
	set(0, "Linux")
	set(1, "localhost")
	set(2, "4.14.117-gonidbg")
	set(3, "#1 SMP PREEMPT")
	set(4, "aarch64")
	set(5, "localdomain")
	if err := c.B.MemWrite(a[0], buf[:]); err != nil {
		return -EFAULT
	}
	return 0
}

func sysSysinfo(c *Context, a [6]uint64) int64 {
	var st [112]byte
	put := func(off int, v uint64) { binary.LittleEndian.PutUint64(st[off:], v) }
	put(0, 1000)                               // uptime (s)
	put(32, 4*1024*1024*1024)                  // totalram
	put(40, 2*1024*1024*1024)                  // freeram
	binary.LittleEndian.PutUint16(st[80:], 64) // procs
	binary.LittleEndian.PutUint32(st[104:], 1) // mem_unit (bytes)
	if err := c.B.MemWrite(a[0], st[:]); err != nil {
		return -EFAULT
	}
	return 0
}

func sysReadlinkat(c *Context, a [6]uint64) int64 {
	p := c.resolveAt(a[0], a[1])
	pidPrefix := "/proc/" + strconv.Itoa(c.Pid) + "/"
	if strings.HasPrefix(p, pidPrefix) {
		p = "/proc/self/" + strings.TrimPrefix(p, pidPrefix)
	}
	var target string
	switch {
	case p == "/proc/self/exe":
		target = "/system/bin/app_process64"
	case p == "/proc/self/cwd", p == "/proc/self/root":
		target = "/"
	case strings.HasPrefix(p, "/proc/self/fd/"):
		fdNum, err := strconv.Atoi(strings.TrimPrefix(p, "/proc/self/fd/"))
		if err != nil {
			return -ENOENT
		}
		if fdNum >= 0 && fdNum <= 2 {
			target = "/dev/pts/0"
		} else if f := c.fdTable()[int32(fdNum)]; f != nil {
			target = f.name()
		} else {
			return -ENOENT
		}
	default:
		if c.Verbose {
			fmt.Printf("[readlinkat] %q -> ENOENT\n", p)
		}
		return -ENOENT
	}
	n := uint64(len(target))
	if n > a[3] {
		n = a[3]
	}
	if err := c.B.MemWrite(a[2], []byte(target)[:n]); err != nil {
		return -EFAULT
	}
	return int64(n)
}

func (c *Context) dirEntries(dir string) []vfs.DirEntry {
	seen := map[string]bool{".": true, "..": true}
	out := []vfs.DirEntry{
		{Name: ".", IsDir: true},
		{Name: "..", IsDir: true},
	}
	add := func(name string, isDir bool) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, vfs.DirEntry{Name: name, IsDir: isDir})
	}

	if dir == "/proc/self/fd" || dir == "/proc/"+strconv.Itoa(c.Pid)+"/fd" {
		add("0", false)
		add("1", false)
		add("2", false)
		var fds []int
		for fd := range c.fdTable() {
			fds = append(fds, int(fd))
		}
		sort.Ints(fds)
		for _, fd := range fds {
			add(strconv.Itoa(fd), false)
		}
		return out
	}

	if c.VFS != nil {
		if ents, ok := c.VFS.ListDir(dir); ok {
			for _, e := range ents {
				if !c.deleted[path.Join(dir, e.Name)] {
					add(e.Name, e.IsDir)
				}
			}
		}
	}

	prefix := dir + "/"
	if dir == "/" {
		prefix = "/"
	}
	for k := range c.wfiles {
		if strings.HasPrefix(k, prefix) {
			rest := strings.TrimPrefix(k, prefix)
			if i := strings.IndexByte(rest, '/'); i >= 0 {
				add(rest[:i], true)
			} else {
				add(rest, false)
			}
		}
	}
	for k := range c.dirs {
		if strings.HasPrefix(k, prefix) {
			rest := strings.TrimPrefix(k, prefix)
			if rest == "" {
				continue
			}
			if i := strings.IndexByte(rest, '/'); i >= 0 {
				add(rest[:i], true)
			} else {
				add(rest, true)
			}
		}
	}
	// The overlay and directory sets are Go maps, so without this the order
	// changed from call to call. getdents64 walks the listing by index across
	// calls: a listing longer than one buffer could then skip or repeat
	// entries, and two runs with a pinned clock and seed still differed.
	sort.Slice(out[2:], func(i, j int) bool { return out[2+i].Name < out[2+j].Name })
	return out
}

// sysGetdents64 enumerates directory entries as `struct linux_dirent64`.
func sysGetdents64(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	if f.kind != fkDir {
		return -ENOTDIR
	}
	bufAddr, bufSize := a[1], a[2]
	ents := c.dirEntries(f.path)
	if int(f.pos) >= len(ents) {
		return 0
	}

	var buf []byte
	idx := int(f.pos)
	for idx < len(ents) {
		e := ents[idx]
		recLen := (19 + len(e.Name) + 1 + 7) &^ 7
		if uint64(len(buf)+recLen) > bufSize {
			if len(buf) == 0 {
				return -EINVAL
			}
			break
		}
		rec := make([]byte, recLen)
		fullPath := path.Join(f.path, e.Name)
		dtype := byte(8) // DT_REG
		if e.IsDir {
			dtype = 4 // DT_DIR
		}
		if f.path == "/proc/self/fd" && e.Name != "." && e.Name != ".." {
			dtype = 10 // DT_LNK
		}
		binary.LittleEndian.PutUint64(rec[0:], inoFor(fullPath))
		binary.LittleEndian.PutUint64(rec[8:], uint64(idx+1))
		binary.LittleEndian.PutUint16(rec[16:], uint16(recLen))
		rec[18] = dtype
		copy(rec[19:], e.Name)
		buf = append(buf, rec...)
		idx++
	}
	if err := c.B.MemWrite(bufAddr, buf); err != nil {
		return -EFAULT
	}
	f.pos = int64(idx)
	return int64(len(buf))
}

func sysGetcwd(c *Context, a [6]uint64) int64 {
	cwd := []byte("/\x00")
	if uint64(len(cwd)) > a[1] {
		return -ERANGE
	}
	if err := c.B.MemWrite(a[0], cwd); err != nil {
		return -EFAULT
	}
	return int64(len(cwd))
}

func sysPrlimit64(c *Context, a [6]uint64) int64 {
	if old := a[3]; old != 0 {
		cur, max := ^uint64(0), ^uint64(0)
		switch a[1] {
		case 3: // RLIMIT_STACK
			cur, max = 8*1024*1024, 8*1024*1024
		case 7: // RLIMIT_NOFILE
			cur, max = 1024, 4096
		}
		var b [16]byte
		binary.LittleEndian.PutUint64(b[0:], cur)
		binary.LittleEndian.PutUint64(b[8:], max)
		if err := c.B.MemWrite(old, b[:]); err != nil {
			return -EFAULT
		}
	}
	return 0
}

func sysIoctl(c *Context, a [6]uint64) int64 {
	if c.Verbose {
		fmt.Printf("[ioctl] fd=%d req=0x%x -> 0\n", a[0], a[1])
	}
	return 0
}

func sysSchedGetaffinity(c *Context, a [6]uint64) int64 {
	n := a[1]
	if n == 0 {
		return -EINVAL
	}
	if n > 8 {
		n = 8
	}
	mask := make([]byte, n)
	mask[0] = 0xFF // CPUs 0..7 online
	if err := c.B.MemWrite(a[2], mask); err != nil {
		return -EFAULT
	}
	return int64(n)
}

func sysStatx(c *Context, a [6]uint64) int64 {
	p := c.resolveAt(a[0], a[1])
	size, _, mode, ok := c.pathExists(p)
	if !ok {
		if c.Verbose {
			fmt.Printf("[statx] %q -> ENOENT\n", p)
		}
		return -ENOENT
	}
	var st [256]byte
	binary.LittleEndian.PutUint32(st[0:], 0x7ff)                   // stx_mask
	binary.LittleEndian.PutUint32(st[4:], 0x1000)                  // stx_blksize
	binary.LittleEndian.PutUint32(st[16:], 1)                      // stx_nlink
	binary.LittleEndian.PutUint32(st[20:], 10000)                  // stx_uid
	binary.LittleEndian.PutUint32(st[24:], 10000)                  // stx_gid
	binary.LittleEndian.PutUint16(st[28:], uint16(mode))           // stx_mode
	binary.LittleEndian.PutUint64(st[32:], inoFor(p))              // stx_ino
	binary.LittleEndian.PutUint64(st[40:], uint64(size))           // stx_size
	binary.LittleEndian.PutUint64(st[48:], uint64((size+511)/512)) // stx_blocks
	if err := c.B.MemWrite(a[4], st[:]); err != nil {
		return -EFAULT
	}
	return 0
}
