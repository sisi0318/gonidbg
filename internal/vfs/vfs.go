// Package vfs is the guest-visible filesystem. Bionic libc (which we emulate)
// opens real paths during startup — /system/lib64/libc.so, /proc/self/maps,
// /dev/__properties__, /system/build.prop, etc. The VFS resolves those guest
// paths to either an extracted sdk23 asset (see assets/) or synthetic
// content. This mirrors unidbg's AndroidResolver + the IOResolver chain.
package vfs

import (
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// DirEntry represents a single entry returned when listing a guest directory.
type DirEntry struct {
	Name  string
	IsDir bool
}

// VFS maps guest absolute paths to host bytes.
type VFS struct {
	assetRoot string                            // host dir holding android/sdk23/...
	synth     map[string]func() ([]byte, error) // guest path -> generator
	custom    map[string][]byte                 // host-injected static files (AddFile)
	shared    bool                              // custom is also held by a Files value; copy before writing
	pid       int
	procName  string // emulated process name (/proc/self/cmdline, status)
	// fallback is consulted before built-in mappings. (content, true, err)
	// supplies/denies a path; (nil, false, nil) falls through. Set by the
	// emulator from Config.FileResolver.
	fallback func(guest string) ([]byte, bool, error)
}

// SetFallback installs an override/fallback resolver for guest paths (the host
// app's IOResolver).
func (v *VFS) SetFallback(fn func(guest string) ([]byte, bool, error)) { v.fallback = fn }

// PutFile registers (or replaces) an in-memory file at guest path. Pass nil to
// remove an injected file.
func (v *VFS) PutFile(guest string, data []byte) {
	guest = path.Clean(guest)
	if v.shared {
		v.custom, v.shared = maps.Clone(v.custom), false
	}
	if data == nil {
		delete(v.custom, guest)
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	v.custom[guest] = cp
}

// Files is the set of injected files at one point in time.
type Files struct{ m map[string][]byte }

// Files captures the injected files; SetFiles puts them back. Both are O(1):
// the set is copied when it is next modified.
func (v *VFS) Files() Files {
	v.shared = true
	return Files{v.custom}
}

// SetFiles rewinds the injected files to f.
func (v *VFS) SetFiles(f Files) { v.custom, v.shared = f.m, true }

// New roots the VFS at the extracted asset directory (the parent of
// "android/sdk23"). sdk level 23, ARM64 => lib64. procName is the emulated
// process name reported via /proc/self/*; empty falls back to a default.
func New(assetRoot string, pid int, procName string) *VFS {
	if procName == "" {
		procName = "com.gonidbg.app"
	}
	v := &VFS{
		assetRoot: assetRoot,
		pid:       pid,
		procName:  procName,
		synth:     map[string]func() ([]byte, error){},
		custom:    map[string][]byte{},
	}
	v.registerSynthetic()
	return v
}

// normalizeProc canonicalizes /proc/<pid>/... and /proc/self/task/<pid>/...
// aliases onto /proc/self/... so guest probes using getpid() see identical files.
func (v *VFS) normalizeProc(guest string) string {
	guest = path.Clean(guest)
	pidPrefix := "/proc/" + strconv.Itoa(v.pid)
	if guest == pidPrefix {
		return "/proc/self"
	}
	if strings.HasPrefix(guest, pidPrefix+"/") {
		guest = "/proc/self/" + strings.TrimPrefix(guest, pidPrefix+"/")
	}
	taskPrefix := "/proc/self/task/" + strconv.Itoa(v.pid) + "/"
	if strings.HasPrefix(guest, taskPrefix) {
		sub := strings.TrimPrefix(guest, taskPrefix)
		switch sub {
		case "comm", "status", "stat", "maps":
			return "/proc/self/" + sub
		}
	}
	return guest
}

// assetBase is the guest path's final component, usable as a single filename
// under the asset root, or "" if it isn't one.
//
// Guest paths are POSIX, so path.Base only splits on '/' and leaves a '\'
// embedded in the component it returns. filepath.Join on Windows then treats
// that '\' as a separator and cleans the ".." around it away, which walks the
// result out of the asset root entirely — "/system/lib64/..\..\..\Windows\win.ini"
// resolves to a real host file. Reject any separator of either flavour.
func assetBase(guest string) string {
	b := path.Base(guest)
	if b == "." || b == ".." || b == "/" || strings.ContainsAny(b, `/\`) {
		return ""
	}
	return b
}

// guest path -> host asset path. Returns "" if no static mapping.
func (v *VFS) hostPath(guest string) string {
	guest = path.Clean(guest)
	sdk := filepath.Join(v.assetRoot, "android", "sdk23")
	switch {
	case strings.HasPrefix(guest, "/system/lib64/"),
		strings.HasPrefix(guest, "/vendor/lib64/"),
		strings.HasPrefix(guest, "/system/vendor/lib64/"),
		strings.HasPrefix(guest, "/apex/com.android.runtime/lib64/"):
		if b := assetBase(guest); b != "" {
			return filepath.Join(sdk, "lib64", b)
		}
	case guest == "/dev/__properties__":
		return filepath.Join(sdk, "dev", "__properties__")
	case guest == "/proc/stat":
		return filepath.Join(sdk, "proc", "stat")
	case strings.HasPrefix(guest, "/system/usr/share/zoneinfo/"):
		if b := assetBase(guest); b != "" {
			return filepath.Join(sdk, "system", "usr", "share", "zoneinfo", b)
		}
	}
	return ""
}

// Read returns the bytes backing a guest path, trying Config.FileResolver and
// custom injected files first, then synthetic generators and static assets.
func (v *VFS) Read(guest string) ([]byte, error) {
	clean := path.Clean(guest)
	if v.fallback != nil {
		if data, ok, err := v.fallback(clean); ok {
			return data, err
		}
	}
	if data, ok := v.custom[clean]; ok {
		return data, nil
	}
	norm := v.normalizeProc(clean)
	if gen, ok := v.synth[norm]; ok {
		return gen()
	}
	if hp := v.hostPath(clean); hp != "" {
		return os.ReadFile(hp)
	}
	return nil, fmt.Errorf("vfs: no such file: %s", clean)
}

// IsDir reports whether guest names a known virtual directory.
// Size reports whether guest names a file Read would return, and its length.
// It resolves the path exactly as Read does but asks the host for a file's size
// instead of reading it: stat() and access() on a bundled library used to pull
// the whole file (about 1 MB for libc.so) into memory on every call just to
// take its length.
func (v *VFS) Size(guest string) (int64, bool) {
	clean := path.Clean(guest)
	if v.fallback != nil {
		if data, ok, err := v.fallback(clean); ok {
			return int64(len(data)), err == nil
		}
	}
	if data, ok := v.custom[clean]; ok {
		return int64(len(data)), true
	}
	if gen, ok := v.synth[v.normalizeProc(clean)]; ok {
		data, err := gen() // synthetic files have no size until generated
		return int64(len(data)), err == nil
	}
	if hp := v.hostPath(clean); hp != "" {
		if st, err := os.Stat(hp); err == nil && st.Mode().IsRegular() {
			return st.Size(), true
		}
	}
	return 0, false
}

func (v *VFS) IsDir(guest string) bool {
	norm := v.normalizeProc(guest)
	switch norm {
	case "/", "/dev", "/proc", "/proc/self", "/proc/self/fd", "/proc/self/task",
		"/system", "/system/bin", "/system/lib64", "/system/usr",
		"/system/usr/share", "/system/usr/share/zoneinfo",
		"/data", "/data/local", "/data/local/tmp":
		return true
	}
	if norm == "/proc/self/task/"+strconv.Itoa(v.pid) {
		return true
	}
	prefix := path.Clean(guest)
	if prefix != "/" {
		prefix += "/"
	}
	for k := range v.custom {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

// ListDir enumerates entries directly inside a virtual directory.
func (v *VFS) ListDir(guest string) ([]DirEntry, bool) {
	norm := v.normalizeProc(guest)
	seen := map[string]bool{}
	var out []DirEntry
	add := func(name string, isDir bool) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, DirEntry{Name: name, IsDir: isDir})
	}

	switch norm {
	case "/":
		for _, d := range []string{"dev", "proc", "system", "data"} {
			add(d, true)
		}
	case "/dev":
		for _, f := range []string{"null", "zero", "urandom", "random", "__properties__"} {
			add(f, false)
		}
	case "/proc":
		add("self", true)
		add(strconv.Itoa(v.pid), true)
		for _, f := range []string{"cpuinfo", "meminfo", "stat", "version"} {
			add(f, false)
		}
	case "/proc/self":
		add("fd", true)
		add("task", true)
		for _, f := range []string{"cmdline", "comm", "maps", "stat", "status", "auxv"} {
			add(f, false)
		}
	case "/proc/self/task":
		add(strconv.Itoa(v.pid), true)
	case "/system/lib64":
		sdkLib := filepath.Join(v.assetRoot, "android", "sdk23", "lib64")
		if ents, err := os.ReadDir(sdkLib); err == nil {
			for _, e := range ents {
				add(e.Name(), e.IsDir())
			}
		}
	}

	// Include any custom injected files under this directory.
	clean := path.Clean(guest)
	prefix := clean + "/"
	if clean == "/" {
		prefix = "/"
	}
	for k := range v.custom {
		if strings.HasPrefix(k, prefix) {
			rest := strings.TrimPrefix(k, prefix)
			if i := strings.IndexByte(rest, '/'); i >= 0 {
				add(rest[:i], true)
			} else {
				add(rest, false)
			}
		}
	}

	if len(out) == 0 && !v.IsDir(guest) {
		return nil, false
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, true
}

// Exists reports whether a guest path resolves (for faccessat/stat).
func (v *VFS) Exists(guest string) bool {
	clean := path.Clean(guest)
	if v.fallback != nil {
		if _, ok, err := v.fallback(clean); ok {
			return err == nil
		}
	}
	if _, ok := v.custom[clean]; ok {
		return true
	}
	if v.IsDir(clean) {
		return true
	}
	norm := v.normalizeProc(clean)
	if _, ok := v.synth[norm]; ok {
		return true
	}
	if hp := v.hostPath(clean); hp != "" {
		_, err := os.Stat(hp)
		return err == nil
	}
	return false
}

func (v *VFS) comm() string {
	comm := v.procName
	if len(comm) > 15 {
		comm = comm[len(comm)-15:]
	}
	return comm
}

// registerSynthetic installs the /proc, /dev, and /system files bionic and
// common Android native libraries probe.
func (v *VFS) registerSynthetic() {
	v.synth["/proc/self/cmdline"] = func() ([]byte, error) {
		return append([]byte(v.procName), 0), nil
	}
	v.synth["/proc/self/comm"] = func() ([]byte, error) {
		return []byte(v.comm() + "\n"), nil
	}
	v.synth["/proc/self/status"] = func() ([]byte, error) {
		return []byte(fmt.Sprintf(
			"Name:\t%s\nState:\tR (running)\nTgid:\t%d\nPid:\t%d\nPPid:\t1\nTracerPid:\t0\nUid:\t10000\t10000\t10000\t10000\nGid:\t10000\t10000\t10000\t10000\nThreads:\t1\n",
			v.comm(), v.pid, v.pid)), nil
	}
	v.synth["/proc/self/stat"] = func() ([]byte, error) {
		return []byte(fmt.Sprintf("%d (%s) R 1 %d 1 0 -1 4194560 0 0 0 0 10 2 0 0 20 0 1 0 100 134217728 4096 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
			v.pid, v.comm(), v.pid)), nil
	}
	v.synth["/proc/self/maps"] = func() ([]byte, error) { return []byte{}, nil }
	v.synth["/proc/self/auxv"] = func() ([]byte, error) { return []byte{}, nil }
	v.synth["/proc/sys/kernel/random/boot_id"] = func() ([]byte, error) {
		return []byte("00000000-0000-0000-0000-000000000000\n"), nil
	}
	v.synth["/proc/version"] = func() ([]byte, error) {
		return []byte("Linux version 4.14.117-gonidbg (android-build@localhost) (Android clang version 9.0.3) #1 SMP PREEMPT\n"), nil
	}
	v.synth["/proc/meminfo"] = func() ([]byte, error) {
		return []byte("MemTotal:        4194304 kB\nMemFree:         2097152 kB\nMemAvailable:    2621440 kB\nBuffers:          131072 kB\nCached:           524288 kB\n"), nil
	}
	v.synth["/proc/cpuinfo"] = func() ([]byte, error) {
		var b strings.Builder
		for i := 0; i < 8; i++ {
			fmt.Fprintf(&b, "processor\t: %d\nBogoMIPS\t: 38.40\nFeatures\t: fp asimd evtstrm aes pmull sha1 sha2 crc32\nCPU implementer\t: 0x41\nCPU architecture: 8\nCPU variant\t: 0x0\nCPU part\t: 0xd08\nCPU revision\t: 3\n\n", i)
		}
		b.WriteString("Hardware\t: Qualcomm Technologies, Inc MSM8998\n")
		return []byte(b.String()), nil
	}
	v.synth["/system/build.prop"] = func() ([]byte, error) {
		return []byte(
			"ro.build.version.sdk=23\n" +
				"ro.build.version.release=6.0.1\n" +
				"ro.product.cpu.abi=arm64-v8a\n" +
				"ro.product.cpu.abilist=arm64-v8a,armeabi-v7a,armeabi\n" +
				"ro.product.manufacturer=Google\n" +
				"ro.product.model=Pixel\n" +
				"ro.build.type=user\n" +
				"ro.build.tags=release-keys\n" +
				"ro.debuggable=0\n" +
				"ro.secure=1\n",
		), nil
	}
	v.synth["/dev/null"] = func() ([]byte, error) { return []byte{}, nil }
	v.synth["/dev/zero"] = func() ([]byte, error) { return make([]byte, 4096), nil }
}

// SetMaps installs static /proc/self/maps content.
func (v *VFS) SetMaps(content string) {
	v.synth["/proc/self/maps"] = func() ([]byte, error) { return []byte(content), nil }
}

// SetMapsGen installs a lazy generator for /proc/self/maps so the map reflects
// live modules and regions without regenerating strings on every allocation.
func (v *VFS) SetMapsGen(fn func() string) {
	v.synth["/proc/self/maps"] = func() ([]byte, error) { return []byte(fn()), nil }
}
