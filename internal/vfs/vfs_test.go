package vfs

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestHostPathStaysInAssetRoot guards a sandbox escape: guest paths come from
// the emulated .so, which is untrusted, and hostPath used path.Base (POSIX —
// splits on '/' only) before handing the result to filepath.Join (which on
// Windows treats '\' as a separator and cleans ".." away). So
// "/system/lib64/..\..\..\Windows\win.ini" resolved to a real host file
// outside the asset root. Forward-slash traversal was already blocked.
func TestHostPathStaysInAssetRoot(t *testing.T) {
	root := t.TempDir()
	v := New(root, 1, "test")
	sdk := filepath.Join(root, "android", "sdk23")

	escapes := []string{
		`/system/lib64/..\..\..\..\..\..\Windows\win.ini`,
		`/system/lib64/x\..\..\..\..\..\..\..\Users\me\.ssh\id_rsa`,
		`/system/lib64/..\..\secret`,
		`/apex/com.android.runtime/lib64/..\..\..\..\secret`,
		`/system/usr/share/zoneinfo/..\..\..\..\secret`,
		"/system/lib64/../../../../../../etc/passwd",
		"/system/lib64/subdir/../../../etc/passwd",
	}
	for _, guest := range escapes {
		got := v.hostPath(guest)
		if got == "" {
			continue // rejected outright, which is the intended outcome
		}
		if !strings.HasPrefix(got, sdk+string(filepath.Separator)) {
			t.Errorf("escape: %q -> %q, which is outside %q", guest, got, sdk)
		}
	}
}

func TestHostPathResolvesRealAssets(t *testing.T) {
	root := t.TempDir()
	v := New(root, 1, "test")
	sdk := filepath.Join(root, "android", "sdk23")

	cases := map[string]string{
		"/system/lib64/libc.so":                    filepath.Join(sdk, "lib64", "libc.so"),
		"/system/lib64/./libm.so":                  filepath.Join(sdk, "lib64", "libm.so"),
		"/apex/com.android.runtime/lib64/libdl.so": filepath.Join(sdk, "lib64", "libdl.so"),
		"/dev/__properties__":                      filepath.Join(sdk, "dev", "__properties__"),
		"/proc/stat":                               filepath.Join(sdk, "proc", "stat"),
		"/system/usr/share/zoneinfo/tzdata":        filepath.Join(sdk, "system", "usr", "share", "zoneinfo", "tzdata"),
		"/system/lib64/subdir/../libssl.so":        filepath.Join(sdk, "lib64", "libssl.so"),
		"/nope/not/mapped":                         "",
	}
	for guest, want := range cases {
		if got := v.hostPath(guest); got != want {
			t.Errorf("hostPath(%q) = %q, want %q", guest, got, want)
		}
	}
}

// Size must agree with Read for every kind of file the VFS serves, since stat
// and access answer from it without reading the contents.
func TestSizeMatchesRead(t *testing.T) {
	v := New("../../assets", 1234, "com.example")
	v.PutFile("/data/local/tmp/injected", []byte("twelve bytes"))
	v.SetFallback(func(p string) ([]byte, bool, error) {
		if p == "/resolver/file" {
			return []byte("from the resolver"), true, nil
		}
		return nil, false, nil
	})
	for _, p := range []string{
		"/system/lib64/libc.so",    // host-backed
		"/dev/__properties__",      // host-backed, fixed name
		"/proc/stat",               // host-backed
		"/proc/self/cmdline",       // synthetic
		"/data/local/tmp/injected", // injected
		"/resolver/file",           // FileResolver
	} {
		data, err := v.Read(p)
		n, ok := v.Size(p)
		if err != nil || !ok || n != int64(len(data)) {
			t.Errorf("%s: Read gave %d bytes (%v), Size gave %d (found %v)", p, len(data), err, n, ok)
		}
	}
	for _, p := range []string{"/system/lib64/nope.so", "/nowhere", "/system/lib64"} {
		if _, err := v.Read(p); err == nil {
			t.Fatalf("%s is unexpectedly readable", p)
		}
		if n, ok := v.Size(p); ok {
			t.Errorf("Size(%s) = %d, found; Read fails for it", p, n)
		}
	}
}

func BenchmarkSizeHostFile(b *testing.B) {
	v := New("../../assets", 1, "x")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, ok := v.Size("/system/lib64/libc.so"); !ok {
			b.Fatal("libc.so not found")
		}
	}
}

func BenchmarkReadHostFile(b *testing.B) {
	v := New("../../assets", 1, "x")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := v.Read("/system/lib64/libc.so"); err != nil {
			b.Fatal(err)
		}
	}
}
