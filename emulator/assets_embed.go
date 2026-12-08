package emulator

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/sisi0318/gonidbg/assets"
)

// hasSysroot reports whether dir holds the Android sysroot the emulator boots
// from (it is enough to look for libc).
func hasSysroot(dir string) bool {
	st, err := os.Stat(filepath.Join(dir, "android", "sdk23", "lib64", "libc.so"))
	return err == nil && !st.IsDir()
}

var embeddedRoot struct {
	once sync.Once
	dir  string
	err  error
}

// embeddedAssetRoot unpacks the sysroot compiled into the binary and returns
// the directory to use as Config.AssetRoot. It is the fallback for when no
// assets/ directory is found on disk — a binary copied somewhere on its own.
// The files go to the user cache directory once and are reused afterwards.
func embeddedAssetRoot() (string, error) {
	embeddedRoot.once.Do(func() {
		base, err := os.UserCacheDir()
		if err != nil {
			base = os.TempDir()
		}
		embeddedRoot.dir, embeddedRoot.err = unpackAssets(filepath.Join(base, "gonidbg"))
	})
	return embeddedRoot.dir, embeddedRoot.err
}

// unpackAssets makes sure the embedded sysroot exists under base and returns
// its directory. The directory name carries a digest of the embedded contents,
// so a new build with different assets never reuses an old unpacked copy, and a
// half-written one is never used: files are written to a temporary directory
// that is renamed into place only when complete.
func unpackAssets(base string) (string, error) {
	sum := sha256.New()
	err := fs.WalkDir(assets.FS, "android", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := assets.FS.ReadFile(p)
		if err != nil {
			return err
		}
		fmt.Fprintf(sum, "%s\x00%d\x00", p, len(data))
		sum.Write(data)
		return nil
	})
	if err != nil {
		return "", err
	}
	final := filepath.Join(base, "assets-"+hex.EncodeToString(sum.Sum(nil))[:16])
	if hasSysroot(final) {
		return final, nil
	}
	if err := os.MkdirAll(base, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(base, "assets-unpack-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp) // a no-op once the rename below has moved it
	err = fs.WalkDir(assets.FS, "android", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		dst := filepath.Join(tmp, filepath.FromSlash(p))
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		data, err := assets.FS.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0o644)
	})
	if err != nil {
		return "", err
	}
	if err := os.Rename(tmp, final); err != nil {
		// Another process unpacked the same contents first; use its copy.
		if hasSysroot(final) {
			return final, nil
		}
		return "", err
	}
	return final, nil
}
