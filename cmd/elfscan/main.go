// elfscan: inspect an Android AArch64 .so before loading it in gonidbg.
// Lists SONAME, DT_NEEDED libraries, categorized imported symbols (including
// weak imports), JNI/init exports (or all exports with -exports), relocation
// summary (including packed Android / RELR / section-header-stripped ELFs),
// and segments/sections. Pure stdlib, no cgo.
//
// Usage: elfscan [-exports] <path/to/lib.so>
package main

import (
	"debug/elf"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/sisi0318/gonidbg/internal/loader"
)

func main() {
	showAllExports := flag.Bool("exports", false, "list all exported symbols (default: JNI and init symbols)")
	flag.Usage = func() {
		fmt.Println("usage: elfscan [-exports] <path/to/lib.so>")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(2)
	}
	path := flag.Arg(0)

	f, err := elf.Open(path)
	if err != nil {
		fmt.Println("open:", err)
		os.Exit(1)
	}
	defer f.Close()

	img, imgErr := loader.Parse(path)

	fmt.Printf("== ELF ==\nclass=%s machine=%s type=%s entry=0x%x sections=%d\n",
		f.Class, f.Machine, f.Type, f.Entry, len(f.Sections))
	if img != nil && img.Soname != "" {
		fmt.Printf("soname=%s\n", img.Soname)
	}
	if len(f.Sections) == 0 {
		fmt.Println("note: section headers stripped (gonidbg PT_DYNAMIC fallback active)")
	}

	needed, _ := f.DynString(elf.DT_NEEDED)
	fmt.Printf("\n== DT_NEEDED (%d) ==\n", len(needed))
	for _, n := range needed {
		fmt.Println("  ", n)
	}

	if imgErr != nil {
		fmt.Printf("\nloader warning: %v\n", imgErr)
		return
	}

	var imports []string
	var weakImports []string
	for _, s := range img.Syms {
		if s.Undef && s.Name != "" {
			if s.Bind == elf.STB_WEAK {
				weakImports = append(weakImports, s.Name+"(weak)")
			}
			imports = append(imports, s.Name)
		}
	}
	sort.Strings(imports)

	cat := map[string][]string{}
	for _, name := range imports {
		c := classify(name)
		cat[c] = append(cat[c], name)
	}
	fmt.Printf("\n== IMPORTED (undefined) symbols: %d total (%d weak) ==\n", len(imports), len(weakImports))
	var keys []string
	for k := range cat {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("\n-- %s (%d) --\n", k, len(cat[k]))
		fmt.Println("  " + strings.Join(cat[k], ", "))
	}

	type expRow struct {
		name string
		off  uint64
	}
	var exports []expRow
	for name, off := range img.Exports {
		exports = append(exports, expRow{name, off})
	}
	sort.Slice(exports, func(i, j int) bool {
		if exports[i].off != exports[j].off {
			return exports[i].off < exports[j].off
		}
		return exports[i].name < exports[j].name
	})

	if *showAllExports {
		fmt.Printf("\n== EXPORTED symbols: %d ==\n", len(exports))
		for _, s := range exports {
			fmt.Printf("  0x%-8x %s\n", s.off, s.name)
		}
	} else {
		fmt.Printf("\n== EXPORTED symbols: %d total (showing JNI/init; pass -exports for all) ==\n", len(exports))
		for _, s := range exports {
			if strings.Contains(s.name, "JNI") || strings.HasPrefix(s.name, "Java_") ||
				strings.Contains(strings.ToLower(s.name), "init") {
				fmt.Printf("  0x%-8x %s\n", s.off, s.name)
			}
		}
	}

	fmt.Printf("\n== init & relocations ==\n")
	if img.Init != 0 {
		fmt.Printf("  DT_INIT       0x%x\n", img.Init)
	}
	if img.InitArrayLen > 0 {
		fmt.Printf("  DT_INIT_ARRAY 0x%x  count=%d\n", img.InitArrayAddr, img.InitArrayLen)
	}
	fmt.Printf("  relocations   %d total (%d symbol-resolving)\n", len(img.Relocs), img.SymbolRelocCount())
	fmt.Printf("  load span     0x%x (%d KiB across %d PT_LOAD segments)\n",
		img.LoadSpan, img.LoadSpan/1024, len(img.Segments))

	if len(f.Sections) > 0 {
		fmt.Printf("\n== sections ==\n")
		for _, sec := range f.Sections {
			if sec.Size == 0 {
				continue
			}
			switch sec.Name {
			case ".text", ".data", ".bss", ".rodata", ".plt", ".got", ".data.rel.ro",
				".init_array", ".dynsym", ".dynstr", ".rela.dyn", ".rela.plt", ".relr.dyn":
				fmt.Printf("  %-14s addr=0x%-8x size=0x%x\n", sec.Name, sec.Addr, sec.Size)
			}
		}
	}
}

func classify(name string) string {
	libc := map[string]bool{
		"malloc": true, "free": true, "calloc": true, "realloc": true, "posix_memalign": true,
		"memcpy": true, "memmove": true, "memset": true, "memcmp": true, "memchr": true,
		"strlen": true, "strcmp": true, "strncmp": true, "strcpy": true, "strncpy": true,
		"strcat": true, "strdup": true, "strchr": true, "strrchr": true, "strstr": true,
		"strtol": true, "strtoul": true, "strtoll": true, "strtoull": true,
		"snprintf": true, "vsnprintf": true, "sprintf": true, "sscanf": true,
		"open": true, "openat": true, "close": true, "read": true, "write": true, "lseek": true,
		"fopen": true, "fclose": true, "fread": true, "fwrite": true, "fgets": true,
		"mmap": true, "munmap": true, "mprotect": true, "madvise": true,
		"abort": true, "exit": true, "getenv": true, "sysconf": true, "getauxval": true,
	}
	dl := map[string]bool{
		"dlopen": true, "dlsym": true, "dlclose": true, "dlerror": true, "dladdr": true,
		"android_dlopen_ext": true,
	}
	switch {
	case dl[name]:
		return "libdl"
	case strings.HasPrefix(name, "__android_log"):
		return "liblog"
	case strings.HasPrefix(name, "_Z"):
		return "c++-abi/stl"
	case libc[name]:
		return "libc-mem/str/io"
	case strings.HasPrefix(name, "pthread_") || strings.HasPrefix(name, "sem_"):
		return "libc-pthread"
	case strings.HasPrefix(name, "__"):
		return "libc-internal(__)"
	case strings.HasPrefix(name, "Jni") || strings.HasPrefix(name, "_JNI") ||
		strings.Contains(name, "JavaVM") || strings.Contains(name, "JNIEnv"):
		return "JNI"
	case strings.HasPrefix(name, "A") && len(name) > 1 && name[1] >= 'A' && name[1] <= 'Z':
		return "android-NDK"
	default:
		return "other-libc/ndk"
	}
}
