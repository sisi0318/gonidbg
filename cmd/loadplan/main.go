// loadplan: print gonidbg's linker load plan for an AArch64 ELF — segments,
// relocation histogram (including packed Android RELA and RELR), SONAME,
// DT_NEEDED, symbol counts, and initializer entries.
//
// Usage: loadplan [-exports] [-imports] <path/to/lib.so>
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"

	"github.com/sisi0318/gonidbg/internal/loader"
)

func main() {
	showExports := flag.Bool("exports", false, "list all exported symbol offsets")
	showImports := flag.Bool("imports", false, "list all imported symbol names")
	flag.Usage = func() {
		fmt.Println("usage: loadplan [-exports] [-imports] <path/to/lib.so>")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(2)
	}
	path := flag.Arg(0)
	img, err := loader.Parse(path)
	if err != nil {
		fmt.Println("parse:", err)
		os.Exit(1)
	}

	fmt.Printf("== %s ==\nmachine=%s  soname=%q  load span=0x%x (%d KiB)\n",
		img.Path, img.Machine, img.Soname, img.LoadSpan, img.LoadSpan/1024)

	fmt.Printf("\n== PT_LOAD segments (%d) ==\n", len(img.Segments))
	for _, s := range img.Segments {
		fmt.Printf("  vaddr=0x%-8x filesz=0x%-7x memsz=0x%-7x off=0x%-7x flags=%s\n",
			s.Vaddr, s.FileSz, s.MemSz, s.Off, s.Flags)
	}

	fmt.Printf("\n== relocations: %d total ==\n", len(img.Relocs))
	hist := img.RelocHistogram()
	type kv struct {
		t elf_R
		n int
	}
	var rows []kv
	for t, n := range hist {
		rows = append(rows, kv{elf_R(t), n})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].n > rows[j].n })
	for _, r := range rows {
		fmt.Printf("  %-28s %d\n", r.t, r.n)
	}
	fmt.Printf("  -> symbol-resolving relocs (bounded by imports): %d\n", img.SymbolRelocCount())

	fmt.Printf("\n== linkage ==\n")
	fmt.Printf("  DT_NEEDED:   %v\n", img.Needed)
	fmt.Printf("  imports:     %d undefined symbols\n", len(img.Imports))
	fmt.Printf("  exports:     %d dynamic exports (%d searchable addr symbols)\n", len(img.Exports), len(img.AddrSyms))
	fmt.Printf("  init_array:  %d functions (vaddr=0x%x)\n", img.InitArrayLen, img.InitArrayAddr)
	if img.Init != 0 {
		fmt.Printf("  DT_INIT:     0x%x\n", img.Init)
	}

	if *showImports && len(img.Imports) > 0 {
		imps := append([]string(nil), img.Imports...)
		sort.Strings(imps)
		fmt.Printf("\n== imports (%d) ==\n", len(imps))
		for _, s := range imps {
			fmt.Println("  ", s)
		}
	}
	if *showExports && len(img.Exports) > 0 {
		names := make([]string, 0, len(img.Exports))
		for n := range img.Exports {
			names = append(names, n)
		}
		sort.Strings(names)
		fmt.Printf("\n== exports (%d) ==\n", len(names))
		for _, n := range names {
			fmt.Printf("  0x%-8x %s\n", img.Exports[n], n)
		}
	}
}

type elf_R = interface{ String() string }
