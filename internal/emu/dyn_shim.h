// dyn_shim: a C ABI over dynarmic's C++-only A64 JIT, so cgo can drive it.
//
// Mapped pages materialize physical 4 KiB host buffers lazily on first write
// (or first guest access), then expose their host pointer directly through
// dynarmic's 32-bit `page_table` fastmem array so JIT code executes native host
// loads/stores without callbacks. Unmapped accesses trap to `goDynMemHook`
// (supporting HookMemInvalid) or halt cleanly instead of silently corrupting
// page 0. Native C++ memory snapshots (`dyn_mem_snapshot` / `dyn_mem_restore`)
// copy only materialized writable pages, avoiding multi-megabyte cgo round-trips.
#ifndef DYSIGN_DYN_SHIM_H
#define DYSIGN_DYN_SHIM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct dyn_engine dyn_engine;
typedef struct dyn_memsnap dyn_memsnap;

// Abstract register ids (the Go side maps emu.Reg onto these). X0..X30 == 0..30.
enum {
	DYN_REG_SP        = 100,
	DYN_REG_PC        = 101,
	DYN_REG_NZCV      = 102,
	DYN_REG_TPIDR_EL0 = 103,
	DYN_REG_D0        = 200, // D0..D7 == 200..207
};

// Return codes.
enum {
	DYN_OK        = 0,
	DYN_ERR       = 1,
	DYN_ERR_REG   = 2,
	DYN_ERR_NOMEM = 3,
	DYN_ERR_RUN   = 4,
	DYN_ERR_MEM   = 5,
};

dyn_engine *dyn_new(void);
void        dyn_free(dyn_engine *e);
const char *dyn_strerror(int code);

int dyn_reg_read(dyn_engine *e, int regid, uint64_t *val);
int dyn_reg_write(dyn_engine *e, int regid, uint64_t val);
// dyn_read_gpregs fills out[0..30]=x0..x30, out[31]=sp, out[32]=pc, out[33]=nzcv.
int dyn_read_gpregs(dyn_engine *e, uint64_t *out);
// dyn_read_vecregs fills out[0..63] with V0..V31 (little-endian lo, hi pairs).
int dyn_read_vecregs(dyn_engine *e, uint64_t *out);

int dyn_mem_map(dyn_engine *e, uint64_t addr, uint64_t size, uint32_t prot);
int dyn_mem_unmap(dyn_engine *e, uint64_t addr, uint64_t size);
int dyn_mem_protect(dyn_engine *e, uint64_t addr, uint64_t size, uint32_t prot);
int dyn_mem_write(dyn_engine *e, uint64_t addr, const void *p, uint64_t n);
int dyn_mem_read(dyn_engine *e, uint64_t addr, void *p, uint64_t n);

int dyn_emu_start(dyn_engine *e, uint64_t begin, uint64_t until);
int dyn_fast_call(dyn_engine *e, uint64_t begin, uint64_t until, const uint64_t *args, int nargs, uint64_t *x0Out, uint64_t *pcOut);
// dyn_emu_start_slice is dyn_emu_start bounded to about count instructions (the
// limit is checked between translated blocks). *expired is set to 1 when the
// limit is what ended it.
int dyn_emu_start_slice(dyn_engine *e, uint64_t begin, uint64_t until, uint64_t count, int *expired);
int dyn_emu_stop(dyn_engine *e);

void dyn_flush_cache(dyn_engine *e);

// CPU context save/restore for cooperative thread switching.
void *dyn_context_alloc(void);
void  dyn_context_free(void *ctx);
int   dyn_context_save(dyn_engine *e, void *ctx);
int   dyn_context_restore(dyn_engine *e, void *ctx);

// Fast native C++ memory snapshot / restore (implements emu.MemSnapshotter).
dyn_memsnap *dyn_mem_snapshot(dyn_engine *e);
int          dyn_mem_restore(dyn_engine *e, const dyn_memsnap *snap);
void         dyn_mem_snapshot_free(dyn_memsnap *snap);

// Hook wiring: cbid is echoed back to goDyn* trampolines in dynarmic_cgo.go.
void dyn_set_intr_cb(dyn_engine *e, uint64_t cbid);
void dyn_set_mem_cb(dyn_engine *e, uint64_t cbid);

#ifdef __cplusplus
}
#endif

#endif
