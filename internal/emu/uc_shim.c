//go:build unicorn

#include "uc_shim.h"
#include <string.h>
#include <stdlib.h>

#if defined(_WIN32)
#include <windows.h>
static void *dlload(const char *p) { return (void *)LoadLibraryA(p); }
static void *dlfn(void *h, const char *n) { return (void *)GetProcAddress((HMODULE)h, n); }
#else
#include <dlfcn.h>
#include <pthread.h>
static void *dlload(const char *p) { return dlopen(p, RTLD_NOW | RTLD_GLOBAL); }
static void *dlfn(void *h, const char *n) { return dlsym(h, n); }
#endif

// ---- libunicorn entry points, resolved at runtime --------------------------
typedef uc_err (*pf_open)(uc_arch, uc_mode, uc_engine **);
typedef uc_err (*pf_close)(uc_engine *);
typedef uc_err (*pf_reg_read)(uc_engine *, int, void *);
typedef uc_err (*pf_reg_write)(uc_engine *, int, const void *);
typedef uc_err (*pf_mem_map)(uc_engine *, uint64_t, size_t, uint32_t);
typedef uc_err (*pf_mem_unmap)(uc_engine *, uint64_t, size_t);
typedef uc_err (*pf_mem_protect)(uc_engine *, uint64_t, size_t, uint32_t);
typedef uc_err (*pf_mem_write)(uc_engine *, uint64_t, const void *, size_t);
typedef uc_err (*pf_mem_read)(uc_engine *, uint64_t, void *, size_t);
typedef uc_err (*pf_emu_start)(uc_engine *, uint64_t, uint64_t, uint64_t, size_t);
typedef uc_err (*pf_emu_stop)(uc_engine *);
typedef uc_err (*pf_hook_add)(uc_engine *, uc_hook *, int, void *, void *, uint64_t, uint64_t, ...);
typedef uc_err (*pf_hook_del)(uc_engine *, uc_hook);
typedef unsigned int (*pf_version)(unsigned int *, unsigned int *);
typedef const char *(*pf_strerror)(uc_err);
typedef uc_err (*pf_ctl)(uc_engine *, int, ...);
typedef uc_err (*pf_ctx_alloc)(uc_engine *, uc_context **);
typedef uc_err (*pf_ctx_save)(uc_engine *, uc_context *);
typedef uc_err (*pf_ctx_restore)(uc_engine *, uc_context *);
typedef uc_err (*pf_ctx_free)(uc_context *);

static pf_open P_open; static pf_close P_close;
static pf_reg_read P_rr; static pf_reg_write P_rw;
static pf_mem_map P_map; static pf_mem_unmap P_unmap; static pf_mem_protect P_prot;
static pf_mem_write P_mw; static pf_mem_read P_mr;
static pf_emu_start P_start; static pf_emu_stop P_stop;
static pf_hook_add P_hadd; static pf_hook_del P_hdel;
static pf_version P_ver; static pf_strerror P_serr;
static pf_ctl P_ctl;
static pf_ctx_alloc P_ctxalloc; static pf_ctx_save P_ctxsave;
static pf_ctx_restore P_ctxrestore; static pf_ctx_free P_ctxfree;

int ucs_load(const char *path) {
	const char *env = getenv("GONIDBG_UNICORN");
	void *h = NULL;
	if (path && path[0]) h = dlload(path);
	if (!h && env && env[0]) h = dlload(env);
#if defined(_WIN32)
	if (!h) h = dlload("unicorn.dll");
	if (!h) h = dlload("C:/ucvendor/unicorn.dll");
#else
	if (!h) h = dlload("libunicorn.so.2");
	if (!h) h = dlload("libunicorn.so");
#endif
	if (!h) return 1;
	P_open=(pf_open)dlfn(h,"uc_open");        P_close=(pf_close)dlfn(h,"uc_close");
	P_rr=(pf_reg_read)dlfn(h,"uc_reg_read");  P_rw=(pf_reg_write)dlfn(h,"uc_reg_write");
	P_map=(pf_mem_map)dlfn(h,"uc_mem_map");   P_unmap=(pf_mem_unmap)dlfn(h,"uc_mem_unmap");
	P_prot=(pf_mem_protect)dlfn(h,"uc_mem_protect");
	P_mw=(pf_mem_write)dlfn(h,"uc_mem_write"); P_mr=(pf_mem_read)dlfn(h,"uc_mem_read");
	P_start=(pf_emu_start)dlfn(h,"uc_emu_start"); P_stop=(pf_emu_stop)dlfn(h,"uc_emu_stop");
	P_hadd=(pf_hook_add)dlfn(h,"uc_hook_add"); P_hdel=(pf_hook_del)dlfn(h,"uc_hook_del");
	P_ver=(pf_version)dlfn(h,"uc_version");    P_serr=(pf_strerror)dlfn(h,"uc_strerror");
	P_ctl=(pf_ctl)dlfn(h,"uc_ctl"); // optional (FlushCache); absent only on very old builds
	// optional (cooperative scheduler context save/restore); absent only on very old builds
	P_ctxalloc=(pf_ctx_alloc)dlfn(h,"uc_context_alloc");
	P_ctxsave=(pf_ctx_save)dlfn(h,"uc_context_save");
	P_ctxrestore=(pf_ctx_restore)dlfn(h,"uc_context_restore");
	P_ctxfree=(pf_ctx_free)dlfn(h,"uc_context_free");
	if (!P_open||!P_close||!P_rr||!P_rw||!P_map||!P_unmap||!P_prot||
	    !P_mw||!P_mr||!P_start||!P_stop||!P_hadd||!P_hdel) return 2;
	return 0;
}

unsigned int ucs_version(unsigned int *M, unsigned int *m){ return P_ver?P_ver(M,m):0; }
const char  *ucs_strerror(uc_err e){ return P_serr?P_serr(e):"?"; }

// ---- hook trampolines: unicorn -> Go ---------------------------------------
extern void goCodeHook(uint64_t cbid, uint64_t addr, uint32_t size);
extern void goIntrHook(uint64_t cbid, uint32_t intno);
extern int  goMemHook(uint64_t cbid, int type, uint64_t addr, int size, int64_t value);

typedef struct ucs_cb {
	ucs_engine    *e;
	uint64_t       cbid;
	uc_hook        hh;
	int            after_count;
	struct ucs_cb *next;
} ucs_cb;
static void intr_tramp(uc_engine *uc, uint32_t intno, void *user){
	(void)uc; goIntrHook((uint64_t)(uintptr_t)user, intno);
}
static bool mem_tramp(uc_engine *uc, uc_mem_type type, uint64_t addr, int size, int64_t value, void *user){
	(void)uc; return goMemHook((uint64_t)(uintptr_t)user, (int)type, addr, size, value) != 0;
}
// valid-memory-read hook: uc_cb_hookmem_t (void return); reuses goMemHook (return ignored).
static void mem_read_tramp(uc_engine *uc, uc_mem_type type, uint64_t addr, int size, int64_t value, void *user){
	(void)uc; (void)goMemHook((uint64_t)(uintptr_t)user, (int)type, addr, size, value);
}

// ---- command model ---------------------------------------------------------
enum {
	OP_REGREAD=1, OP_REGWRITE, OP_MAP, OP_UNMAP, OP_PROTECT, OP_WRITE, OP_READ,
	OP_START, OP_STOP, OP_HOOKCODE, OP_HOOKINTR, OP_HOOKMEM, OP_HOOKDEL, OP_FLUSH,
	OP_CTXALLOC, OP_CTXSAVE, OP_CTXRESTORE, OP_CTXFREE, OP_READGP, OP_QUIT, OP_HOOKMEMRD, OP_HOOKMEMWR,
	OP_READVEC, OP_FASTCALL
};

static const int VEC_REG_IDS[32] = {
	UC_ARM64_REG_Q0,  UC_ARM64_REG_Q1,  UC_ARM64_REG_Q2,  UC_ARM64_REG_Q3,
	UC_ARM64_REG_Q4,  UC_ARM64_REG_Q5,  UC_ARM64_REG_Q6,  UC_ARM64_REG_Q7,
	UC_ARM64_REG_Q8,  UC_ARM64_REG_Q9,  UC_ARM64_REG_Q10, UC_ARM64_REG_Q11,
	UC_ARM64_REG_Q12, UC_ARM64_REG_Q13, UC_ARM64_REG_Q14, UC_ARM64_REG_Q15,
	UC_ARM64_REG_Q16, UC_ARM64_REG_Q17, UC_ARM64_REG_Q18, UC_ARM64_REG_Q19,
	UC_ARM64_REG_Q20, UC_ARM64_REG_Q21, UC_ARM64_REG_Q22, UC_ARM64_REG_Q23,
	UC_ARM64_REG_Q24, UC_ARM64_REG_Q25, UC_ARM64_REG_Q26, UC_ARM64_REG_Q27,
	UC_ARM64_REG_Q28, UC_ARM64_REG_Q29, UC_ARM64_REG_Q30, UC_ARM64_REG_Q31,
};

// GP register ids read by OP_READGP, in trace order: x0..x30, sp, pc, nzcv.
static const int GP_REG_IDS[34] = {
	UC_ARM64_REG_X0,  UC_ARM64_REG_X1,  UC_ARM64_REG_X2,  UC_ARM64_REG_X3,
	UC_ARM64_REG_X4,  UC_ARM64_REG_X5,  UC_ARM64_REG_X6,  UC_ARM64_REG_X7,
	UC_ARM64_REG_X8,  UC_ARM64_REG_X9,  UC_ARM64_REG_X10, UC_ARM64_REG_X11,
	UC_ARM64_REG_X12, UC_ARM64_REG_X13, UC_ARM64_REG_X14, UC_ARM64_REG_X15,
	UC_ARM64_REG_X16, UC_ARM64_REG_X17, UC_ARM64_REG_X18, UC_ARM64_REG_X19,
	UC_ARM64_REG_X20, UC_ARM64_REG_X21, UC_ARM64_REG_X22, UC_ARM64_REG_X23,
	UC_ARM64_REG_X24, UC_ARM64_REG_X25, UC_ARM64_REG_X26, UC_ARM64_REG_X27,
	UC_ARM64_REG_X28, UC_ARM64_REG_X29, UC_ARM64_REG_X30,
	UC_ARM64_REG_SP,  UC_ARM64_REG_PC,  UC_ARM64_REG_NZCV,
};

typedef struct {
	int op;
	uint64_t a0, a1, a2, a3;
	const void *cptr;
	void *ptr;
	uint64_t cbid;
	uc_err ret;
	uint64_t rval; // reg value / hook handle
} ucs_cmd;

struct ucs_engine {
	uc_engine *uc;
	uc_err open_err;
	// Persistent instruction-budget hook for StartCount (count > 0).
	// Passing count > 0 directly to uc_emu_start causes libunicorn to add and
	// delete an internal UC_HOOK_CODE and call tb_flush() on every call —
	// ~90 ms per call on Unicorn 2.0.1's 2 GiB TCG buffer. Keeping one dormant
	// hook registered after the first counted run avoids every subsequent flush.
	uc_hook count_hook;
	size_t  count_cur;
	size_t  count_limit;
	int     count_stop;
	int     in_run;
	ucs_cb *cbs;
#if defined(_WIN32)
	HANDLE thread; DWORD tid;
	HANDLE ready, done, inited;
	CRITICAL_SECTION lock;
	ucs_cmd *cur;
#endif
};

static void count_tramp(uc_engine *uc, uint64_t addr, uint32_t size, void *user){
	(void)addr; (void)size;
	ucs_engine *e = (ucs_engine *)user;
	if (!e->count_limit) return;
	e->count_cur++;
	if (e->count_cur > e->count_limit) {
		e->count_stop = 1;
		P_stop(uc);
	}
}

static void code_tramp(uc_engine *uc, uint64_t addr, uint32_t size, void *user){
	ucs_cb *cb = (ucs_cb *)user;
	ucs_engine *e = cb->e;
	if (e->count_limit) {
		if (cb->after_count) {
			if (e->count_stop) return;
		} else if (e->count_stop || e->count_cur >= e->count_limit) {
			e->count_stop = 1;
			P_stop(uc);
			return;
		}
	}
	goCodeHook(cb->cbid, addr, size);
}

static void free_cbs(ucs_engine *e){
	ucs_cb *p = e->cbs;
	e->cbs = NULL;
	while (p) {
		ucs_cb *n = p->next;
		free(p);
		p = n;
	}
}

// Execute one command on the engine (runs on the engine thread, or directly on
// Linux / when already on the engine thread).
static void ucs_dispatch(ucs_engine *e, ucs_cmd *c){
	uc_engine *uc = e->uc;
	uc_hook hh;
	switch (c->op) {
	case OP_REGREAD:  c->ret = P_rr(uc, (int)c->a0, &c->rval); break;
	case OP_REGWRITE: { uint64_t v=c->a1; c->ret = P_rw(uc, (int)c->a0, &v); break; }
	case OP_MAP:      c->ret = P_map(uc, c->a0, (size_t)c->a1, (uint32_t)c->a2); break;
	case OP_UNMAP:    c->ret = P_unmap(uc, c->a0, (size_t)c->a1); break;
	case OP_PROTECT:  c->ret = P_prot(uc, c->a0, (size_t)c->a1, (uint32_t)c->a2); break;
	case OP_WRITE:
		c->ret = P_mw(uc, c->a0, c->cptr, (size_t)c->a1);
		if (c->ret == UC_ERR_OK && P_ctl && c->a1 > 0 && !e->in_run) {
			P_ctl(uc, UC_CTL_WRITE(UC_CTL_TB_REMOVE_CACHE, 2), (uint64_t)c->a0, (uint64_t)(c->a0 + c->a1));
		}
		break;
	case OP_READ:     c->ret = P_mr(uc, c->a0, c->ptr, (size_t)c->a1); break;
	case OP_START: {
		size_t cnt = (size_t)c->a3;
		size_t prev_cur = e->count_cur, prev_lim = e->count_limit;
		int prev_stop = e->count_stop;
		if (cnt > 0) {
			if (!e->count_hook) {
				uc_err he = P_hadd(uc, &e->count_hook, UC_HOOK_CODE, (void*)count_tramp, e, (uint64_t)1, (uint64_t)0);
				if (he != UC_ERR_OK) { c->ret = he; break; }
			}
			e->count_cur = 0;
			e->count_limit = cnt;
			e->count_stop = 0;
		} else {
			e->count_limit = 0;
			e->count_stop = 0;
		}
		e->in_run++;
		c->ret = P_start(uc, c->a0, c->a1, c->a2, 0);
		e->in_run--;
		e->count_cur = prev_cur;
		e->count_limit = prev_lim;
		e->count_stop = prev_stop;
		break;
	}
	case OP_STOP:     c->ret = P_stop(uc); break;
	case OP_HOOKCODE: {
		ucs_cb *cb = (ucs_cb*)malloc(sizeof(*cb));
		if (!cb) { c->ret = UC_ERR_NOMEM; break; }
		cb->e = e;
		cb->cbid = c->cbid;
		cb->after_count = (e->count_hook != 0);
		c->ret = P_hadd(uc, &hh, UC_HOOK_CODE, (void*)code_tramp, cb, c->a0, c->a1);
		if (c->ret != UC_ERR_OK) { free(cb); break; }
		cb->hh = hh;
		cb->next = e->cbs;
		e->cbs = cb;
		c->rval = (uint64_t)hh;
		break;
	}
	case OP_HOOKINTR: c->ret = P_hadd(uc,&hh,UC_HOOK_INTR,(void*)intr_tramp,(void*)(uintptr_t)c->cbid,(uint64_t)1,(uint64_t)0); c->rval=(uint64_t)hh; break;
	case OP_HOOKMEM:  c->ret = P_hadd(uc,&hh,UC_HOOK_MEM_UNMAPPED|UC_HOOK_MEM_PROT,(void*)mem_tramp,(void*)(uintptr_t)c->cbid,(uint64_t)1,(uint64_t)0); c->rval=(uint64_t)hh; break;
	case OP_HOOKMEMRD: c->ret = P_hadd(uc,&hh,UC_HOOK_MEM_READ,(void*)mem_read_tramp,(void*)(uintptr_t)c->cbid,c->a0,c->a1); c->rval=(uint64_t)hh; break;
	case OP_HOOKMEMWR: c->ret = P_hadd(uc,&hh,UC_HOOK_MEM_WRITE,(void*)mem_read_tramp,(void*)(uintptr_t)c->cbid,c->a0,c->a1); c->rval=(uint64_t)hh; break;
	case OP_HOOKDEL: {
		uc_hook target = (uc_hook)c->a0;
		c->ret = P_hdel(uc, target);
		ucs_cb **pp = &e->cbs;
		while (*pp) {
			if ((*pp)->hh == target) {
				ucs_cb *dead = *pp;
				*pp = dead->next;
				free(dead);
				break;
			}
			pp = &(*pp)->next;
		}
		break;
	}
	case OP_FLUSH:    c->ret = P_ctl ? P_ctl(uc, UC_CTL_WRITE(UC_CTL_TB_FLUSH, 0)) : UC_ERR_OK; break;
	case OP_CTXALLOC: {
		uc_context *ctx = NULL;
		c->ret = P_ctxalloc ? P_ctxalloc(uc, &ctx) : UC_ERR_HANDLE;
		c->rval = (uint64_t)(uintptr_t)ctx;
		break;
	}
	case OP_CTXSAVE:    c->ret = P_ctxsave ? P_ctxsave(uc, (uc_context*)(uintptr_t)c->a0) : UC_ERR_HANDLE; break;
	case OP_CTXRESTORE: c->ret = P_ctxrestore ? P_ctxrestore(uc, (uc_context*)(uintptr_t)c->a0) : UC_ERR_HANDLE; break;
	case OP_CTXFREE:    c->ret = P_ctxfree ? P_ctxfree((uc_context*)(uintptr_t)c->a0) : UC_ERR_OK; break;
	case OP_READGP: {
		uint64_t *out = (uint64_t*)c->ptr;
		uc_err rr = UC_ERR_OK;
		for (int i = 0; i < 34; i++) {
			uc_err e1 = P_rr(uc, GP_REG_IDS[i], &out[i]);
			if (e1 != UC_ERR_OK) rr = e1;
		}
		c->ret = rr;
		break;
	}
	case OP_READVEC: {
		uint64_t *out = (uint64_t*)c->ptr;
		uc_err rr = UC_ERR_OK;
		for (int i = 0; i < 32; i++) {
			uc_err e1 = P_rr(uc, VEC_REG_IDS[i], &out[i * 2]);
			if (e1 != UC_ERR_OK) rr = e1;
		}
		c->ret = rr;
		break;
	}
	case OP_FASTCALL: {
		const uint64_t *args = (const uint64_t*)c->cptr;
		int nargs = (int)c->a2;
		if (nargs > 8) nargs = 8;
		uc_err rr = UC_ERR_OK;
		for (int i = 0; i < nargs; i++) {
			uint64_t v = args[i];
			rr = P_rw(uc, GP_REG_IDS[i], &v);
			if (rr != UC_ERR_OK) { c->ret = rr; break; }
		}
		if (rr == UC_ERR_OK) {
			uint64_t lr = c->a1;
			rr = P_rw(uc, UC_ARM64_REG_X30, &lr);
		}
		if (rr == UC_ERR_OK) {
			e->in_run++;
			rr = P_start(uc, c->a0, c->a1, 0, 0);
			e->in_run--;
		}
		uint64_t x0 = 0, pc = 0;
		P_rr(uc, UC_ARM64_REG_X0, &x0);
		P_rr(uc, UC_ARM64_REG_PC, &pc);
		c->rval = x0;
		c->a3 = pc;
		c->ret = rr;
		break;
	}
	default:          c->ret = UC_ERR_ARG; break;
	}
}

#if defined(_WIN32)
static DWORD WINAPI engine_loop(LPVOID arg){
	ucs_engine *e = (ucs_engine*)arg;
	e->open_err = P_open(UC_ARCH_ARM64, UC_MODE_ARM, &e->uc);
	SetEvent(e->inited);
	if (e->open_err != UC_ERR_OK) return 0;
	for (;;) {
		WaitForSingleObject(e->ready, INFINITE);
		ucs_cmd *c = e->cur;
		if (c->op == OP_QUIT) { SetEvent(e->done); break; }
		ucs_dispatch(e, c);
		SetEvent(e->done);
	}
	if (e->uc) P_close(e->uc);
	return 0;
}

// Marshal a command to the engine thread (or run it inline if we're already on
// it — e.g. inside a hook callback during uc_emu_start, which must not re-enter
// the queue or it would deadlock).
static void ucs_run(ucs_engine *e, ucs_cmd *c){
	if (GetCurrentThreadId() == e->tid) { ucs_dispatch(e, c); return; }
	EnterCriticalSection(&e->lock);
	e->cur = c;
	SetEvent(e->ready);
	WaitForSingleObject(e->done, INFINITE);
	LeaveCriticalSection(&e->lock);
}

ucs_engine *ucs_new(uc_err *err){
	ucs_engine *e = (ucs_engine*)calloc(1, sizeof(*e));
	if (!e) { if (err) *err = UC_ERR_NOMEM; return NULL; }
	InitializeCriticalSection(&e->lock);
	e->ready  = CreateEvent(NULL, FALSE, FALSE, NULL);
	e->done   = CreateEvent(NULL, FALSE, FALSE, NULL);
	e->inited = CreateEvent(NULL, FALSE, FALSE, NULL);
	e->thread = CreateThread(NULL, 0, engine_loop, e, 0, &e->tid);
	WaitForSingleObject(e->inited, INFINITE);
	if (err) *err = e->open_err;
	if (e->open_err != UC_ERR_OK) { ucs_free(e); return NULL; }
	return e;
}

void ucs_free(ucs_engine *e){
	if (!e) return;
	if (e->thread) {
		ucs_cmd q; memset(&q,0,sizeof(q)); q.op = OP_QUIT;
		ucs_run(e, &q);
		WaitForSingleObject(e->thread, INFINITE);
		CloseHandle(e->thread);
	}
	if (e->ready) CloseHandle(e->ready);
	if (e->done) CloseHandle(e->done);
	if (e->inited) CloseHandle(e->inited);
	DeleteCriticalSection(&e->lock);
	free_cbs(e);
	free(e);
}

#else // ---- Linux/POSIX: no pump; Go forwards SIGSEGV to unicorn ------------

static void ucs_run(ucs_engine *e, ucs_cmd *c){ ucs_dispatch(e, c); }

ucs_engine *ucs_new(uc_err *err){
	ucs_engine *e = (ucs_engine*)calloc(1, sizeof(*e));
	if (!e) { if (err) *err = UC_ERR_NOMEM; return NULL; }
	e->open_err = P_open(UC_ARCH_ARM64, UC_MODE_ARM, &e->uc);
	if (err) *err = e->open_err;
	if (e->open_err != UC_ERR_OK) { free(e); return NULL; }
	return e;
}

void ucs_free(ucs_engine *e){
	if (!e) return;
	if (e->uc) P_close(e->uc);
	free_cbs(e);
	free(e);
}
#endif

// ---- public per-op API (builds a command + runs it) ------------------------
uc_err ucs_reg_read(ucs_engine *e, int reg, uint64_t *val){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_REGREAD; c.a0=(uint64_t)reg;
	ucs_run(e,&c); if (val) *val = c.rval; return c.ret;
}
uc_err ucs_reg_write(ucs_engine *e, int reg, uint64_t val){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_REGWRITE; c.a0=(uint64_t)reg; c.a1=val;
	ucs_run(e,&c); return c.ret;
}
uc_err ucs_mem_map(ucs_engine *e, uint64_t a, size_t n, uint32_t p){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_MAP; c.a0=a; c.a1=n; c.a2=p;
	ucs_run(e,&c); return c.ret;
}
uc_err ucs_mem_unmap(ucs_engine *e, uint64_t a, size_t n){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_UNMAP; c.a0=a; c.a1=n;
	ucs_run(e,&c); return c.ret;
}
uc_err ucs_mem_protect(ucs_engine *e, uint64_t a, size_t n, uint32_t p){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_PROTECT; c.a0=a; c.a1=n; c.a2=p;
	ucs_run(e,&c); return c.ret;
}
uc_err ucs_mem_write(ucs_engine *e, uint64_t a, const void *p, size_t n){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_WRITE; c.a0=a; c.cptr=p; c.a1=n;
	ucs_run(e,&c); return c.ret;
}
uc_err ucs_mem_read(ucs_engine *e, uint64_t a, void *p, size_t n){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_READ; c.a0=a; c.ptr=p; c.a1=n;
	ucs_run(e,&c); return c.ret;
}
uc_err ucs_emu_start(ucs_engine *e, uint64_t b, uint64_t u, uint64_t t, size_t cnt){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_START; c.a0=b; c.a1=u; c.a2=t; c.a3=cnt;
	ucs_run(e,&c); return c.ret;
}
uc_err ucs_emu_stop(ucs_engine *e){
#if defined(_WIN32)
	// A stop from another thread (a timeout or cancellation watchdog) must not
	// go through the command pump: the pump is busy with the very uc_emu_start
	// it is meant to interrupt, so the request would wait behind it until the
	// guest finished on its own. uc_emu_stop only raises the exit request and
	// is what unicorn's own timeout thread calls, so call it directly.
	if (GetCurrentThreadId() != e->tid) return P_stop(e->uc);
#endif
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_STOP;
	ucs_run(e,&c); return c.ret;
}
uc_err ucs_flush_tb(ucs_engine *e){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_FLUSH;
	ucs_run(e,&c); return c.ret;
}
void *ucs_context_alloc(ucs_engine *e, uc_err *err){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_CTXALLOC;
	ucs_run(e,&c); if (err) *err = c.ret; return (void*)(uintptr_t)c.rval;
}
uc_err ucs_context_save(ucs_engine *e, void *ctx){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_CTXSAVE; c.a0=(uint64_t)(uintptr_t)ctx;
	ucs_run(e,&c); return c.ret;
}
uc_err ucs_context_restore(ucs_engine *e, void *ctx){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_CTXRESTORE; c.a0=(uint64_t)(uintptr_t)ctx;
	ucs_run(e,&c); return c.ret;
}
void ucs_context_free(ucs_engine *e, void *ctx){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_CTXFREE; c.a0=(uint64_t)(uintptr_t)ctx;
	ucs_run(e,&c);
}
uc_err ucs_read_gpregs(ucs_engine *e, uint64_t *out){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_READGP; c.ptr=out;
	ucs_run(e,&c); return c.ret;
}
uc_err ucs_read_vecregs(ucs_engine *e, uint64_t *out){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_READVEC; c.ptr=out;
	ucs_run(e,&c); return c.ret;
}
uc_err ucs_fast_call(ucs_engine *e, uint64_t b, uint64_t u, const uint64_t *args, int nargs, uint64_t *x0Out, uint64_t *pcOut){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_FASTCALL; c.a0=b; c.a1=u; c.a2=(uint64_t)nargs; c.cptr=args;
	ucs_run(e,&c);
	if (x0Out) *x0Out = c.rval;
	if (pcOut) *pcOut = c.a3;
	return c.ret;
}
uc_err ucs_hook_code(ucs_engine *e, uint64_t *out, uint64_t b, uint64_t en, uint64_t cbid){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_HOOKCODE; c.a0=b; c.a1=en; c.cbid=cbid;
	ucs_run(e,&c); if (out) *out=c.rval; return c.ret;
}
uc_err ucs_hook_intr(ucs_engine *e, uint64_t *out, uint64_t cbid){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_HOOKINTR; c.cbid=cbid;
	ucs_run(e,&c); if (out) *out=c.rval; return c.ret;
}
uc_err ucs_hook_mem_invalid(ucs_engine *e, uint64_t *out, uint64_t cbid){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_HOOKMEM; c.cbid=cbid;
	ucs_run(e,&c); if (out) *out=c.rval; return c.ret;
}
uc_err ucs_hook_mem_read(ucs_engine *e, uint64_t *out, uint64_t b, uint64_t en, uint64_t cbid){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_HOOKMEMRD; c.a0=b; c.a1=en; c.cbid=cbid;
	ucs_run(e,&c); if (out) *out=c.rval; return c.ret;
}
uc_err ucs_hook_mem_write(ucs_engine *e, uint64_t *out, uint64_t b, uint64_t en, uint64_t cbid){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_HOOKMEMWR; c.a0=b; c.a1=en; c.cbid=cbid;
	ucs_run(e,&c); if (out) *out=c.rval; return c.ret;
}
uc_err ucs_hook_del(ucs_engine *e, uint64_t hook){
	ucs_cmd c; memset(&c,0,sizeof(c)); c.op=OP_HOOKDEL; c.a0=hook;
	ucs_run(e,&c); return c.ret;
}
