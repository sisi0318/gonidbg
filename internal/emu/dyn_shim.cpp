//go:build dynarmic

// C++ implementation of the dyn_shim C ABI: a Dynarmic::A64::Jit backed by a
// lazy-materialized direct page table, unmapped-access fault enforcement,
// single-call FastCall, and O(materialized-writable) C++ memory snapshots.
#include "dyn_shim.h"

#include "dynarmic/interface/A64/a64.h"
#include "dynarmic/interface/A64/config.h"
#include "dynarmic/interface/exclusive_monitor.h"
#include "dynarmic/interface/halt_reason.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace Dynarmic;

extern "C" void goDynIntrHook(uint64_t cbid, uint32_t swi);
extern "C" int  goDynMemHook(uint64_t cbid, int type, uint64_t addr, int size, int64_t value);

namespace {

constexpr uint64_t PAGE = 0x1000;
constexpr unsigned PT_BITS = 32;
constexpr size_t   PT_PAGES = size_t(1) << (PT_BITS - 12); // 1,048,576 pages (4 GiB)

// The most guest instructions one Jit::Run may execute. Translated code that
// loops without leaving the code cache never looks at the halt flag, only at its
// remaining cycles, so this bounds how late a stop from another thread can be.
constexpr uint64_t RUN_CHUNK = 1ull << 24;
// The most instructions one call may execute before it is reported as failed.
constexpr uint64_t RUN_BUDGET = 1ull << 32;

constexpr uint8_t PROT_READ   = 1;
constexpr uint8_t PROT_WRITE  = 2;
constexpr uint8_t PROT_EXEC   = 4;
constexpr uint8_t FLAG_MAPPED = 0x80;

// Unicorn-compatible memory fault codes passed to HookMemInvalid callbacks.
constexpr int MEM_READ_UNMAPPED  = 19;
constexpr int MEM_WRITE_UNMAPPED = 20;
constexpr int MEM_FETCH_UNMAPPED = 21;

bool is_all_zero(const uint8_t *p, size_t n) {
	for (size_t i = 0; i < n; i++) {
		if (p[i] != 0) return false;
	}
	return true;
}

struct RleSpan {
	uint32_t start;
	uint32_t count;
	uint8_t  st;
};

struct SnapPage {
	uint64_t pg;
	uint8_t  st;
	uint8_t *data; // owned 4 KiB copy
};

struct MemSnap {
	uint64_t id = 0;
	std::vector<RleSpan> rle;
	std::unordered_map<uint64_t, uint8_t> hi_state;
	std::unordered_map<uint64_t, size_t> index; // pg -> idx in pages
	std::vector<SnapPage> pages;

	~MemSnap() {
		for (auto &sp : pages) std::free(sp.data);
	}

	uint8_t state_of(uint32_t pg) const {
		auto it = std::upper_bound(rle.begin(), rle.end(), pg,
			[](uint32_t p, const RleSpan &s) { return p < s.start; });
		if (it == rle.begin()) return 0;
		--it;
		if (pg >= it->start && pg < it->start + it->count) return it->st;
		return 0;
	}
};

std::atomic<uint64_t> g_snap_seq{1};

struct Mem {
	std::unordered_map<uint64_t, uint8_t *> pages; // materialized non-zero / touched pages
	std::vector<void *> ptbl;                      // [va>>12] -> host page ptr for JIT fastmem
	std::vector<uint8_t> pstate;                   // [va>>12] -> FLAG_MAPPED | prot (low 4 GiB)
	std::unordered_map<uint64_t, uint8_t> hi_state;

	uint64_t active_snap_id = 0;
	std::vector<uint8_t> dirty_mark;
	std::vector<uint32_t> dirty_pgs;
	// Read-only pages whose contents may have changed since the first snapshot
	// all the same: written by the host (Replace patches code), or made writable
	// by the guest for a while. Never cleared, because an older snapshot may be
	// restored later; only a handful of pages ever get here.
	std::unordered_set<uint64_t> ro_touched;

	Mem() : ptbl(PT_PAGES, nullptr), pstate(PT_PAGES, 0), dirty_mark(PT_PAGES, 0) {}

	~Mem() {
		for (auto &kv : pages) std::free(kv.second);
	}

	uint8_t get_state(uint64_t pg) const {
		if (pg < PT_PAGES) return pstate[pg];
		auto it = hi_state.find(pg);
		return it != hi_state.end() ? it->second : 0;
	}

	void set_state(uint64_t pg, uint8_t st) {
		if (active_snap_id != 0 && (st & FLAG_MAPPED) && !(st & PROT_WRITE) && (get_state(pg) & PROT_WRITE)) {
			ro_touched.insert(pg);
		}
		if (pg < PT_PAGES) {
			if (pstate[pg] != st) {
				pstate[pg] = st;
				if (active_snap_id != 0 && !dirty_mark[pg]) {
					dirty_mark[pg] = 1;
					dirty_pgs.push_back(static_cast<uint32_t>(pg));
				}
			}
			return;
		}
		if (st == 0) hi_state.erase(pg);
		else hi_state[pg] = st;
	}

	bool mapped(uint64_t va) const {
		return (get_state(va >> 12) & FLAG_MAPPED) != 0;
	}

	uint8_t *find_page(uint64_t pg) const {
		auto it = pages.find(pg);
		return it != pages.end() ? it->second : nullptr;
	}

	uint8_t *materialize(uint64_t pg) {
		auto it = pages.find(pg);
		if (it != pages.end()) return it->second;
		uint8_t *buf = static_cast<uint8_t *>(std::calloc(1, PAGE));
		if (!buf) return nullptr;
		pages[pg] = buf;
		if (pg < ptbl.size()) ptbl[pg] = buf;
		return buf;
	}

	void map(uint64_t addr, uint64_t size, uint32_t prot) {
		if (size == 0) return;
		uint64_t a = addr & ~(PAGE - 1);
		uint64_t end = (addr + size + PAGE - 1) & ~(PAGE - 1);
		uint8_t st = FLAG_MAPPED | static_cast<uint8_t>(prot & 7);
		for (uint64_t p = a; p < end; p += PAGE) {
			set_state(p >> 12, st);
		}
	}

	void protect(uint64_t addr, uint64_t size, uint32_t prot) {
		if (size == 0) return;
		uint64_t a = addr & ~(PAGE - 1);
		uint64_t end = (addr + size + PAGE - 1) & ~(PAGE - 1);
		uint8_t pbits = static_cast<uint8_t>(prot & 7);
		for (uint64_t p = a; p < end; p += PAGE) {
			uint64_t pg = p >> 12;
			if (get_state(pg) & FLAG_MAPPED) {
				set_state(pg, FLAG_MAPPED | pbits);
			}
		}
	}

	void unmap(uint64_t addr, uint64_t size) {
		if (size == 0) return;
		uint64_t a = addr & ~(PAGE - 1);
		uint64_t end = (addr + size + PAGE - 1) & ~(PAGE - 1);
		for (uint64_t p = a; p < end; p += PAGE) {
			uint64_t pg = p >> 12;
			set_state(pg, 0);
			if (pg < ptbl.size()) ptbl[pg] = nullptr;
			auto it = pages.find(pg);
			if (it != pages.end()) {
				std::free(it->second);
				pages.erase(it);
			}
		}
	}

	bool host_read(uint64_t addr, void *dst, uint64_t n) const {
		if (n == 0) return true;
		for (uint64_t v = addr >> 12; v <= (addr + n - 1) >> 12; v++) {
			if ((get_state(v) & FLAG_MAPPED) == 0) return false;
		}
		uint8_t *d = static_cast<uint8_t *>(dst);
		for (uint64_t i = 0; i < n;) {
			uint64_t va = addr + i;
			uint8_t *pg = find_page(va >> 12);
			uint64_t off = va & (PAGE - 1);
			uint64_t chunk = PAGE - off;
			if (chunk > n - i) chunk = n - i;
			if (pg) std::memcpy(d + i, pg + off, chunk);
			else std::memset(d + i, 0, chunk);
			i += chunk;
		}
		return true;
	}

	bool host_write(uint64_t addr, const void *src, uint64_t n) {
		if (n == 0) return true;
		for (uint64_t v = addr >> 12; v <= (addr + n - 1) >> 12; v++) {
			if ((get_state(v) & FLAG_MAPPED) == 0) return false;
		}
		const uint8_t *s = static_cast<const uint8_t *>(src);
		for (uint64_t i = 0; i < n;) {
			uint64_t va = addr + i;
			uint64_t pgIdx = va >> 12;
			uint64_t off = va & (PAGE - 1);
			uint64_t chunk = PAGE - off;
			if (chunk > n - i) chunk = n - i;
			uint8_t *pg = find_page(pgIdx);
			if (!pg && is_all_zero(s + i, chunk)) {
				i += chunk;
				continue;
			}
			pg = materialize(pgIdx);
			if (!pg) return false;
			if (active_snap_id != 0 && !(get_state(pgIdx) & PROT_WRITE)) ro_touched.insert(pgIdx);
			std::memcpy(pg + off, s + i, chunk);
			i += chunk;
		}
		return true;
	}

	// Fast guest access used after mapping validation succeeds. Materializes
	// touched pages into ptbl so subsequent JIT accesses run directly without
	// entering C++ callbacks.
	void guest_read_checked(uint64_t addr, void *dst, size_t n) {
		uint8_t *d = static_cast<uint8_t *>(dst);
		for (size_t i = 0; i < n;) {
			uint64_t va = addr + i;
			uint64_t off = va & (PAGE - 1);
			size_t chunk = PAGE - off;
			if (chunk > n - i) chunk = n - i;
			uint8_t *pg = materialize(va >> 12);
			if (pg) std::memcpy(d + i, pg + off, chunk);
			else std::memset(d + i, 0, chunk);
			i += chunk;
		}
	}

	void guest_write_checked(uint64_t addr, const void *src, size_t n) {
		const uint8_t *s = static_cast<const uint8_t *>(src);
		for (size_t i = 0; i < n;) {
			uint64_t va = addr + i;
			uint64_t off = va & (PAGE - 1);
			size_t chunk = PAGE - off;
			if (chunk > n - i) chunk = n - i;
			uint8_t *pg = materialize(va >> 12);
			if (pg) std::memcpy(pg + off, s + i, chunk);
			i += chunk;
		}
	}
};

struct Engine;

struct Callbacks final : public A64::UserCallbacks {
	Engine *e = nullptr;

	std::optional<std::uint32_t> MemoryReadCode(A64::VAddr vaddr) override;

	std::uint8_t  MemoryRead8(A64::VAddr v) override;
	std::uint16_t MemoryRead16(A64::VAddr v) override;
	std::uint32_t MemoryRead32(A64::VAddr v) override;
	std::uint64_t MemoryRead64(A64::VAddr v) override;
	A64::Vector   MemoryRead128(A64::VAddr v) override;

	void MemoryWrite8(A64::VAddr v, std::uint8_t value) override;
	void MemoryWrite16(A64::VAddr v, std::uint16_t value) override;
	void MemoryWrite32(A64::VAddr v, std::uint32_t value) override;
	void MemoryWrite64(A64::VAddr v, std::uint64_t value) override;
	void MemoryWrite128(A64::VAddr v, A64::Vector value) override;

	bool MemoryWriteExclusive8(A64::VAddr v, std::uint8_t value, std::uint8_t) override { MemoryWrite8(v, value); return true; }
	bool MemoryWriteExclusive16(A64::VAddr v, std::uint16_t value, std::uint16_t) override { MemoryWrite16(v, value); return true; }
	bool MemoryWriteExclusive32(A64::VAddr v, std::uint32_t value, std::uint32_t) override { MemoryWrite32(v, value); return true; }
	bool MemoryWriteExclusive64(A64::VAddr v, std::uint64_t value, std::uint64_t) override { MemoryWrite64(v, value); return true; }
	bool MemoryWriteExclusive128(A64::VAddr v, A64::Vector value, A64::Vector) override { MemoryWrite128(v, value); return true; }

	void InterpreterFallback(A64::VAddr pc, size_t) override;
	void CallSVC(std::uint32_t swi) override;
	void ExceptionRaised(A64::VAddr pc, A64::Exception exception) override;

	void AddTicks(std::uint64_t ticks) override;
	std::uint64_t GetTicksRemaining() override;
	std::uint64_t GetCNTPCT() override { return ticks_total; }

	std::uint64_t ticks_total = 0;
};

// JitRef names the Jit that is current. The watchdog's dyn_emu_stop reads it from
// another thread while a nested run may be switching it, hence the atomic.
class JitRef {
public:
	A64::Jit *get() const { return p.load(std::memory_order_acquire); }
	void set(A64::Jit *j) { p.store(j, std::memory_order_release); }
	A64::Jit *operator->() const { return get(); }
	explicit operator bool() const { return get() != nullptr; }

private:
	std::atomic<A64::Jit *> p{nullptr};
};

struct Engine {
	Mem mem;
	Callbacks cb;
	A64::UserConfig config;
	// jit is the instance register access and the callbacks refer to. A Jit cannot
	// be re-entered: Run() on one that is executing is an ASSERT, i.e. it aborts
	// the host process. Guest code started from inside a callback (a hook calling
	// back into the guest, dlopen running initializers) therefore runs on an
	// instance of its own: jits[n] serves nesting level n, created on first use
	// and kept until the engine is freed. They share memory, callbacks and TPIDR.
	JitRef jit;
	std::vector<A64::Jit *> jits;
	size_t depth = 0; // runs in progress
	ExclusiveMonitor *monitor = nullptr;

	std::uint64_t tpidr_el0 = 0;
	std::uint64_t until = 0;
	bool returned = false;
	std::uint64_t intr_cbid = 0;
	std::uint64_t mem_cbid = 0;
	std::uint64_t budget = 0;
	std::atomic<bool> stop_requested{false};
	bool fault = false;
	bool expired = false; // the last run ended because its budget was used up

	bool validate_guest_range(uint64_t va, size_t size, bool is_write, int64_t val) {
		uint64_t first = va >> 12;
		uint64_t last = (va + size - 1) >> 12;
		for (uint64_t pg = first; pg <= last; pg++) {
			if (mem.get_state(pg) & FLAG_MAPPED) continue;
			uint64_t faultAddr = (pg == first) ? va : (pg << 12);
			int typ = is_write ? MEM_WRITE_UNMAPPED : MEM_READ_UNMAPPED;
			if (mem_cbid != 0 && goDynMemHook(mem_cbid, typ, faultAddr, static_cast<int>(size), val) != 0) {
				if (mem.get_state(pg) & FLAG_MAPPED) continue;
			}
			fault = true;
			jit->HaltExecution();
			return false;
		}
		return true;
	}

	template <typename T>
	T guest_read(uint64_t va) {
		T v{};
		if (!validate_guest_range(va, sizeof(T), false, 0)) return v;
		mem.guest_read_checked(va, &v, sizeof(T));
		return v;
	}

	template <typename T>
	void guest_write(uint64_t va, T v, int64_t hookVal) {
		if (!validate_guest_range(va, sizeof(T), true, hookVal)) return;
		mem.guest_write_checked(va, &v, sizeof(T));
	}
};

std::optional<std::uint32_t> Callbacks::MemoryReadCode(A64::VAddr vaddr) {
	if (vaddr == e->until) return std::nullopt;
	if (!e->mem.mapped(vaddr)) {
		if (e->mem_cbid != 0 && goDynMemHook(e->mem_cbid, MEM_FETCH_UNMAPPED, vaddr, 4, 0) != 0 && e->mem.mapped(vaddr)) {
			// Hook mapped the code page dynamically.
		} else {
			return std::nullopt;
		}
	}
	std::uint32_t insn = 0;
	e->mem.host_read(vaddr, &insn, sizeof(insn));
	return insn;
}

std::uint8_t  Callbacks::MemoryRead8(A64::VAddr v)  { return e->guest_read<std::uint8_t>(v); }
std::uint16_t Callbacks::MemoryRead16(A64::VAddr v) { return e->guest_read<std::uint16_t>(v); }
std::uint32_t Callbacks::MemoryRead32(A64::VAddr v) { return e->guest_read<std::uint32_t>(v); }
std::uint64_t Callbacks::MemoryRead64(A64::VAddr v) { return e->guest_read<std::uint64_t>(v); }
A64::Vector   Callbacks::MemoryRead128(A64::VAddr v) {
	A64::Vector r{0, 0};
	if (!e->validate_guest_range(v, 16, false, 0)) return r;
	e->mem.guest_read_checked(v, r.data(), 16);
	return r;
}

void Callbacks::MemoryWrite8(A64::VAddr v, std::uint8_t value)   { e->guest_write<std::uint8_t>(v, value, value); }
void Callbacks::MemoryWrite16(A64::VAddr v, std::uint16_t value) { e->guest_write<std::uint16_t>(v, value, value); }
void Callbacks::MemoryWrite32(A64::VAddr v, std::uint32_t value) { e->guest_write<std::uint32_t>(v, value, value); }
void Callbacks::MemoryWrite64(A64::VAddr v, std::uint64_t value) { e->guest_write<std::uint64_t>(v, value, static_cast<int64_t>(value)); }
void Callbacks::MemoryWrite128(A64::VAddr v, A64::Vector value) {
	if (!e->validate_guest_range(v, 16, true, static_cast<int64_t>(value[0]))) return;
	e->mem.guest_write_checked(v, value.data(), 16);
}

void Callbacks::InterpreterFallback(A64::VAddr, size_t) {
	e->fault = true;
	e->jit->HaltExecution();
}

void Callbacks::CallSVC(std::uint32_t swi) {
	goDynIntrHook(e->intr_cbid, swi);
}

void Callbacks::ExceptionRaised(A64::VAddr pc, A64::Exception exception) {
	switch (exception) {
	case A64::Exception::NoExecuteFault:
		if (pc != e->until) e->fault = true;
		else e->returned = true;
		e->jit->HaltExecution();
		return;
	case A64::Exception::Yield:
	case A64::Exception::WaitForInterrupt:
	case A64::Exception::WaitForEvent:
	case A64::Exception::SendEvent:
	case A64::Exception::SendEventLocal:
		return; // architectural HINTs: benign no-ops in single-core user mode
	default:
		// Breakpoint (BRK), UnallocatedEncoding (UDF), MisalignedPC, etc.
		e->fault = true;
		e->jit->HaltExecution();
		return;
	}
}

void Callbacks::AddTicks(std::uint64_t ticks) {
	ticks_total += ticks;
	if (ticks >= e->budget) e->budget = 0;
	else e->budget -= ticks;
}

std::uint64_t Callbacks::GetTicksRemaining() {
	return std::min(e->budget, RUN_CHUNK);
}

A64::Jit *make_jit(Engine *e) {
	e->cb.e = e;
	e->monitor = new ExclusiveMonitor(1);
	e->config = A64::UserConfig{};
	e->config.callbacks = &e->cb;
	e->config.tpidr_el0 = &e->tpidr_el0;
	e->config.global_monitor = e->monitor;
	e->config.page_table = e->mem.ptbl.data();
	e->config.page_table_address_space_bits = PT_BITS;
	e->config.silently_mirror_page_table = false;
	e->config.absolute_offset_page_table = false;
	e->config.detect_misaligned_access_via_page_table = 8 | 16 | 32 | 64 | 128;
	e->config.only_detect_misalignment_via_page_table_on_page_boundary = true;
	return new A64::Jit(e->config);
}

// copy_cpu copies the architectural register state from one Jit to another.
// (TPIDR_EL0 lives in the Engine and is shared.)
void copy_cpu(const A64::Jit *from, A64::Jit *to) {
	to->SetRegisters(from->GetRegisters());
	to->SetVectors(from->GetVectors());
	to->SetSP(from->GetSP());
	to->SetPC(from->GetPC());
	to->SetPstate(from->GetPstate());
	to->SetFpcr(from->GetFpcr());
	to->SetFpsr(from->GetFpsr());
}

// clear_code drops the translated code of every Jit; they all cache the same
// guest memory. For one that is executing this takes effect at its next exit.
void clear_code(Engine *e) {
	for (A64::Jit *j : e->jits) j->ClearCache();
}

} // namespace

extern "C" {

dyn_engine *dyn_new(void) {
	Engine *e = new (std::nothrow) Engine();
	if (!e) return nullptr;
	e->jits.push_back(make_jit(e));
	e->jit.set(e->jits[0]);
	return reinterpret_cast<dyn_engine *>(e);
}

void dyn_free(dyn_engine *h) {
	Engine *e = reinterpret_cast<Engine *>(h);
	if (!e) return;
	for (A64::Jit *j : e->jits) delete j;
	delete e->monitor;
	delete e;
}

const char *dyn_strerror(int code) {
	switch (code) {
	case DYN_OK:        return "ok";
	case DYN_ERR_REG:   return "bad register id";
	case DYN_ERR_NOMEM: return "out of memory";
	case DYN_ERR_RUN:   return "execution faulted or exhausted instruction budget";
	case DYN_ERR_MEM:   return "unmapped memory access";
	default:            return "error";
	}
}

int dyn_reg_read(dyn_engine *h, int regid, uint64_t *val) {
	Engine *e = reinterpret_cast<Engine *>(h);
	if (regid >= 0 && regid <= 30) { *val = e->jit->GetRegister((size_t)regid); return DYN_OK; }
	if (regid >= DYN_REG_D0 && regid < DYN_REG_D0 + 8) {
		*val = e->jit->GetVector((size_t)(regid - DYN_REG_D0))[0];
		return DYN_OK;
	}
	switch (regid) {
	case DYN_REG_SP:        *val = e->jit->GetSP(); return DYN_OK;
	case DYN_REG_PC:        *val = e->jit->GetPC(); return DYN_OK;
	case DYN_REG_NZCV:      *val = e->jit->GetPstate() & 0xF0000000u; return DYN_OK;
	case DYN_REG_TPIDR_EL0: *val = e->tpidr_el0; return DYN_OK;
	}
	return DYN_ERR_REG;
}

int dyn_read_gpregs(dyn_engine *h, uint64_t *out) {
	Engine *e = reinterpret_cast<Engine *>(h);
	if (!e || !out) return DYN_ERR;
	auto regs = e->jit->GetRegisters();
	for (int i = 0; i < 31; i++) out[i] = regs[i];
	out[31] = e->jit->GetSP();
	out[32] = e->jit->GetPC();
	out[33] = e->jit->GetPstate() & 0xF0000000u;
	return DYN_OK;
}

int dyn_read_vecregs(dyn_engine *h, uint64_t *out) {
	Engine *e = reinterpret_cast<Engine *>(h);
	if (!e || !out) return DYN_ERR;
	auto vecs = e->jit->GetVectors();
	for (size_t i = 0; i < 32; i++) {
		out[i * 2]     = vecs[i][0];
		out[i * 2 + 1] = vecs[i][1];
	}
	return DYN_OK;
}

int dyn_reg_write(dyn_engine *h, int regid, uint64_t val) {
	Engine *e = reinterpret_cast<Engine *>(h);
	if (regid >= 0 && regid <= 30) { e->jit->SetRegister((size_t)regid, val); return DYN_OK; }
	if (regid >= DYN_REG_D0 && regid < DYN_REG_D0 + 8) {
		e->jit->SetVector((size_t)(regid - DYN_REG_D0), A64::Vector{val, 0});
		return DYN_OK;
	}
	switch (regid) {
	case DYN_REG_SP:        e->jit->SetSP(val); return DYN_OK;
	case DYN_REG_PC:        e->jit->SetPC(val); return DYN_OK;
	case DYN_REG_NZCV: {
		std::uint32_t ps = e->jit->GetPstate() & ~0xF0000000u;
		e->jit->SetPstate(ps | (std::uint32_t)(val & 0xF0000000u));
		return DYN_OK;
	}
	case DYN_REG_TPIDR_EL0: e->tpidr_el0 = val; return DYN_OK;
	}
	return DYN_ERR_REG;
}

int dyn_mem_map(dyn_engine *h, uint64_t addr, uint64_t size, uint32_t prot) {
	reinterpret_cast<Engine *>(h)->mem.map(addr, size, prot);
	return DYN_OK;
}
int dyn_mem_unmap(dyn_engine *h, uint64_t addr, uint64_t size) {
	reinterpret_cast<Engine *>(h)->mem.unmap(addr, size);
	return DYN_OK;
}
int dyn_mem_protect(dyn_engine *h, uint64_t addr, uint64_t size, uint32_t prot) {
	reinterpret_cast<Engine *>(h)->mem.protect(addr, size, prot);
	return DYN_OK;
}
int dyn_mem_write(dyn_engine *h, uint64_t addr, const void *p, uint64_t n) {
	if (!reinterpret_cast<Engine *>(h)->mem.host_write(addr, p, n)) return DYN_ERR_MEM;
	return DYN_OK;
}
int dyn_mem_read(dyn_engine *h, uint64_t addr, void *p, uint64_t n) {
	if (!reinterpret_cast<Engine *>(h)->mem.host_read(addr, p, n)) return DYN_ERR_MEM;
	return DYN_OK;
}

// run_jit runs [begin, until) on the current Jit for at most budget instructions.
static int run_jit(Engine *e, uint64_t begin, uint64_t until, uint64_t budget) {
	e->until = until;
	e->stop_requested = false;
	e->fault = false;
	e->returned = false;
	e->budget = budget;
	e->jit->SetPC(begin);
	e->jit->ClearHalt();
	e->depth++;
	for (;;) {
		HaltReason hr = e->jit->Run();
		if (e->stop_requested || e->fault || e->returned || e->budget == 0) break;
		// Two returns are not the end of the run: a chunk was used up (no halt
		// reason), or a callback dropped translated code (dlopen, Replace) and the
		// caches had to be cleared between blocks.
		if (!!hr && !Has(hr, HaltReason::CacheInvalidation)) break;
	}
	e->depth--;
	if (e->returned) {
		e->jit->SetPC(e->until);
	}
	uint64_t pc = e->jit->GetPC();
	e->expired = false;
	if (e->stop_requested) return DYN_OK;
	e->expired = !e->fault && e->budget == 0 && pc != until;
	return e->fault || e->expired ? DYN_ERR_RUN : DYN_OK;
}

static int run_nestable(dyn_engine *h, uint64_t begin, uint64_t until, uint64_t budget) {
	Engine *e = reinterpret_cast<Engine *>(h);
	if (e->depth == 0) return run_jit(e, begin, until, budget);

	// Called from a callback of a run in progress: switch to this level's own Jit
	// (see Engine::jit), carry the registers across, and put the outer run's
	// bookkeeping back afterwards.
	A64::Jit *outer = e->jit.get();
	if (e->jits.size() <= e->depth) {
		e->jits.push_back(new A64::Jit(e->config));
	}
	A64::Jit *inner = e->jits[e->depth];
	const std::uint64_t outer_until = e->until, outer_budget = e->budget;
	const bool outer_fault = e->fault, outer_returned = e->returned;

	copy_cpu(outer, inner);
	e->jit.set(inner);
	int rc = run_jit(e, begin, until, budget);
	copy_cpu(inner, outer);
	e->jit.set(outer);

	e->until = outer_until;
	e->budget = outer_budget;
	e->fault = outer_fault;
	e->returned = outer_returned;
	e->stop_requested = false; // that request was for the nested run
	return rc; // e->expired is about the nested run; the outer one sets it when it ends
}

int dyn_emu_start(dyn_engine *h, uint64_t begin, uint64_t until) {
	return run_nestable(h, begin, until, RUN_BUDGET);
}

int dyn_emu_start_slice(dyn_engine *h, uint64_t begin, uint64_t until, uint64_t count, int *expired) {
	Engine *e = reinterpret_cast<Engine *>(h);
	int rc = run_nestable(h, begin, until, count);
	// DYN_ERR_RUN covers both a fault and a used-up budget; tell them apart.
	*expired = rc == DYN_ERR_RUN && e->expired;
	return *expired ? DYN_OK : rc;
}

int dyn_fast_call(dyn_engine *h, uint64_t begin, uint64_t until, const uint64_t *args, int nargs, uint64_t *x0Out, uint64_t *pcOut) {
	Engine *e = reinterpret_cast<Engine *>(h);
	if (nargs > 8) nargs = 8;
	for (int i = 0; i < nargs; i++) {
		e->jit->SetRegister((size_t)i, args[i]);
	}
	e->jit->SetRegister(30, until);
	int rc = dyn_emu_start(h, begin, until);
	if (x0Out) *x0Out = e->jit->GetRegister(0);
	if (pcOut) *pcOut = e->jit->GetPC();
	return rc;
}

int dyn_emu_stop(dyn_engine *h) {
	Engine *e = reinterpret_cast<Engine *>(h);
	e->stop_requested = true;
	e->jit->HaltExecution();
	return DYN_OK;
}

void dyn_flush_cache(dyn_engine *h) {
	Engine *e = reinterpret_cast<Engine *>(h);
	if (e) clear_code(e);
}

void dyn_set_intr_cb(dyn_engine *h, uint64_t cbid) { reinterpret_cast<Engine *>(h)->intr_cbid = cbid; }
void dyn_set_mem_cb(dyn_engine *h, uint64_t cbid)  { reinterpret_cast<Engine *>(h)->mem_cbid = cbid; }

// ---- Native C++ memory snapshot / restore ----------------------------------

dyn_memsnap *dyn_mem_snapshot(dyn_engine *h) {
	Engine *e = reinterpret_cast<Engine *>(h);
	if (!e) return nullptr;
	MemSnap *snap = new (std::nothrow) MemSnap();
	if (!snap) return nullptr;
	snap->id = g_snap_seq.fetch_add(1, std::memory_order_relaxed);

	// 1) Run-length encode the 32-bit page-state array (~15 contiguous runs).
	const auto &ps = e->mem.pstate;
	uint32_t i = 0;
	while (i < PT_PAGES) {
		uint8_t st = ps[i];
		uint32_t j = i + 1;
		while (j < PT_PAGES && ps[j] == st) j++;
		if (st != 0) {
			snap->rle.push_back(RleSpan{i, j - i, st});
		}
		i = j;
	}
	snap->hi_state = e->mem.hi_state;

	// 2) Copy materialized pages. Untouched lazy-zero pages (such as the 2,040+
	//    unused pages of the 8 MiB stack) are not in e->mem.pages and cost 0 bytes.
	snap->pages.reserve(e->mem.pages.size());
	for (const auto &kv : e->mem.pages) {
		uint64_t pg = kv.first;
		uint8_t st = e->mem.get_state(pg);
		if ((st & FLAG_MAPPED) == 0) continue;
		uint8_t *copy = static_cast<uint8_t *>(std::malloc(PAGE));
		if (!copy) {
			delete snap;
			return nullptr;
		}
		std::memcpy(copy, kv.second, PAGE);
		snap->index[pg] = snap->pages.size();
		snap->pages.push_back(SnapPage{pg, st, copy});
	}
	for (uint32_t pg : e->mem.dirty_pgs) e->mem.dirty_mark[pg] = 0;
	e->mem.dirty_pgs.clear();
	e->mem.active_snap_id = snap->id;
	return reinterpret_cast<dyn_memsnap *>(snap);
}

int dyn_mem_restore(dyn_engine *h, const dyn_memsnap *s) {
	Engine *e = reinterpret_cast<Engine *>(h);
	const MemSnap *snap = reinterpret_cast<const MemSnap *>(s);
	if (!e || !snap) return DYN_ERR;

	bool codeModified = false;

	// 1) Drop any pages materialized after the snapshot (stack growth, heap/mmap
	//    scratch) and zero any snapshot lazy-zero page that materialized later.
	for (auto it = e->mem.pages.begin(); it != e->mem.pages.end();) {
		uint64_t pg = it->first;
		if (snap->index.find(pg) == snap->index.end()) {
			if ((e->mem.get_state(pg) & PROT_EXEC) != 0) codeModified = true;
			if (pg < e->mem.ptbl.size()) e->mem.ptbl[pg] = nullptr;
			std::free(it->second);
			it = e->mem.pages.erase(it);
		} else {
			++it;
		}
	}

	// 2) Restore materialized snapshot pages. Read-only pages that nobody wrote
	//    (see ro_touched) are skipped without comparing them.
	const bool anyTouched = !e->mem.ro_touched.empty();
	for (const auto &sp : snap->pages) {
		uint8_t curSt = e->mem.get_state(sp.pg);
		uint8_t *curBuf = e->mem.find_page(sp.pg);
		if (!curBuf) {
			curBuf = e->mem.materialize(sp.pg);
			if (!curBuf) return DYN_ERR_NOMEM;
			std::memcpy(curBuf, sp.data, PAGE);
			if (sp.st & PROT_EXEC) codeModified = true;
			continue;
		}
		bool readOnly = ((sp.st & PROT_WRITE) == 0) && (curSt == sp.st);
		if (readOnly && !(anyTouched && e->mem.ro_touched.count(sp.pg))) continue;

		if (std::memcmp(curBuf, sp.data, PAGE) != 0) {
			std::memcpy(curBuf, sp.data, PAGE);
			if ((sp.st & PROT_EXEC) || (curSt & PROT_EXEC)) codeModified = true;
		}
	}

	// 3) Restore page mapping + protection table: O(dirtied pages) when rewinding
	//    the active snapshot, avoiding a 1 MiB memset on every call.
	if (e->mem.active_snap_id == snap->id) {
		for (uint32_t pg : e->mem.dirty_pgs) {
			e->mem.pstate[pg] = snap->state_of(pg);
			e->mem.dirty_mark[pg] = 0;
		}
		e->mem.dirty_pgs.clear();
	} else {
		for (uint32_t pg : e->mem.dirty_pgs) e->mem.dirty_mark[pg] = 0;
		e->mem.dirty_pgs.clear();
		std::memset(e->mem.pstate.data(), 0, PT_PAGES);
		for (const auto &span : snap->rle) {
			std::memset(e->mem.pstate.data() + span.start, span.st, span.count);
		}
		e->mem.active_snap_id = snap->id;
	}
	e->mem.hi_state = snap->hi_state;

	if (codeModified) clear_code(e);
	return DYN_OK;
}

void dyn_mem_snapshot_free(dyn_memsnap *s) {
	delete reinterpret_cast<MemSnap *>(s);
}

// ---- CPU context save/restore ----------------------------------------------
struct DynContext {
	std::array<std::uint64_t, 31> regs;
	std::array<A64::Vector, 32> vecs;
	std::uint64_t sp = 0, pc = 0, tpidr = 0;
	std::uint32_t pstate = 0, fpcr = 0, fpsr = 0;
};

void *dyn_context_alloc(void) { return new (std::nothrow) DynContext(); }
void  dyn_context_free(void *ctx) { delete reinterpret_cast<DynContext *>(ctx); }

int dyn_context_save(dyn_engine *h, void *ctx) {
	Engine *e = reinterpret_cast<Engine *>(h);
	DynContext *c = reinterpret_cast<DynContext *>(ctx);
	if (!e || !c) return DYN_ERR;
	c->regs = e->jit->GetRegisters();
	c->vecs = e->jit->GetVectors();
	c->sp = e->jit->GetSP();
	c->pc = e->jit->GetPC();
	c->pstate = e->jit->GetPstate();
	c->tpidr = e->tpidr_el0;
	c->fpcr = e->jit->GetFpcr();
	c->fpsr = e->jit->GetFpsr();
	return DYN_OK;
}

int dyn_context_restore(dyn_engine *h, void *ctx) {
	Engine *e = reinterpret_cast<Engine *>(h);
	DynContext *c = reinterpret_cast<DynContext *>(ctx);
	if (!e || !c) return DYN_ERR;
	e->jit->SetRegisters(c->regs);
	e->jit->SetVectors(c->vecs);
	e->jit->SetSP(c->sp);
	e->jit->SetPC(c->pc);
	e->jit->SetPstate(c->pstate);
	e->tpidr_el0 = c->tpidr;
	e->jit->SetFpcr(c->fpcr);
	e->jit->SetFpsr(c->fpsr);
	return DYN_OK;
}

} // extern "C"
