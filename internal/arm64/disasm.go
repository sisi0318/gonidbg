package arm64

import (
	"fmt"
	"math/bits"
)

// Disasm returns a concise, human-readable AArch64 assembly mnemonic and
// operand string for the 32-bit instruction word `raw` located at `pc`.
// Unallocated or unknown encodings format as ".word 0xXXXXXXXX".
func Disasm(raw uint32, pc uint64) string {
	switch (raw >> 25) & 0xf {
	case 0b1000, 0b1001:
		if s := disasmDPImm(raw, pc); s != "" {
			return s
		}
	case 0b1010, 0b1011:
		if s := disasmBranchSys(raw, pc); s != "" {
			return s
		}
	case 0b0100, 0b0110, 0b1100, 0b1110:
		if s := disasmLdSt(raw, pc); s != "" {
			return s
		}
	case 0b0101, 0b1101:
		if s := disasmDPReg(raw); s != "" {
			return s
		}
	case 0b0111, 0b1111:
		if s := disasmSIMDFP(raw); s != "" {
			return s
		}
	}
	return fmt.Sprintf(".word 0x%08x", raw)
}

var condNames = [16]string{
	"eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
	"hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
}

var shiftNames = [4]string{"lsl", "lsr", "asr", "ror"}
var extNames = [8]string{"uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"}

func gpr(n uint32, sf, sp bool) string {
	n &= 31
	if n == 31 {
		if sp {
			if sf {
				return "sp"
			}
			return "wsp"
		}
		if sf {
			return "xzr"
		}
		return "wzr"
	}
	if sf {
		return fmt.Sprintf("x%d", n)
	}
	return fmt.Sprintf("w%d", n)
}

func fpr(n uint32, sz uint32) string {
	p := [5]byte{'b', 'h', 's', 'd', 'q'}[sz]
	return fmt.Sprintf("%c%d", p, n&31)
}

func disasmDPImm(raw uint32, pc uint64) string {
	sf := raw>>31 == 1
	rd, rn := raw&31, (raw>>5)&31
	switch (raw >> 23) & 7 {
	case 0, 1: // ADR / ADRP
		imm := sext(uint64((raw>>5)&0x7ffff)<<2|uint64((raw>>29)&3), 21)
		if !sf {
			return fmt.Sprintf("adr %s, 0x%x", gpr(rd, true, false), pc+imm)
		}
		return fmt.Sprintf("adrp %s, 0x%x", gpr(rd, true, false), (pc&^0xfff)+(imm<<12))
	case 2: // ADD / ADDS / SUB / SUBS (imm)
		imm := (raw >> 10) & 0xfff
		sh := (raw >> 22) & 3
		if sh > 1 {
			return ""
		}
		opc := (raw >> 29) & 3
		s := opc&1 == 1
		if s && rd == 31 {
			op := "cmp"
			if opc == 1 {
				op = "cmn"
			}
			if sh == 1 {
				return fmt.Sprintf("%s %s, #0x%x, lsl #12", op, gpr(rn, sf, true), imm)
			}
			return fmt.Sprintf("%s %s, #0x%x", op, gpr(rn, sf, true), imm)
		}
		if !s && imm == 0 && sh == 0 && opc == 0 && (rd == 31 || rn == 31) {
			return fmt.Sprintf("mov %s, %s", gpr(rd, sf, true), gpr(rn, sf, true))
		}
		op := [4]string{"add", "adds", "sub", "subs"}[opc]
		if sh == 1 {
			return fmt.Sprintf("%s %s, %s, #0x%x, lsl #12", op, gpr(rd, sf, !s), gpr(rn, sf, true), imm)
		}
		return fmt.Sprintf("%s %s, %s, #0x%x", op, gpr(rd, sf, !s), gpr(rn, sf, true), imm)
	case 4: // Logical (imm)
		n := (raw >> 22) & 1
		if !sf && n == 1 {
			return ""
		}
		size := uint(32)
		if sf {
			size = 64
		}
		wmask, _, ok := decodeBitMasks(n, (raw>>10)&63, (raw>>16)&63, true, size)
		if !ok {
			return ""
		}
		opc := (raw >> 29) & 3
		if opc == 3 && rd == 31 {
			return fmt.Sprintf("tst %s, #0x%x", gpr(rn, sf, false), wmask)
		}
		if opc == 1 && rn == 31 {
			return fmt.Sprintf("mov %s, #0x%x", gpr(rd, sf, true), wmask)
		}
		op := [4]string{"and", "orr", "eor", "ands"}[opc]
		return fmt.Sprintf("%s %s, %s, #0x%x", op, gpr(rd, sf, opc != 3), gpr(rn, sf, false), wmask)
	case 5: // MOVN / MOVZ / MOVK
		opc := (raw >> 29) & 3
		hw := (raw >> 21) & 3
		if opc == 1 || (!sf && hw >= 2) {
			return ""
		}
		imm := uint64((raw >> 5) & 0xffff)
		shift := hw * 16
		if opc == 2 && (imm != 0 || shift == 0) {
			return fmt.Sprintf("mov %s, #0x%x", gpr(rd, sf, false), imm<<shift)
		}
		if opc == 0 {
			v := ^(imm << shift)
			if !sf {
				v = uint64(uint32(v))
			}
			return fmt.Sprintf("mov %s, #0x%x", gpr(rd, sf, false), v)
		}
		op := [4]string{"movn", "", "movz", "movk"}[opc]
		if shift != 0 {
			return fmt.Sprintf("%s %s, #0x%x, lsl #%d", op, gpr(rd, sf, false), imm, shift)
		}
		return fmt.Sprintf("%s %s, #0x%x", op, gpr(rd, sf, false), imm)
	case 6: // SBFM / BFM / UBFM
		opc := (raw >> 29) & 3
		n := (raw >> 22) & 1
		immr, imms := (raw>>16)&63, (raw>>10)&63
		width := uint32(64)
		if !sf {
			width = 32
			if immr >= 32 || imms >= 32 {
				return ""
			}
		}
		if opc == 3 || (sf && n == 0) || (!sf && n == 1) {
			return ""
		}
		if _, _, ok := decodeBitMasks(n, imms, immr, false, uint(width)); !ok {
			return ""
		}
		dStr, nStr := gpr(rd, sf, false), gpr(rn, sf, false)
		switch opc {
		case 2: // UBFM -> LSL / LSR / UXTB / UXTH / UBFX / UBFIZ
			if imms == width-1 {
				return fmt.Sprintf("lsr %s, %s, #%d", dStr, nStr, immr)
			}
			if imms+1 == immr {
				return fmt.Sprintf("lsl %s, %s, #%d", dStr, nStr, width-immr)
			}
			if immr == 0 && imms == 7 {
				return fmt.Sprintf("uxtb %s, %s", gpr(rd, false, false), gpr(rn, false, false))
			}
			if immr == 0 && imms == 15 {
				return fmt.Sprintf("uxth %s, %s", gpr(rd, false, false), gpr(rn, false, false))
			}
			if imms >= immr {
				return fmt.Sprintf("ubfx %s, %s, #%d, #%d", dStr, nStr, immr, imms-immr+1)
			}
			return fmt.Sprintf("ubfiz %s, %s, #%d, #%d", dStr, nStr, width-immr, imms+1)
		case 0: // SBFM -> ASR / SXTB / SXTH / SXTW / SBFX / SBFIZ
			if imms == width-1 {
				return fmt.Sprintf("asr %s, %s, #%d", dStr, nStr, immr)
			}
			if immr == 0 && imms == 7 {
				return fmt.Sprintf("sxtb %s, %s", dStr, gpr(rn, false, false))
			}
			if immr == 0 && imms == 15 {
				return fmt.Sprintf("sxth %s, %s", dStr, gpr(rn, false, false))
			}
			if sf && immr == 0 && imms == 31 {
				return fmt.Sprintf("sxtw %s, %s", dStr, gpr(rn, false, false))
			}
			if imms >= immr {
				return fmt.Sprintf("sbfx %s, %s, #%d, #%d", dStr, nStr, immr, imms-immr+1)
			}
			return fmt.Sprintf("sbfiz %s, %s, #%d, #%d", dStr, nStr, width-immr, imms+1)
		case 1: // BFM -> BFI / BFXIL
			if imms >= immr {
				return fmt.Sprintf("bfxil %s, %s, #%d, #%d", dStr, nStr, immr, imms-immr+1)
			}
			return fmt.Sprintf("bfi %s, %s, #%d, #%d", dStr, nStr, width-immr, imms+1)
		}
	case 7: // EXTR / ROR
		if (raw>>29)&3 != 0 || (raw>>21)&1 != 0 {
			return ""
		}
		n := (raw >> 22) & 1
		imms := (raw >> 10) & 63
		rm := (raw >> 16) & 31
		if (sf && n == 0) || (!sf && (n == 1 || imms >= 32)) {
			return ""
		}
		if rn == rm {
			return fmt.Sprintf("ror %s, %s, #%d", gpr(rd, sf, false), gpr(rn, sf, false), imms)
		}
		return fmt.Sprintf("extr %s, %s, %s, #%d", gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false), imms)
	}
	return ""
}

func disasmBranchSys(raw uint32, pc uint64) string {
	switch {
	case raw&0x7c000000 == 0x14000000: // B / BL
		target := pc + sext(uint64(raw&0x3ffffff)<<2, 28)
		if raw>>31 == 0 {
			return fmt.Sprintf("b 0x%x", target)
		}
		return fmt.Sprintf("bl 0x%x", target)
	case raw&0x7e000000 == 0x34000000: // CBZ / CBNZ
		sf := raw>>31 == 1
		target := pc + sext(uint64((raw>>5)&0x7ffff)<<2, 21)
		op := "cbz"
		if (raw>>24)&1 == 1 {
			op = "cbnz"
		}
		return fmt.Sprintf("%s %s, 0x%x", op, gpr(raw&31, sf, false), target)
	case raw&0x7e000000 == 0x36000000: // TBZ / TBNZ
		bit := (raw>>31)<<5 | (raw>>19)&31
		sf := bit >= 32
		target := pc + sext(uint64((raw>>5)&0x3fff)<<2, 16)
		op := "tbz"
		if (raw>>24)&1 == 1 {
			op = "tbnz"
		}
		return fmt.Sprintf("%s %s, #%d, 0x%x", op, gpr(raw&31, sf, false), bit, target)
	case raw&0xff000010 == 0x54000000: // B.cond
		target := pc + sext(uint64((raw>>5)&0x7ffff)<<2, 21)
		return fmt.Sprintf("b.%s 0x%x", condNames[raw&15], target)
	case raw&0xff000000 == 0xd4000000: // SVC / BRK / HLT
		opc, ll := (raw>>21)&7, raw&3
		imm16 := (raw >> 5) & 0xffff
		if (raw>>2)&7 != 0 {
			return ""
		}
		switch {
		case opc == 0 && ll == 1:
			return fmt.Sprintf("svc #0x%x", imm16)
		case opc == 1 && ll == 0:
			return fmt.Sprintf("brk #0x%x", imm16)
		case opc == 2 && ll == 0:
			return fmt.Sprintf("hlt #0x%x", imm16)
		}
	case raw&0xfe000000 == 0xd6000000: // BR / BLR / RET
		opc := (raw >> 21) & 15
		if (raw>>16)&31 != 31 || (raw>>10)&63 != 0 || raw&31 != 0 {
			return ""
		}
		rn := (raw >> 5) & 31
		switch opc {
		case 0:
			return fmt.Sprintf("br %s", gpr(rn, true, false))
		case 1:
			return fmt.Sprintf("blr %s", gpr(rn, true, false))
		case 2:
			if rn == 30 {
				return "ret"
			}
			return fmt.Sprintf("ret %s", gpr(rn, true, false))
		}
	case raw&0xffc00000 == 0xd5000000:
		return disasmSystem(raw)
	}
	return ""
}

func sysregName(reg uint32) string {
	switch reg {
	case regNZCV:
		return "nzcv"
	case regFPCR:
		return "fpcr"
	case regFPSR:
		return "fpsr"
	case regTPIDR:
		return "tpidr_el0"
	case regTPIDRRO:
		return "tpidrro_el0"
	case regCTR:
		return "ctr_el0"
	case regDCZID:
		return "dczid_el0"
	case regCNTFRQ:
		return "cntfrq_el0"
	case regCNTPCT:
		return "cntpct_el0"
	case regCNTVCT:
		return "cntvct_el0"
	case regMIDR:
		return "midr_el1"
	case regIDAA64ISAR0:
		return "id_aa64isar0_el1"
	case regIDAA64PFR0:
		return "id_aa64pfr0_el1"
	default:
		return fmt.Sprintf("s%d_%d_c%d_c%d_%d", (reg>>14)&3, (reg>>11)&7, (reg>>7)&15, (reg>>3)&15, reg&7)
	}
}

func disasmSystem(raw uint32) string {
	if raw == 0xd503201f {
		return "nop"
	}
	l := (raw >> 21) & 1
	op0 := (raw >> 19) & 3
	op1, crn, crm, op2 := (raw>>16)&7, (raw>>12)&15, (raw>>8)&15, (raw>>5)&7
	rt := raw & 31
	switch {
	case l == 0 && op0 == 0 && crn == 2 && op1 == 3 && rt == 31:
		return fmt.Sprintf("hint #%d", crm<<3|op2)
	case l == 0 && op0 == 0 && crn == 3 && op1 == 3 && rt == 31:
		switch op2 {
		case 2:
			return "clrex"
		case 4:
			return "dsb"
		case 5:
			return "dmb"
		case 6:
			return "isb"
		}
	case op0 == 1 && l == 0 && op1 == 3 && crn == 7 && crm == 4 && op2 == 1:
		return fmt.Sprintf("dc zva, %s", gpr(rt, true, false))
	case op0 >= 2:
		reg := sysreg(op0, op1, crn, crm, op2)
		if l == 1 {
			return fmt.Sprintf("mrs %s, %s", gpr(rt, true, false), sysregName(reg))
		}
		return fmt.Sprintf("msr %s, %s", sysregName(reg), gpr(rt, true, false))
	}
	return ""
}

func disasmLdSt(raw uint32, pc uint64) string {
	rt, rn := raw&31, (raw>>5)&31
	switch {
	case raw&0x3f000000 == 0x08000000: // Exclusive / ordered
		size := raw >> 30
		o2, l, o1 := (raw>>23)&1, (raw>>22)&1, (raw>>21)&1
		sf := size == 3
		base := fmt.Sprintf("[%s]", gpr(rn, true, true))
		suf := [4]string{"b", "h", "", ""}[size]
		switch {
		case o2 == 1 && o1 == 0 && (raw>>15)&1 == 1:
			if l == 1 {
				return fmt.Sprintf("ldar%s %s, %s", suf, gpr(rt, sf, false), base)
			}
			return fmt.Sprintf("stlr%s %s, %s", suf, gpr(rt, sf, false), base)
		case o2 == 0 && o1 == 0:
			acq := ""
			if (raw>>15)&1 == 1 {
				if l == 1 {
					acq = "a"
				} else {
					acq = "l"
				}
			}
			if l == 1 {
				return fmt.Sprintf("ld%sxr%s %s, %s", acq, suf, gpr(rt, sf, false), base)
			}
			rs := (raw >> 16) & 31
			return fmt.Sprintf("st%sxr%s %s, %s, %s", acq, suf, gpr(rs, false, false), gpr(rt, sf, false), base)
		case o2 == 0 && o1 == 1 && size >= 2:
			rt2 := (raw >> 10) & 31
			if l == 1 {
				return fmt.Sprintf("ldxp %s, %s, %s", gpr(rt, sf, false), gpr(rt2, sf, false), base)
			}
			rs := (raw >> 16) & 31
			return fmt.Sprintf("stxp %s, %s, %s, %s", gpr(rs, false, false), gpr(rt, sf, false), gpr(rt2, sf, false), base)
		}
	case raw&0x3b000000 == 0x18000000: // LDR (literal)
		opc, vec := raw>>30, (raw>>26)&1 == 1
		addr := pc + sext(uint64((raw>>5)&0x7ffff)<<2, 21)
		if vec && opc <= 2 {
			return fmt.Sprintf("ldr %s, 0x%x", fpr(rt, 2+opc), addr)
		}
		if !vec {
			switch opc {
			case 0:
				return fmt.Sprintf("ldr %s, 0x%x", gpr(rt, false, false), addr)
			case 1:
				return fmt.Sprintf("ldr %s, 0x%x", gpr(rt, true, false), addr)
			case 2:
				return fmt.Sprintf("ldrsw %s, 0x%x", gpr(rt, true, false), addr)
			case 3:
				return fmt.Sprintf("prfm #%d, 0x%x", rt, addr)
			}
		}
	case raw&0x38000000 == 0x28000000: // LDP / STP
		opc, vec, l := raw>>30, (raw>>26)&1 == 1, (raw>>22)&1 == 1
		if opc == 3 {
			return ""
		}
		rt2 := (raw >> 10) & 31
		mode := (raw >> 23) & 3
		scale := uint32(2)
		var r1, r2, mnem string
		if vec {
			scale = 2 + opc
			r1, r2 = fpr(rt, 2+opc), fpr(rt2, 2+opc)
			if l {
				mnem = "ldp"
			} else {
				mnem = "stp"
			}
		} else {
			if opc == 1 && !l {
				return ""
			}
			sf := opc == 2
			if sf {
				scale = 3
			}
			r1, r2 = gpr(rt, sf || opc == 1, false), gpr(rt2, sf || opc == 1, false)
			switch {
			case opc == 1:
				mnem = "ldpsw"
			case l && mode == 0:
				mnem = "ldnp"
			case !l && mode == 0:
				mnem = "stnp"
			case l:
				mnem = "ldp"
			default:
				mnem = "stp"
			}
		}
		off := int64(sext(uint64((raw>>15)&0x7f), 7)) << scale
		return fmt.Sprintf("%s %s, %s, %s", mnem, r1, r2, fmtAddrImm(rn, off, mode))
	case raw&0x3b000000 == 0x39000000: // Unsigned immediate
		size, vec, opc := raw>>30, (raw>>26)&1 == 1, (raw>>22)&3
		mnem, reg, scale, ok := fmtSingleLdSt(rt, size, opc, vec, false)
		if !ok {
			return ""
		}
		off := int64((raw>>10)&0xfff) << scale
		if mnem == "prfm" {
			return fmt.Sprintf("prfm #%d, %s", rt, fmtAddrImm(rn, off, 2))
		}
		return fmt.Sprintf("%s %s, %s", mnem, reg, fmtAddrImm(rn, off, 2))
	case raw&0x3b000000 == 0x38000000: // Unscaled / pre / post / reg offset
		size, vec, opc := raw>>30, (raw>>26)&1 == 1, (raw>>22)&3
		if (raw>>21)&1 == 1 { // Register offset
			if (raw>>10)&3 != 2 {
				return ""
			}
			mnem, reg, scale, ok := fmtSingleLdSt(rt, size, opc, vec, false)
			if !ok {
				return ""
			}
			rm := (raw >> 16) & 31
			opt := (raw >> 13) & 7
			sbit := (raw >> 12) & 1
			rmIs64 := opt&3 == 3
			idx := gpr(rm, rmIs64, false)
			if opt == 3 && sbit == 0 {
				return fmt.Sprintf("%s %s, [%s, %s]", mnem, reg, gpr(rn, true, true), idx)
			}
			if opt == 3 && sbit == 1 {
				return fmt.Sprintf("%s %s, [%s, %s, lsl #%d]", mnem, reg, gpr(rn, true, true), idx, scale)
			}
			if sbit == 1 {
				return fmt.Sprintf("%s %s, [%s, %s, %s #%d]", mnem, reg, gpr(rn, true, true), idx, extNames[opt], scale)
			}
			return fmt.Sprintf("%s %s, [%s, %s, %s]", mnem, reg, gpr(rn, true, true), idx, extNames[opt])
		}
		sub := (raw >> 10) & 3
		mnem, reg, _, ok := fmtSingleLdSt(rt, size, opc, vec, sub == 0)
		if !ok {
			return ""
		}
		off := int64(sext(uint64((raw>>12)&0x1ff), 9))
		mode := uint32(2)
		if sub == 1 {
			mode = 1 // post
		} else if sub == 3 {
			mode = 3 // pre
		}
		return fmt.Sprintf("%s %s, %s", mnem, reg, fmtAddrImm(rn, off, mode))
	case raw&0xbf000000 == 0x0c000000:
		return disasmSIMDMulti(raw, rn, rt)
	case raw&0xbf000000 == 0x0d000000:
		return disasmSIMDSingle(raw, rn, rt)
	}
	return ""
}

func disasmSIMDMulti(raw, rn, rt uint32) string {
	q := (raw >> 30) & 1
	post := (raw>>23)&1 == 1
	load := (raw>>22)&1 == 1
	rm := (raw >> 16) & 31
	opcode := (raw >> 12) & 0xf
	size := (raw >> 10) & 3
	var nregs int
	switch opcode {
	case 0x7:
		nregs = 1
	case 0xa:
		nregs = 2
	case 0x6:
		nregs = 3
	case 0x2:
		nregs = 4
	case 0x8:
		nregs = 2
	case 0x4:
		nregs = 3
	case 0x0:
		nregs = 4
	default:
		return ""
	}
	arr := [2][4]string{{"8b", "4h", "2s", "1d"}, {"16b", "8h", "4s", "2d"}}[q][size]
	op := "st"
	if load {
		op = "ld"
	}
	list := fmtVecList(rt, nregs, "."+arr)
	base := fmt.Sprintf("[%s]", gpr(rn, true, true))
	if post {
		if rm == 31 {
			bytes := uint32(nregs) * (8 << q)
			return fmt.Sprintf("%s%d %s, %s, #0x%x", op, nregs, list, base, bytes)
		}
		return fmt.Sprintf("%s%d %s, %s, %s", op, nregs, list, base, gpr(rm, true, false))
	}
	return fmt.Sprintf("%s%d %s, %s", op, nregs, list, base)
}

func disasmSIMDSingle(raw, rn, rt uint32) string {
	q := (raw >> 30) & 1
	post := (raw>>23)&1 == 1
	load := (raw>>22)&1 == 1
	rbit := (raw >> 21) & 1
	rm := (raw >> 16) & 31
	op3 := (raw >> 13) & 7
	sbit := (raw >> 12) & 1
	size := (raw >> 10) & 3
	nregs := int(rbit<<1|(op3&1)) + 1
	base := fmt.Sprintf("[%s]", gpr(rn, true, true))

	if op3 >= 6 { // LD1R..LD4R
		if !load {
			return ""
		}
		arr := [2][4]string{{"8b", "4h", "2s", "1d"}, {"16b", "8h", "4s", "2d"}}[q][size]
		esize := uint32(1) << size
		list := fmtVecList(rt, nregs, "."+arr)
		if post {
			if rm == 31 {
				return fmt.Sprintf("ld%dr %s, %s, #0x%x", nregs, list, base, uint32(nregs)*esize)
			}
			return fmt.Sprintf("ld%dr %s, %s, %s", nregs, list, base, gpr(rm, true, false))
		}
		return fmt.Sprintf("ld%dr %s, %s", nregs, list, base)
	}

	var esizeLog uint32
	var lane uint32
	var elemSuffix string
	switch op3 >> 1 {
	case 0:
		esizeLog = 0
		lane = (q << 3) | (sbit << 2) | size
		elemSuffix = ".b"
	case 1:
		esizeLog = 1
		lane = (q << 2) | (sbit << 1) | (size >> 1)
		elemSuffix = ".h"
	case 2:
		if size == 0 {
			esizeLog = 2
			lane = (q << 1) | sbit
			elemSuffix = ".s"
		} else {
			esizeLog = 3
			lane = q
			elemSuffix = ".d"
		}
	}
	op := "st"
	if load {
		op = "ld"
	}
	list := fmt.Sprintf("%s[%d]", fmtVecList(rt, nregs, elemSuffix), lane)
	if post {
		if rm == 31 {
			return fmt.Sprintf("%s%d %s, %s, #0x%x", op, nregs, list, base, uint32(nregs)*(1<<esizeLog))
		}
		return fmt.Sprintf("%s%d %s, %s, %s", op, nregs, list, base, gpr(rm, true, false))
	}
	return fmt.Sprintf("%s%d %s, %s", op, nregs, list, base)
}

func fmtVecList(rt uint32, nregs int, suffix string) string {
	var b [128]byte
	out := append(b[:0], '{')
	for i := 0; i < nregs; i++ {
		if i > 0 {
			out = append(out, ',', ' ')
		}
		out = append(out, fmt.Sprintf("v%d%s", (rt+uint32(i))&31, suffix)...)
	}
	out = append(out, '}')
	return string(out)
}

func fmtSingleLdSt(rt, size, opc uint32, vec, unscaled bool) (mnem, reg string, scale uint32, ok bool) {
	u := ""
	if unscaled {
		u = "u"
	}
	if vec {
		if opc&2 != 0 {
			if size != 0 {
				return "", "", 0, false
			}
			if opc&1 == 1 {
				return "ld" + u + "r", fpr(rt, 4), 4, true
			}
			return "st" + u + "r", fpr(rt, 4), 4, true
		}
		if opc&1 == 1 {
			return "ld" + u + "r", fpr(rt, size), size, true
		}
		return "st" + u + "r", fpr(rt, size), size, true
	}
	suf := [4]string{"b", "h", "", ""}[size]
	switch opc {
	case 0:
		return "st" + u + "r" + suf, gpr(rt, size == 3, false), size, true
	case 1:
		return "ld" + u + "r" + suf, gpr(rt, size == 3, false), size, true
	case 2:
		if size == 3 {
			return "prfm", "", 3, true
		}
		s2 := [3]string{"sb", "sh", "sw"}[size]
		return "ld" + u + "r" + s2, gpr(rt, true, false), size, true
	case 3:
		if size >= 2 {
			return "", "", 0, false
		}
		s2 := [2]string{"sb", "sh"}[size]
		return "ld" + u + "r" + s2, gpr(rt, false, false), size, true
	}
	return "", "", 0, false
}

// mode: 1=post, 2=offset, 3=pre
func fmtAddrImm(rn uint32, off int64, mode uint32) string {
	b := gpr(rn, true, true)
	switch mode {
	case 1:
		return fmt.Sprintf("[%s], #%d", b, off)
	case 3:
		return fmt.Sprintf("[%s, #%d]!", b, off)
	default:
		if off == 0 {
			return fmt.Sprintf("[%s]", b)
		}
		if off < 0 {
			return fmt.Sprintf("[%s, #-0x%x]", b, -off)
		}
		return fmt.Sprintf("[%s, #0x%x]", b, off)
	}
}

func disasmDPReg(raw uint32) string {
	sf := raw>>31 == 1
	rd, rn, rm := raw&31, (raw>>5)&31, (raw>>16)&31
	op1, op2 := (raw>>28)&1, (raw>>21)&15
	if op1 == 0 {
		sh := (raw >> 22) & 3
		imm6 := (raw >> 10) & 63
		// A 32-bit shift amount must be below 32. Only the shifted-register
		// forms have one: in the extended-register form the same bits hold
		// option:imm3, and rejecting on them printed every 32-bit add/sub/cmp
		// with an sxtb/sxth/sxtw/sxtx extension as a raw .word.
		extended := op2&8 != 0 && op2&1 != 0
		if !sf && imm6 >= 32 && !extended {
			return ""
		}
		tail := gpr(rm, sf, false)
		if imm6 != 0 {
			tail = fmt.Sprintf("%s, %s #%d", tail, shiftNames[sh], imm6)
		}
		switch {
		case op2&8 == 0: // Logical (shifted reg)
			opc := (raw>>29)&3<<1 | (raw>>21)&1
			if opc == 2 && rn == 31 && imm6 == 0 {
				return fmt.Sprintf("mov %s, %s", gpr(rd, sf, false), gpr(rm, sf, false))
			}
			if opc == 3 && rn == 31 {
				return fmt.Sprintf("mvn %s, %s", gpr(rd, sf, false), tail)
			}
			if opc == 6 && rd == 31 {
				return fmt.Sprintf("tst %s, %s", gpr(rn, sf, false), tail)
			}
			op := [8]string{"and", "bic", "orr", "orn", "eor", "eon", "ands", "bics"}[opc]
			return fmt.Sprintf("%s %s, %s, %s", op, gpr(rd, sf, false), gpr(rn, sf, false), tail)
		case op2&1 == 0: // Add/sub (shifted reg)
			if sh == 3 {
				return ""
			}
			opc := (raw >> 29) & 3
			if opc&1 == 1 && rd == 31 {
				op := "cmp"
				if opc == 1 {
					op = "cmn"
				}
				return fmt.Sprintf("%s %s, %s", op, gpr(rn, sf, false), tail)
			}
			if opc == 2 && rn == 31 {
				return fmt.Sprintf("neg %s, %s", gpr(rd, sf, false), tail)
			}
			op := [4]string{"add", "adds", "sub", "subs"}[opc]
			return fmt.Sprintf("%s %s, %s, %s", op, gpr(rd, sf, false), gpr(rn, sf, false), tail)
		default: // Add/sub (extended reg)
			imm3 := (raw >> 10) & 7
			if sh != 0 || imm3 > 4 {
				return ""
			}
			opt := (raw >> 13) & 7
			opc := (raw >> 29) & 3
			s := opc&1 == 1
			rm64 := sf && (opt&3 == 3)
			ext := extNames[opt]
			if imm3 != 0 {
				ext = fmt.Sprintf("%s #%d", ext, imm3)
			}
			if s && rd == 31 {
				op := "cmp"
				if opc == 1 {
					op = "cmn"
				}
				return fmt.Sprintf("%s %s, %s, %s", op, gpr(rn, sf, true), gpr(rm, rm64, false), ext)
			}
			op := [4]string{"add", "adds", "sub", "subs"}[opc]
			return fmt.Sprintf("%s %s, %s, %s, %s", op, gpr(rd, sf, !s), gpr(rn, sf, true), gpr(rm, rm64, false), ext)
		}
	}
	switch {
	case op2 == 0: // ADC / SBC
		op := [4]string{"adc", "adcs", "sbc", "sbcs"}[(raw>>29)&3]
		return fmt.Sprintf("%s %s, %s, %s", op, gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false))
	case op2 == 2: // CCMN / CCMP
		op := "ccmn"
		if (raw>>30)&1 == 1 {
			op = "ccmp"
		}
		cond := condNames[(raw>>12)&15]
		nzcv := raw & 15
		if (raw>>11)&1 == 1 {
			return fmt.Sprintf("%s %s, #0x%x, #0x%x, %s", op, gpr(rn, sf, false), rm, nzcv, cond)
		}
		return fmt.Sprintf("%s %s, %s, #0x%x, %s", op, gpr(rn, sf, false), gpr(rm, sf, false), nzcv, cond)
	case op2 == 4: // CSEL / CSINC / CSINV / CSNEG
		cc := (raw >> 12) & 15
		sel := (raw>>30)&1<<1 | (raw>>10)&1
		if sel == 1 && rn == 31 && rm == 31 {
			return fmt.Sprintf("cset %s, %s", gpr(rd, sf, false), condNames[cc^1])
		}
		if sel == 2 && rn == 31 && rm == 31 {
			return fmt.Sprintf("csetm %s, %s", gpr(rd, sf, false), condNames[cc^1])
		}
		op := [4]string{"csel", "csinc", "csinv", "csneg"}[sel]
		return fmt.Sprintf("%s %s, %s, %s, %s", op, gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false), condNames[cc])
	case op2 == 6:
		if (raw>>30)&1 == 0 {
			switch op := (raw >> 10) & 63; op {
			case 2:
				return fmt.Sprintf("udiv %s, %s, %s", gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false))
			case 3:
				return fmt.Sprintf("sdiv %s, %s, %s", gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false))
			case 8, 9, 10, 11:
				return fmt.Sprintf("%s %s, %s, %s", shiftNames[op&3], gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false))
			case 16, 17, 18, 19, 20, 21, 22, 23:
				c := ""
				if op&4 != 0 {
					c = "c"
				}
				suf := [4]string{"b", "h", "w", "x"}[op&3]
				return fmt.Sprintf("crc32%s%s %s, %s, %s", c, suf, gpr(rd, false, false), gpr(rn, false, false), gpr(rm, op&3 == 3, false))
			}
		} else if (raw>>16)&31 == 0 {
			names := [6]string{"rbit", "rev16", "rev32", "rev", "clz", "cls"}
			op := (raw >> 10) & 63
			if op < 6 {
				name := names[op]
				if op == 2 && !sf {
					name = "rev"
				}
				return fmt.Sprintf("%s %s, %s", name, gpr(rd, sf, false), gpr(rn, sf, false))
			}
		}
	case op2&8 != 0: // 3-source
		ra := (raw >> 10) & 31
		switch ((raw>>21)&7)<<1 | ((raw >> 15) & 1) {
		case 0:
			if ra == 31 {
				return fmt.Sprintf("mul %s, %s, %s", gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false))
			}
			return fmt.Sprintf("madd %s, %s, %s, %s", gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false), gpr(ra, sf, false))
		case 1:
			if ra == 31 {
				return fmt.Sprintf("mneg %s, %s, %s", gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false))
			}
			return fmt.Sprintf("msub %s, %s, %s, %s", gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false), gpr(ra, sf, false))
		case 2:
			if ra == 31 {
				return fmt.Sprintf("smull %s, %s, %s", gpr(rd, true, false), gpr(rn, false, false), gpr(rm, false, false))
			}
			return fmt.Sprintf("smaddl %s, %s, %s, %s", gpr(rd, true, false), gpr(rn, false, false), gpr(rm, false, false), gpr(ra, true, false))
		case 3:
			return fmt.Sprintf("smsubl %s, %s, %s, %s", gpr(rd, true, false), gpr(rn, false, false), gpr(rm, false, false), gpr(ra, true, false))
		case 4:
			return fmt.Sprintf("smulh %s, %s, %s", gpr(rd, true, false), gpr(rn, true, false), gpr(rm, true, false))
		case 10:
			if ra == 31 {
				return fmt.Sprintf("umull %s, %s, %s", gpr(rd, true, false), gpr(rn, false, false), gpr(rm, false, false))
			}
			return fmt.Sprintf("umaddl %s, %s, %s, %s", gpr(rd, true, false), gpr(rn, false, false), gpr(rm, false, false), gpr(ra, true, false))
		case 11:
			return fmt.Sprintf("umsubl %s, %s, %s, %s", gpr(rd, true, false), gpr(rn, false, false), gpr(rm, false, false), gpr(ra, true, false))
		case 12:
			return fmt.Sprintf("umulh %s, %s, %s", gpr(rd, true, false), gpr(rn, true, false), gpr(rm, true, false))
		}
	}
	return ""
}

func disasmSIMDFP(raw uint32) string {
	rd, rn, rm := raw&31, (raw>>5)&31, (raw>>16)&31
	// Crypto extensions
	switch {
	case raw&0xfffffc00 == 0x4e284800:
		return fmt.Sprintf("aese v%d.16b, v%d.16b", rd, rn)
	case raw&0xfffffc00 == 0x4e285800:
		return fmt.Sprintf("aesd v%d.16b, v%d.16b", rd, rn)
	case raw&0xfffffc00 == 0x4e286800:
		return fmt.Sprintf("aesmc v%d.16b, v%d.16b", rd, rn)
	case raw&0xfffffc00 == 0x4e287800:
		return fmt.Sprintf("aesimc v%d.16b, v%d.16b", rd, rn)
	case raw&0xfffffc00 == 0x5e280800:
		return fmt.Sprintf("sha1h s%d, s%d", rd, rn)
	case raw&0xfffffc00 == 0x5e281800:
		return fmt.Sprintf("sha1su1 v%d.4s, v%d.4s", rd, rn)
	case raw&0xfffffc00 == 0x5e282800:
		return fmt.Sprintf("sha256su0 v%d.4s, v%d.4s", rd, rn)
	case raw&0xffe08c00 == 0x5e000000:
		op := (raw >> 12) & 7
		switch op {
		case 0, 1, 2:
			m := [3]string{"sha1c", "sha1p", "sha1m"}[op]
			return fmt.Sprintf("%s q%d, s%d, v%d.4s", m, rd, rn, rm)
		case 3:
			return fmt.Sprintf("sha1su0 v%d.4s, v%d.4s, v%d.4s", rd, rn, rm)
		case 4, 5:
			m := [2]string{"sha256h", "sha256h2"}[op-4]
			return fmt.Sprintf("%s q%d, q%d, v%d.4s", m, rd, rn, rm)
		case 6:
			return fmt.Sprintf("sha256su1 v%d.4s, v%d.4s, v%d.4s", rd, rn, rm)
		}
	}
	// Scalar FP 2-source & 1-source & compare & FMOV
	if raw&0x5f200000 == 0x1e200000 && (raw>>29)&1 == 0 {
		ft := (raw >> 22) & 3
		fsz := uint32(2)
		if ft == 1 {
			fsz = 3
		} else if ft == 3 {
			fsz = 1
		}
		switch (raw >> 10) & 3 {
		case 2:
			op := (raw >> 12) & 15
			names := [9]string{"fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul"}
			if op <= 8 && (raw>>31)&1 == 0 {
				return fmt.Sprintf("%s %s, %s, %s", names[op], fpr(rd, fsz), fpr(rn, fsz), fpr(rm, fsz))
			}
		case 0:
			if (raw>>13)&1 == 1 && (raw>>12)&1 == 0 {
				if (raw>>3)&1 == 1 {
					return fmt.Sprintf("fcmp %s, #0.0", fpr(rn, fsz))
				}
				return fmt.Sprintf("fcmp %s, %s", fpr(rn, fsz), fpr(rm, fsz))
			}
			if (raw>>14)&1 == 1 && (raw>>12)&3 == 0 {
				op := (raw >> 15) & 63
				switch op {
				case 0:
					return fmt.Sprintf("fmov %s, %s", fpr(rd, fsz), fpr(rn, fsz))
				case 1:
					return fmt.Sprintf("fabs %s, %s", fpr(rd, fsz), fpr(rn, fsz))
				case 2:
					return fmt.Sprintf("fneg %s, %s", fpr(rd, fsz), fpr(rn, fsz))
				case 3:
					return fmt.Sprintf("fsqrt %s, %s", fpr(rd, fsz), fpr(rn, fsz))
				}
			}
			if (raw>>15)&1 == 0 {
				sf := raw>>31 == 1
				op := ((raw>>19)&3)<<3 | ((raw >> 16) & 7)
				switch op {
				case 0b00110:
					return fmt.Sprintf("fmov %s, %s", gpr(rd, sf, false), fpr(rn, fsz))
				case 0b00111:
					return fmt.Sprintf("fmov %s, %s", fpr(rd, fsz), gpr(rn, sf, false))
				case 0b00010:
					return fmt.Sprintf("scvtf %s, %s", fpr(rd, fsz), gpr(rn, sf, false))
				case 0b00011:
					return fmt.Sprintf("ucvtf %s, %s", fpr(rd, fsz), gpr(rn, sf, false))
				case 0b11000:
					return fmt.Sprintf("fcvtzs %s, %s", gpr(rd, sf, false), fpr(rn, fsz))
				case 0b11001:
					return fmt.Sprintf("fcvtzu %s, %s", gpr(rd, sf, false), fpr(rn, fsz))
				}
			}
		}
	}
	// Common AdvSIMD bitwise / MOV / EOR / ADD / DUP / PMULL
	// (Mask bit 10 only: bit 11 belongs to the opcode field tested next, and
	// requiring it clear made this whole branch unreachable.)
	if raw&0x9f200400 == 0x0e200400 && ((raw>>11)&31) == 0b00011 {
		q := (raw >> 30) & 1
		arr := [2]string{"8b", "16b"}[q]
		sel := ((raw>>29)&1)<<2 | ((raw >> 22) & 3)
		if sel == 2 && rn == rm {
			return fmt.Sprintf("mov v%d.%s, v%d.%s", rd, arr, rn, arr)
		}
		op := [8]string{"and", "bic", "orr", "orn", "eor", "bsl", "bit", "bif"}[sel]
		return fmt.Sprintf("%s v%d.%s, v%d.%s, v%d.%s", op, rd, arr, rn, arr, rm, arr)
	}
	if raw&0x9f20fc00 == 0x0e20e000 && (raw>>29)&1 == 0 { // PMULL
		q := (raw >> 30) & 1
		suf := [2]string{"", "2"}[q]
		if ((raw >> 22) & 3) == 3 {
			src := [2]string{"1d", "2d"}[q]
			return fmt.Sprintf("pmull%s v%d.1q, v%d.%s, v%d.%s", suf, rd, rn, src, rm, src)
		}
		src := [2]string{"8b", "16b"}[q]
		return fmt.Sprintf("pmull%s v%d.8h, v%d.%s, v%d.%s", suf, rd, rn, src, rm, src)
	}
	if Decodable(raw) {
		// Fallback for remaining AdvSIMD encodings
		_ = bits.OnesCount32(raw)
		return fmt.Sprintf("simd 0x%08x (v%d)", raw, rd)
	}
	return ""
}
