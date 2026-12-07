package arm64

import (
	"encoding/binary"
	"math/bits"
)

// ARMv8 Cryptographic Extension (FEAT_AES, FEAT_PMULL, FEAT_SHA1, FEAT_SHA256),
// matching the Cortex-A72 feature set advertised in ID_AA64ISAR0_EL1 (0x00011120).

var aesSBox = [256]byte{
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
}

var aesInvSBox = [256]byte{
	0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
	0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
	0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
	0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
	0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
	0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
	0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
	0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
	0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
	0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
	0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
	0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
	0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
	0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
	0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
	0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
}

var (
	aesShiftRows    = [16]int{0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11}
	aesInvShiftRows = [16]int{0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3}
)

func decodeCrypto(in *inst, raw uint32) bool {
	switch {
	case raw&0xfffffc00 == 0x4e284800: // AESE Vd.16B, Vn.16B
		in.rd, in.rn = uint8(raw&31), uint8((raw>>5)&31)
		in.fn = opAese
		return true
	case raw&0xfffffc00 == 0x4e285800: // AESD Vd.16B, Vn.16B
		in.rd, in.rn = uint8(raw&31), uint8((raw>>5)&31)
		in.fn = opAesd
		return true
	case raw&0xfffffc00 == 0x4e286800: // AESMC Vd.16B, Vn.16B
		in.rd, in.rn = uint8(raw&31), uint8((raw>>5)&31)
		in.fn = opAesmc
		return true
	case raw&0xfffffc00 == 0x4e287800: // AESIMC Vd.16B, Vn.16B
		in.rd, in.rn = uint8(raw&31), uint8((raw>>5)&31)
		in.fn = opAesimc
		return true
	case raw&0xfffffc00 == 0x5e280800: // SHA1H Sd, Sn
		in.rd, in.rn = uint8(raw&31), uint8((raw>>5)&31)
		in.fn = opSha1h
		return true
	case raw&0xfffffc00 == 0x5e281800: // SHA1SU1 Vd.4S, Vn.4S
		in.rd, in.rn = uint8(raw&31), uint8((raw>>5)&31)
		in.fn = opSha1su1
		return true
	case raw&0xfffffc00 == 0x5e282800: // SHA256SU0 Vd.4S, Vn.4S
		in.rd, in.rn = uint8(raw&31), uint8((raw>>5)&31)
		in.fn = opSha256su0
		return true
	case raw&0xffe08c00 == 0x5e000000: // Crypto three-register SHA
		if (raw>>21)&1 != 0 || (raw>>15)&1 != 0 {
			return false
		}
		op := (raw >> 12) & 7
		if op == 7 {
			return false
		}
		in.rd, in.rn, in.rm = uint8(raw&31), uint8((raw>>5)&31), uint8((raw>>16)&31)
		in.imm = uint64(op)
		switch op {
		case 0, 1, 2: // SHA1C, SHA1P, SHA1M
			in.fn = opSha1Hash
		case 3: // SHA1SU0
			in.fn = opSha1su0
		case 4, 5: // SHA256H, SHA256H2
			in.fn = opSha256Hash
		case 6: // SHA256SU1
			in.fn = opSha256su1
		}
		return true
	}
	return false
}

func vecBytes(v Vec) [16]byte {
	var b [16]byte
	binary.LittleEndian.PutUint64(b[0:8], v[0])
	binary.LittleEndian.PutUint64(b[8:16], v[1])
	return b
}

func bytesVec(b [16]byte) Vec {
	return Vec{
		binary.LittleEndian.Uint64(b[0:8]),
		binary.LittleEndian.Uint64(b[8:16]),
	}
}

func vecWords(v Vec) [4]uint32 {
	return [4]uint32{
		uint32(v[0]),
		uint32(v[0] >> 32),
		uint32(v[1]),
		uint32(v[1] >> 32),
	}
}

func wordsVec(w [4]uint32) Vec {
	return Vec{
		uint64(w[0]) | uint64(w[1])<<32,
		uint64(w[2]) | uint64(w[3])<<32,
	}
}

func xtime(x byte) byte {
	return (x << 1) ^ ((x >> 7) * 0x1b)
}

func gfMul(a, b byte) byte {
	var p byte
	for k := 0; k < 8; k++ {
		if b&1 != 0 {
			p ^= a
		}
		a = xtime(a)
		b >>= 1
	}
	return p
}

func opAese(c *CPU, i *inst) {
	d, n := vecBytes(c.V[i.rd]), vecBytes(c.V[i.rn])
	for k := range d {
		d[k] ^= n[k]
	}
	var out [16]byte
	for k, src := range aesShiftRows {
		out[k] = aesSBox[d[src]]
	}
	c.V[i.rd] = bytesVec(out)
	c.PC += 4
}

func opAesd(c *CPU, i *inst) {
	d, n := vecBytes(c.V[i.rd]), vecBytes(c.V[i.rn])
	for k := range d {
		d[k] ^= n[k]
	}
	var out [16]byte
	for k, src := range aesInvShiftRows {
		out[k] = aesInvSBox[d[src]]
	}
	c.V[i.rd] = bytesVec(out)
	c.PC += 4
}

func opAesmc(c *CPU, i *inst) {
	in := vecBytes(c.V[i.rn])
	var out [16]byte
	for col := 0; col < 16; col += 4 {
		s0, s1, s2, s3 := in[col], in[col+1], in[col+2], in[col+3]
		x0, x1, x2, x3 := xtime(s0), xtime(s1), xtime(s2), xtime(s3)
		out[col+0] = x0 ^ x1 ^ s1 ^ s2 ^ s3
		out[col+1] = s0 ^ x1 ^ x2 ^ s2 ^ s3
		out[col+2] = s0 ^ s1 ^ x2 ^ x3 ^ s3
		out[col+3] = x0 ^ s0 ^ s1 ^ s2 ^ x3
	}
	c.V[i.rd] = bytesVec(out)
	c.PC += 4
}

func opAesimc(c *CPU, i *inst) {
	in := vecBytes(c.V[i.rn])
	var out [16]byte
	for col := 0; col < 16; col += 4 {
		s0, s1, s2, s3 := in[col], in[col+1], in[col+2], in[col+3]
		out[col+0] = gfMul(s0, 0x0e) ^ gfMul(s1, 0x0b) ^ gfMul(s2, 0x0d) ^ gfMul(s3, 0x09)
		out[col+1] = gfMul(s0, 0x09) ^ gfMul(s1, 0x0e) ^ gfMul(s2, 0x0b) ^ gfMul(s3, 0x0d)
		out[col+2] = gfMul(s0, 0x0d) ^ gfMul(s1, 0x09) ^ gfMul(s2, 0x0e) ^ gfMul(s3, 0x0b)
		out[col+3] = gfMul(s0, 0x0b) ^ gfMul(s1, 0x0d) ^ gfMul(s2, 0x09) ^ gfMul(s3, 0x0e)
	}
	c.V[i.rd] = bytesVec(out)
	c.PC += 4
}

func opSha1h(c *CPU, i *inst) {
	c.V[i.rd] = Vec{uint64(bits.RotateLeft32(uint32(c.V[i.rn][0]), 30)), 0}
	c.PC += 4
}

func opSha1su1(c *CPU, i *inst) {
	d, n := vecWords(c.V[i.rd]), vecWords(c.V[i.rn])
	t0 := d[0] ^ n[1]
	t1 := d[1] ^ n[2]
	t2 := d[2] ^ n[3]
	t3 := d[3]
	c.V[i.rd] = wordsVec([4]uint32{
		bits.RotateLeft32(t0, 1),
		bits.RotateLeft32(t1, 1),
		bits.RotateLeft32(t2, 1),
		bits.RotateLeft32(t3, 1) ^ bits.RotateLeft32(t0, 2),
	})
	c.PC += 4
}

func opSha1su0(c *CPU, i *inst) {
	d, n, m := vecWords(c.V[i.rd]), vecWords(c.V[i.rn]), vecWords(c.V[i.rm])
	t := [4]uint32{d[2], d[3], n[0], n[1]}
	c.V[i.rd] = wordsVec([4]uint32{
		t[0] ^ d[0] ^ m[0],
		t[1] ^ d[1] ^ m[1],
		t[2] ^ d[2] ^ m[2],
		t[3] ^ d[3] ^ m[3],
	})
	c.PC += 4
}

func opSha1Hash(c *CPU, i *inst) {
	x := vecWords(c.V[i.rd])
	y := uint32(c.V[i.rn][0])
	w := vecWords(c.V[i.rm])
	for e := 0; e < 4; e++ {
		var t uint32
		switch i.imm {
		case 0: // SHA1C: choose
			t = ((x[2] ^ x[3]) & x[1]) ^ x[3]
		case 1: // SHA1P: parity
			t = x[1] ^ x[2] ^ x[3]
		default: // SHA1M: majority
			t = (x[1] & x[2]) | ((x[1] | x[2]) & x[3])
		}
		y += bits.RotateLeft32(x[0], 5) + t + w[e]
		x[1] = bits.RotateLeft32(x[1], 30)
		y, x[0], x[1], x[2], x[3] = x[3], y, x[0], x[1], x[2]
	}
	c.V[i.rd] = wordsVec(x)
	c.PC += 4
}

func opSha256su0(c *CPU, i *inst) {
	d, n := vecWords(c.V[i.rd]), vecWords(c.V[i.rn])
	t := [4]uint32{d[1], d[2], d[3], n[0]}
	var out [4]uint32
	for e := 0; e < 4; e++ {
		v := t[e]
		s0 := bits.RotateLeft32(v, -7) ^ bits.RotateLeft32(v, -18) ^ (v >> 3)
		out[e] = s0 + d[e]
	}
	c.V[i.rd] = wordsVec(out)
	c.PC += 4
}

func opSha256su1(c *CPU, i *inst) {
	d, n, m := vecWords(c.V[i.rd]), vecWords(c.V[i.rn]), vecWords(c.V[i.rm])
	t0 := [4]uint32{n[1], n[2], n[3], m[0]}
	var out [4]uint32
	for e := 0; e < 2; e++ {
		v := m[2+e]
		s1 := bits.RotateLeft32(v, -17) ^ bits.RotateLeft32(v, -19) ^ (v >> 10)
		out[e] = d[e] + t0[e] + s1
	}
	for e := 2; e < 4; e++ {
		v := out[e-2]
		s1 := bits.RotateLeft32(v, -17) ^ bits.RotateLeft32(v, -19) ^ (v >> 10)
		out[e] = d[e] + t0[e] + s1
	}
	c.V[i.rd] = wordsVec(out)
	c.PC += 4
}

func opSha256Hash(c *CPU, i *inst) {
	part1 := i.imm == 4 // 4 = SHA256H, 5 = SHA256H2
	var x, y [4]uint32
	if part1 {
		x, y = vecWords(c.V[i.rd]), vecWords(c.V[i.rn])
	} else {
		x, y = vecWords(c.V[i.rn]), vecWords(c.V[i.rd])
	}
	w := vecWords(c.V[i.rm])
	for e := 0; e < 4; e++ {
		chs := (y[0] & y[1]) ^ (^y[0] & y[2])
		maj := (x[0] & x[1]) | ((x[0] | x[1]) & x[2])
		s1 := bits.RotateLeft32(y[0], -6) ^ bits.RotateLeft32(y[0], -11) ^ bits.RotateLeft32(y[0], -25)
		s0 := bits.RotateLeft32(x[0], -2) ^ bits.RotateLeft32(x[0], -13) ^ bits.RotateLeft32(x[0], -22)
		t := y[3] + s1 + chs + w[e]
		nx0 := t + s0 + maj
		ny0 := t + x[3]
		x[0], x[1], x[2], x[3] = nx0, x[0], x[1], x[2]
		y[0], y[1], y[2], y[3] = ny0, y[0], y[1], y[2]
	}
	if part1 {
		c.V[i.rd] = wordsVec(x)
	} else {
		c.V[i.rd] = wordsVec(y)
	}
	c.PC += 4
}

// polyMul64 performs a 64x64 -> 128 carry-less polynomial multiplication over GF(2),
// backing PMULL / PMULL2 Vd.1Q, Vn.1D/2D, Vm.1D/2D (FEAT_PMULL, used by AES-GCM GHASH).
func polyMul64(a, b uint64) Vec {
	var lo, hi uint64
	for k := uint(0); k < 64; k++ {
		if (b>>k)&1 != 0 {
			lo ^= a << k
			if k > 0 {
				hi ^= a >> (64 - k)
			}
		}
	}
	return Vec{lo, hi}
}

func opSimdPmull64(c *CPU, i *inst) {
	lane := i.sh // 0 for PMULL (1D), 1 for PMULL2 (2D)
	c.V[i.rd] = polyMul64(c.V[i.rn][lane], c.V[i.rm][lane])
	c.PC += 4
}

func opSimdPmull8(c *CPU, i *inst) {
	base := int(i.sh) * 8
	n, m := c.V[i.rn], c.V[i.rm]
	var out Vec
	for l := 0; l < 8; l++ {
		a := getLane(n, 1, base+l)
		b := getLane(m, 1, base+l)
		var r uint64
		for k := uint(0); k < 8; k++ {
			if (b>>k)&1 != 0 {
				r ^= a << k
			}
		}
		setLane(&out, 2, l, r)
	}
	c.V[i.rd] = out
	c.PC += 4
}
