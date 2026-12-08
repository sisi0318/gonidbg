package arm64

import (
	"math"
	"math/big"
	"math/rand/v2"
	"testing"
)

// The expected values in this file come from exact arithmetic (math/big)
// rounded once to float32, not from another emulator.

func exactF32(x *big.Float) uint32 {
	f, _ := x.Float32() // one rounding, to nearest even
	return math.Float32bits(f)
}

func bigF32(bits uint32) *big.Float {
	return new(big.Float).SetPrec(1024).SetFloat64(float64(math.Float32frombits(bits)))
}

func exactFMA32(a, b, c uint32) uint32 {
	p := new(big.Float).SetPrec(1024).Mul(bigF32(a), bigF32(b))
	return exactF32(p.Add(p, bigF32(c)))
}

// Single-precision FMADD must round a*b + c once. Rounding the float64 result
// of the fused operation to float32 rounds twice: these operands put the
// float64 result exactly on a float32 tie, which then resolves the wrong way.
func TestFmaddSingleRoundsOnce(t *testing.T) {
	const fmaddS = 0x1f020c20 // fmadd s0, s1, s2, s3
	cases := [][3]uint32{
		{0x3f800800, 0x3f800800, 0x17800000}, // product on a tie, tiny addend above
		{0x3f800800, 0x3f800800, 0x97800000}, // ... and below
		{0xbf800800, 0x3f800800, 0x17800000}, // negative product
		{0x3f800800, 0x3f800800, 0x00000001}, // subnormal addend
		{0x7f7fffff, 0x3f800001, 0xff7fffff}, // large magnitudes cancelling
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for len(cases) < 20000 {
		// Random finite operands, with the addend's exponent biased far below
		// the product's about half the time (the double-rounding region).
		a, b, c := rng.Uint32(), rng.Uint32(), rng.Uint32()
		if rng.IntN(2) == 0 {
			c = c&0x807fffff | uint32(rng.IntN(60)+1)<<23
		}
		if a>>23&0xff == 0xff || b>>23&0xff == 0xff || c>>23&0xff == 0xff {
			continue
		}
		cases = append(cases, [3]uint32{a, b, c})
	}
	for _, tc := range cases {
		want := exactFMA32(tc[0], tc[1], tc[2])
		if want<<1 == 0 {
			continue // the sign of an exact zero is not what this test is about
		}
		c := newTest(t, fmaddS)
		c.V[1], c.V[2], c.V[3] = Vec{uint64(tc[0])}, Vec{uint64(tc[1])}, Vec{uint64(tc[2])}
		run(t, c, 1)
		if got := uint32(c.V[0][0]); got != want {
			t.Fatalf("fmadd s: %#08x * %#08x + %#08x = %#08x, want %#08x", tc[0], tc[1], tc[2], got, want)
		}
	}
}

// SCVTF/UCVTF from a 64-bit register to single precision must round the
// integer once; via float64 it rounds twice.
func TestIntToSingleRoundsOnce(t *testing.T) {
	const (
		scvtf    = 0x9e220000 // scvtf s0, x0
		ucvtf    = 0x9e230000 // ucvtf s0, x0
		scvtfFix = 0x9e02fc00 // scvtf s0, x0, #1
	)
	values := []uint64{
		0x1000001000000001, 0x7fffffbfffffffff, 0x8000008000000001, 0xffffff7fffffffff,
		0xffffffffffffffff, 0x0000000001000001, 1, 0,
	}
	rng := rand.New(rand.NewPCG(3, 4))
	for len(values) < 20000 {
		// A 25-bit pattern at a random position plus a low sticky bit: the
		// shape that sits just above or on a float32 tie.
		v := (rng.Uint64()>>39 | 1<<24) << rng.IntN(40)
		values = append(values, v|uint64(rng.IntN(2)), -v)
	}
	check := func(name string, insn uint32, x uint64, exact *big.Float) {
		t.Helper()
		c := newTest(t, insn)
		c.SetX(0, x)
		run(t, c, 1)
		if got, want := uint32(c.V[0][0]), exactF32(exact); got != want {
			t.Fatalf("%s x0=%#x: got %#08x, want %#08x", name, x, got, want)
		}
	}
	for _, x := range values {
		signed := new(big.Float).SetPrec(128).SetInt64(int64(x))
		check("scvtf s0,x0", scvtf, x, signed)
		check("ucvtf s0,x0", ucvtf, x, new(big.Float).SetPrec(128).SetUint64(x))
		half := new(big.Float).SetPrec(128).Quo(signed, big.NewFloat(2))
		check("scvtf s0,x0,#1", scvtfFix, x, half)
	}
}

// Vector FRINTI (U=1, a=1, opcode 11001) used to be missing from the decode
// table: only its FRINTX neighbour (a=0) was listed, so real code using
// frinti v.4s / v.2d stopped with an undefined-instruction error.
func TestVectorFrintiAndFrintx(t *testing.T) {
	in := [4]float32{1.5, 2.5, -2.5, 0.25}
	want := [4]float32{2, 2, -2, 0} // round to nearest, ties to even
	for name, insn := range map[string]uint32{
		"frinti v0.4s, v1.4s": 0x6ea19820,
		"frintx v0.4s, v1.4s": 0x6e219820,
	} {
		if !Decodable(insn) {
			t.Errorf("%s (%#08x) is not decodable", name, insn)
			continue
		}
		c := newTest(t, insn)
		for i, f := range in {
			c.V[1][i/2] |= uint64(math.Float32bits(f)) << (32 * (i % 2))
		}
		run(t, c, 1)
		for i, w := range want {
			if got := math.Float32frombits(uint32(c.V[0][i/2] >> (32 * (i % 2)))); got != w {
				t.Errorf("%s lane %d = %v, want %v", name, i, got, w)
			}
		}
	}
	for _, insn := range []uint32{0x6ee19820, 0x2ea19820} { // frinti v0.2d / v0.2s
		if !Decodable(insn) {
			t.Errorf("frinti %#08x is not decodable", insn)
		}
	}
}

// FMAXNM/FMINNM of two quiet NaNs return the first operand's NaN.
func TestFmaxnmTwoQuietNaNs(t *testing.T) {
	for name, insn := range map[string]uint32{"fmaxnm": 0x1e626820, "fminnm": 0x1e627820} { // d0, d1, d2
		c := newTest(t, insn)
		c.V[1], c.V[2] = Vec{0x7ff8000000000001}, Vec{0x7ff8000000000002}
		run(t, c, 1)
		if got := c.V[0][0]; got != 0x7ff8000000000001 {
			t.Errorf("%s(qNaN#1, qNaN#2) = %#x, want the first operand", name, got)
		}
		// One NaN: the number wins, whichever side it is on.
		c = newTest(t, insn)
		c.V[1], c.V[2] = Vec{0x7ff8000000000001}, Vec{math.Float64bits(3)}
		run(t, c, 1)
		if got := math.Float64frombits(c.V[0][0]); got != 3 {
			t.Errorf("%s(qNaN, 3) = %v, want 3", name, got)
		}
	}
}
