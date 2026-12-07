package dvm

import "math"

// VaList is the decoded variadic argument list passed to Call*MethodV. The
// JNIEnv trampoline decodes guest registers/stack into this; handlers read it
// positionally, matching unidbg's VaList.getIntArg(i) etc.
type VaList struct {
	vm   *VM
	args []uint64
}

func NewVaList(vm *VM, args []uint64) *VaList { return &VaList{vm: vm, args: args} }

func (v *VaList) Len() int {
	if v == nil {
		return 0
	}
	return len(v.args)
}

func (v *VaList) Raw(i int) uint64 {
	if v == nil || i < 0 || i >= len(v.args) {
		return 0
	}
	return v.args[i]
}

func (v *VaList) GetBooleanArg(i int) bool {
	return v.Raw(i)&0xff != 0
}

func (v *VaList) GetIntArg(i int) int32 {
	return int32(uint32(v.Raw(i)))
}

func (v *VaList) GetLongArg(i int) int64 {
	return int64(v.Raw(i))
}

func (v *VaList) GetFloatArg(i int) float32 {
	return math.Float32frombits(uint32(v.Raw(i)))
}

func (v *VaList) GetDoubleArg(i int) float64 {
	return math.Float64frombits(v.Raw(i))
}

// GetObjectArg resolves an argument that is a guest object handle.
func (v *VaList) GetObjectArg(i int) *Object {
	if v == nil || i < 0 || i >= len(v.args) {
		return nil
	}
	return v.vm.Deref(Ref(int32(v.args[i])))
}

// GetStringArg is a convenience for string-typed object args.
func (v *VaList) GetStringArg(i int) string {
	o := v.GetObjectArg(i)
	if o == nil {
		return ""
	}
	if s, ok := o.Value.(string); ok {
		return s
	}
	return ""
}

// GetByteArrayArg is a convenience for byte[]-typed object args.
func (v *VaList) GetByteArrayArg(i int) []byte {
	o := v.GetObjectArg(i)
	if o == nil {
		return nil
	}
	if b, ok := o.Value.([]byte); ok {
		return b
	}
	return nil
}
