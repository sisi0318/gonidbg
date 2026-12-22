// Package dvm is the fake Dalvik/ART runtime: the JavaVM + JNIEnv the native
// library talks to.
//
// How it works (same shape as unidbg):
//   - A JNIEnv struct lives in guest memory; each of its ~232 function-pointer
//     slots points at an SVC trampoline. When the .so calls e.g.
//     CallStaticObjectMethodV, the SVC traps to the host, we read the args from
//     registers/varargs, look up the target by its "class->method(sig)" string,
//     and invoke a Jni callback. The return value is boxed back into a guest
//     jobject handle.
//   - Objects never live in guest memory; they are Go values held in a
//     registry and referenced by opaque integer handles (jobject/jclass/jstring
//     are just those handles). This mirrors unidbg's DvmObject model.
package dvm

import (
	"fmt"
	"sync"
)

// Ref is an opaque guest-side handle (jobject/jclass/jstring/jarray).
type Ref int32

// DirectBuffer backs NIO DirectByteBuffer objects created via NewDirectByteBuffer.
type DirectBuffer struct {
	Addr     uint64
	Capacity int64
}

// Exception is the Value of a Throwable the guest created with ThrowNew.
type Exception struct{ Message string }

// Object is any boxed Java value.
type Object struct {
	Class  *Class
	Value  any // Go-side payload: string, []byte, []int32, DirectBuffer, *Class, or arbitrary
	fields map[string]any
}

// SetField stores a field value on this object under the key the JNI layer uses,
// "pkg/Class->name:type". The guest reads it as the field's declared type: give
// a Go bool, integer or float for a primitive, a string, slice, *Object or any
// other value for an object.
func (o *Object) SetField(sig string, v any) {
	if o.fields == nil {
		o.fields = map[string]any{}
	}
	o.fields[sig] = v
}

// Field returns a previously stored field value. One the guest wrote is a uint64
// holding the raw bits of the primitive, or the handle (Ref) of the object.
func (o *Object) Field(sig string) (v any, ok bool) {
	if o.fields == nil {
		return nil, false
	}
	v, ok = o.fields[sig]
	return
}

// cloner deep-copies objects. Handles, arrays and fields may refer to the same
// Object; every reference to one original becomes a reference to one copy, so
// that object identity (IsSameObject) survives.
type cloner map[*Object]*Object

func (c cloner) payload(v any) any {
	switch s := v.(type) {
	case *Object:
		return c.object(s)
	case []*Object:
		out := make([]*Object, len(s))
		for i, o := range s {
			out[i] = c.object(o)
		}
		return out
	case []byte:
		return append([]byte(nil), s...)
	case []bool:
		return append([]bool(nil), s...)
	case []uint16:
		return append([]uint16(nil), s...)
	case []int16:
		return append([]int16(nil), s...)
	case []int32:
		return append([]int32(nil), s...)
	case []int64:
		return append([]int64(nil), s...)
	case []float32:
		return append([]float32(nil), s...)
	case []float64:
		return append([]float64(nil), s...)
	case []Ref:
		return append([]Ref(nil), s...)
	default:
		return v
	}
}

func (c cloner) object(o *Object) *Object {
	if o == nil {
		return nil
	}
	if cp, ok := c[o]; ok {
		return cp
	}
	cp := &Object{Class: o.Class}
	c[o] = cp // before descending: objects can refer to each other in a cycle
	cp.Value = c.payload(o.Value)
	if o.fields != nil {
		cp.fields = make(map[string]any, len(o.fields))
		for k, v := range o.fields {
			cp.fields[k] = c.payload(v)
		}
	}
	return cp
}

func (c cloner) table(in map[Ref]*Object) map[Ref]*Object {
	out := make(map[Ref]*Object, len(in))
	for r, o := range in {
		out[r] = c.object(o)
	}
	return out
}

// Class is a resolved Java class plus its registered methods, fields, and hierarchy.
type Class struct {
	Name       string
	Super      *Class
	Interfaces []*Class
	methods    map[string]*Method // key: "name(sig)"
	fields     map[string]*Field  // key: "name:sig"
}

type Method struct {
	ID        Ref
	Name, Sig string
	Static    bool
}

type Field struct {
	ID        Ref
	Name, Sig string
	Static    bool
}

// Jni is the host callback surface, mirroring unidbg's AbstractJni. Embed
// AbstractJni in your implementation so you only override the methods your .so
// actually invokes.
type Jni interface {
	AcceptMethod(vm *VM, cls *Class, sig string, static bool) bool

	// Instance method dispatch.
	CallObjectMethodV(vm *VM, obj *Object, sig string, args *VaList) *Object
	CallBooleanMethodV(vm *VM, obj *Object, sig string, args *VaList) bool
	CallByteMethodV(vm *VM, obj *Object, sig string, args *VaList) int8
	CallCharMethodV(vm *VM, obj *Object, sig string, args *VaList) uint16
	CallShortMethodV(vm *VM, obj *Object, sig string, args *VaList) int16
	CallIntMethodV(vm *VM, obj *Object, sig string, args *VaList) int32
	CallLongMethodV(vm *VM, obj *Object, sig string, args *VaList) int64
	CallFloatMethodV(vm *VM, obj *Object, sig string, args *VaList) float32
	CallDoubleMethodV(vm *VM, obj *Object, sig string, args *VaList) float64
	CallVoidMethodV(vm *VM, obj *Object, sig string, args *VaList)

	// Static method dispatch.
	CallStaticObjectMethodV(vm *VM, cls *Class, sig string, args *VaList) *Object
	CallStaticBooleanMethodV(vm *VM, cls *Class, sig string, args *VaList) bool
	CallStaticByteMethodV(vm *VM, cls *Class, sig string, args *VaList) int8
	CallStaticCharMethodV(vm *VM, cls *Class, sig string, args *VaList) uint16
	CallStaticShortMethodV(vm *VM, cls *Class, sig string, args *VaList) int16
	CallStaticIntMethodV(vm *VM, cls *Class, sig string, args *VaList) int32
	CallStaticLongMethodV(vm *VM, cls *Class, sig string, args *VaList) int64
	CallStaticFloatMethodV(vm *VM, cls *Class, sig string, args *VaList) float32
	CallStaticDoubleMethodV(vm *VM, cls *Class, sig string, args *VaList) float64
	CallStaticVoidMethodV(vm *VM, cls *Class, sig string, args *VaList)

	// Instance field access (consulted when not already written by guest).
	GetObjectField(vm *VM, obj *Object, sig string) *Object
	GetBooleanField(vm *VM, obj *Object, sig string) bool
	GetIntField(vm *VM, obj *Object, sig string) int32
	GetLongField(vm *VM, obj *Object, sig string) int64
	GetFloatField(vm *VM, obj *Object, sig string) float32
	GetDoubleField(vm *VM, obj *Object, sig string) float64
	SetObjectField(vm *VM, obj *Object, sig string, val *Object)
	SetBooleanField(vm *VM, obj *Object, sig string, val bool)
	SetIntField(vm *VM, obj *Object, sig string, val int32)
	SetLongField(vm *VM, obj *Object, sig string, val int64)
	SetFloatField(vm *VM, obj *Object, sig string, val float32)
	SetDoubleField(vm *VM, obj *Object, sig string, val float64)

	// Static field access.
	GetStaticObjectField(vm *VM, cls *Class, sig string) *Object
	GetStaticBooleanField(vm *VM, cls *Class, sig string) bool
	GetStaticIntField(vm *VM, cls *Class, sig string) int32
	GetStaticLongField(vm *VM, cls *Class, sig string) int64
	GetStaticFloatField(vm *VM, cls *Class, sig string) float32
	GetStaticDoubleField(vm *VM, cls *Class, sig string) float64
	SetStaticObjectField(vm *VM, cls *Class, sig string, val *Object)
	SetStaticBooleanField(vm *VM, cls *Class, sig string, val bool)
	SetStaticIntField(vm *VM, cls *Class, sig string, val int32)
	SetStaticLongField(vm *VM, cls *Class, sig string, val int64)

	// Object construction.
	NewObjectV(vm *VM, cls *Class, sig string, args *VaList) *Object
}

// VM is the JavaVM: class registry + handle table.
type VM struct {
	mu      sync.Mutex
	classes map[string]*Class
	objs    map[Ref]*Object
	nextRef Ref
	nextID  Ref
	jni     Jni
}

func NewVM() *VM {
	return &VM{
		classes: map[string]*Class{},
		objs:    map[Ref]*Object{},
		nextRef: 0x100,
		nextID:  0x7000_0001,
		jni:     AbstractJni{},
	}
}

func (vm *VM) SetJni(j Jni) {
	if j == nil {
		j = AbstractJni{}
	}
	vm.jni = j
}
func (vm *VM) Jni() Jni { return vm.jni }

// ResolveClass registers (or returns) a class by JNI name ("a/b/C").
func (vm *VM) ResolveClass(name string, super ...*Class) *Class {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if c, ok := vm.classes[name]; ok {
		if len(super) > 0 && c.Super == nil {
			c.Super = super[0]
		}
		return c
	}
	c := &Class{Name: name, methods: map[string]*Method{}, fields: map[string]*Field{}}
	if len(super) > 0 {
		c.Super = super[0]
	}
	vm.classes[name] = c
	return c
}

// NewObject boxes a Go value as an instance of cls and returns a handle.
func (vm *VM) NewObject(cls *Class, value any) Ref {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	r := vm.nextRef
	vm.nextRef++
	vm.objs[r] = &Object{Class: cls, Value: value}
	return r
}

// Box registers an already-constructed Object and returns a fresh handle.
func (vm *VM) Box(o *Object) Ref {
	if o == nil {
		return 0
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	r := vm.nextRef
	vm.nextRef++
	vm.objs[r] = o
	return r
}

// VMState snapshots the object-handle table.
type VMState struct {
	nextRef Ref
	objs    map[Ref]*Object
}

// Snapshot captures the current object-handle table.
func (vm *VM) Snapshot() VMState {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return VMState{nextRef: vm.nextRef, objs: make(cloner, len(vm.objs)).table(vm.objs)}
}

// Restore rewinds the handle table to a prior Snapshot.
func (vm *VM) Restore(st VMState) {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	vm.nextRef = st.nextRef
	vm.objs = make(cloner, len(st.objs)).table(st.objs)
}

// Deref resolves a handle back to its object (nil for 0/unknown).
func (vm *VM) Deref(r Ref) *Object {
	if r == 0 {
		return nil
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return vm.objs[r]
}

// Release ends handle r. The object lives on as long as another handle, an array
// or a field refers to it. Use it for handles the host owns — the result of a
// CallNative*, or one from NewObject — on an emulator that serves many calls
// without being restored to a snapshot.
func (vm *VM) Release(r Ref) {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	delete(vm.objs, r)
}

// Handles returns how many handles are live. A number that keeps growing from
// call to call means references are not being released.
func (vm *VM) Handles() int {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return len(vm.objs)
}

// MethodID interns a method by name + signature ("(II)I").
func (c *Class) MethodID(vm *VM, name, sig string, static bool) *Method {
	key := name + sig
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if m, ok := c.methods[key]; ok {
		if static {
			m.Static = true
		}
		return m
	}
	id := vm.nextID
	vm.nextID++
	m := &Method{ID: id, Name: name, Sig: sig, Static: static}
	c.methods[key] = m
	return m
}

// FieldID interns a field by name + type descriptor (e.g. "Ljava/lang/String;").
func (c *Class) FieldID(vm *VM, name, sig string, static bool) *Field {
	key := name + ":" + sig
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if f, ok := c.fields[key]; ok {
		if static {
			f.Static = true
		}
		return f
	}
	id := vm.nextID
	vm.nextID++
	f := &Field{ID: id, Name: name, Sig: sig, Static: static}
	c.fields[key] = f
	return f
}

// Methods returns the class's registered methods.
func (c *Class) Methods() []*Method {
	out := make([]*Method, 0, len(c.methods))
	for _, m := range c.methods {
		out = append(out, m)
	}
	return out
}

// Fields returns the class's registered fields.
func (c *Class) Fields() []*Field {
	out := make([]*Field, 0, len(c.fields))
	for _, f := range c.fields {
		out = append(out, f)
	}
	return out
}

// LookupClass returns an already-registered class (without creating one).
func (vm *VM) LookupClass(name string) (*Class, bool) {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	c, ok := vm.classes[name]
	return c, ok
}

// Classes returns every registered class.
func (vm *VM) Classes() []*Class {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	out := make([]*Class, 0, len(vm.classes))
	for _, c := range vm.classes {
		out = append(out, c)
	}
	return out
}

func (c *Class) String() string { return c.Name }

// Helpers to build common boxed values.
func NewString(vm *VM, s string) Ref {
	return vm.NewObject(vm.ResolveClass("java/lang/String"), s)
}
func NewByteArray(vm *VM, b []byte) Ref {
	return vm.NewObject(vm.ResolveClass("[B"), b)
}
func NewBooleanArray(vm *VM, a []bool) Ref {
	return vm.NewObject(vm.ResolveClass("[Z"), a)
}
func NewCharArray(vm *VM, a []uint16) Ref {
	return vm.NewObject(vm.ResolveClass("[C"), a)
}
func NewShortArray(vm *VM, a []int16) Ref {
	return vm.NewObject(vm.ResolveClass("[S"), a)
}
func NewIntArray(vm *VM, a []int32) Ref {
	return vm.NewObject(vm.ResolveClass("[I"), a)
}
func NewLongArray(vm *VM, a []int64) Ref {
	return vm.NewObject(vm.ResolveClass("[J"), a)
}
func NewFloatArray(vm *VM, a []float32) Ref {
	return vm.NewObject(vm.ResolveClass("[F"), a)
}
func NewDoubleArray(vm *VM, a []float64) Ref {
	return vm.NewObject(vm.ResolveClass("[D"), a)
}
func NewDirectByteBuffer(vm *VM, addr uint64, capacity int64) Ref {
	return vm.NewObject(vm.ResolveClass("java/nio/DirectByteBuffer"), DirectBuffer{Addr: addr, Capacity: capacity})
}
func NewLong(vm *VM, v int64) Ref {
	return vm.NewObject(vm.ResolveClass("java/lang/Long"), v)
}
func NewInteger(vm *VM, v int32) Ref {
	return vm.NewObject(vm.ResolveClass("java/lang/Integer"), v)
}
func NewBoolean(vm *VM, v bool) Ref {
	return vm.NewObject(vm.ResolveClass("java/lang/Boolean"), v)
}

// MethodSig formats the "class->method(sig)" key the way unidbg dispatches.
func MethodSig(cls *Class, nameSig string) string {
	return fmt.Sprintf("%s->%s", cls.Name, nameSig)
}
