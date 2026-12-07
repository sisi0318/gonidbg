package dvm

// AbstractJni is the default JNI handler: AcceptMethod returns true and every
// Java call returns null/0/false. Embed it in your own handler and override
// only the methods your native library actually invokes — matching unidbg's
// AbstractJni pattern.
type AbstractJni struct{}

func (AbstractJni) AcceptMethod(*VM, *Class, string, bool) bool { return true }

func (AbstractJni) CallObjectMethodV(*VM, *Object, string, *VaList) *Object { return nil }
func (AbstractJni) CallBooleanMethodV(*VM, *Object, string, *VaList) bool   { return false }
func (AbstractJni) CallByteMethodV(*VM, *Object, string, *VaList) int8      { return 0 }
func (AbstractJni) CallCharMethodV(*VM, *Object, string, *VaList) uint16    { return 0 }
func (AbstractJni) CallShortMethodV(*VM, *Object, string, *VaList) int16    { return 0 }
func (AbstractJni) CallIntMethodV(*VM, *Object, string, *VaList) int32      { return 0 }
func (AbstractJni) CallLongMethodV(*VM, *Object, string, *VaList) int64     { return 0 }
func (AbstractJni) CallFloatMethodV(*VM, *Object, string, *VaList) float32  { return 0 }
func (AbstractJni) CallDoubleMethodV(*VM, *Object, string, *VaList) float64 { return 0 }
func (AbstractJni) CallVoidMethodV(*VM, *Object, string, *VaList)           {}

func (AbstractJni) CallStaticObjectMethodV(*VM, *Class, string, *VaList) *Object { return nil }
func (AbstractJni) CallStaticBooleanMethodV(*VM, *Class, string, *VaList) bool   { return false }
func (AbstractJni) CallStaticByteMethodV(*VM, *Class, string, *VaList) int8      { return 0 }
func (AbstractJni) CallStaticCharMethodV(*VM, *Class, string, *VaList) uint16    { return 0 }
func (AbstractJni) CallStaticShortMethodV(*VM, *Class, string, *VaList) int16    { return 0 }
func (AbstractJni) CallStaticIntMethodV(*VM, *Class, string, *VaList) int32      { return 0 }
func (AbstractJni) CallStaticLongMethodV(*VM, *Class, string, *VaList) int64     { return 0 }
func (AbstractJni) CallStaticFloatMethodV(*VM, *Class, string, *VaList) float32  { return 0 }
func (AbstractJni) CallStaticDoubleMethodV(*VM, *Class, string, *VaList) float64 { return 0 }
func (AbstractJni) CallStaticVoidMethodV(*VM, *Class, string, *VaList)           {}

func (AbstractJni) GetObjectField(*VM, *Object, string) *Object  { return nil }
func (AbstractJni) GetBooleanField(*VM, *Object, string) bool    { return false }
func (AbstractJni) GetIntField(*VM, *Object, string) int32       { return 0 }
func (AbstractJni) GetLongField(*VM, *Object, string) int64      { return 0 }
func (AbstractJni) GetFloatField(*VM, *Object, string) float32   { return 0 }
func (AbstractJni) GetDoubleField(*VM, *Object, string) float64  { return 0 }
func (AbstractJni) SetObjectField(*VM, *Object, string, *Object) {}
func (AbstractJni) SetBooleanField(*VM, *Object, string, bool)   {}
func (AbstractJni) SetIntField(*VM, *Object, string, int32)      {}
func (AbstractJni) SetLongField(*VM, *Object, string, int64)     {}
func (AbstractJni) SetFloatField(*VM, *Object, string, float32)  {}
func (AbstractJni) SetDoubleField(*VM, *Object, string, float64) {}

func (AbstractJni) GetStaticObjectField(*VM, *Class, string) *Object  { return nil }
func (AbstractJni) GetStaticBooleanField(*VM, *Class, string) bool    { return false }
func (AbstractJni) GetStaticIntField(*VM, *Class, string) int32       { return 0 }
func (AbstractJni) GetStaticLongField(*VM, *Class, string) int64      { return 0 }
func (AbstractJni) GetStaticFloatField(*VM, *Class, string) float32   { return 0 }
func (AbstractJni) GetStaticDoubleField(*VM, *Class, string) float64  { return 0 }
func (AbstractJni) SetStaticObjectField(*VM, *Class, string, *Object) {}
func (AbstractJni) SetStaticBooleanField(*VM, *Class, string, bool)   {}
func (AbstractJni) SetStaticIntField(*VM, *Class, string, int32)      {}
func (AbstractJni) SetStaticLongField(*VM, *Class, string, int64)     {}

func (AbstractJni) NewObjectV(*VM, *Class, string, *VaList) *Object { return nil }
