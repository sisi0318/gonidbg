package emulator

import (
	"maps"
	"slices"

	"github.com/sisi0318/gonidbg/dvm"
)

// JNI reference lifetimes.
//
// A jobject is a handle into the dvm object table, and a handle keeps its object
// alive. The rules here decide when the guest gives one back:
//
//   - Handles the JNI layer creates for the guest are local references of the
//     guest thread they were created on. They end with DeleteLocalRef,
//     PopLocalFrame, the return of the native method called through CallNative*
//     (which also ends the references its arguments were boxed into, but not the
//     result), or the thread.
//   - NewGlobalRef and NewWeakGlobalRef return a handle of their own, which only
//     the matching Delete call ends.
//   - Every other handle is left alone whatever the guest deletes: class
//     references, which FindClass hands out from a cache, and handles the host
//     created itself (dvm.VM.NewObject, ArgRef). So is a handle once it has been
//     stored in an object array or a field, because those hold handles.

// jniThread is the JNI state of one guest thread.
type jniThread struct {
	exc  *dvm.Object // the pending Java exception, if any
	refs localRefs
}

// jni returns the state of the executing guest thread.
func (e *Emulator) jni() *jniThread {
	if f := e.slice.fiber; f != nil {
		return &f.jni
	}
	return &e.mainJNI
}

// localRefs is one guest thread's local references.
type localRefs struct {
	live   map[dvm.Ref]struct{}
	order  []dvm.Ref // creation order; may still contain references that ended
	frames []localFrame
}

type localFrame struct {
	start int  // index in localRefs.order
	guest bool // opened by PushLocalFrame, not by CallNative*
}

func (l *localRefs) add(r dvm.Ref) {
	if l.live == nil {
		l.live = map[dvm.Ref]struct{}{}
	}
	l.live[r] = struct{}{}
	l.order = append(l.order, r)
	// A loop that creates and deletes references outside any frame would grow
	// order forever.
	if len(l.frames) == 0 && len(l.order) > 2*len(l.live)+64 {
		l.order = slices.DeleteFunc(l.order, func(r dvm.Ref) bool { _, ok := l.live[r]; return !ok })
	}
}

// drop ends tracking of r and reports whether it was a live local reference.
func (l *localRefs) drop(r dvm.Ref) bool {
	_, ok := l.live[r]
	delete(l.live, r)
	return ok
}

// push opens a frame and returns its depth, for popTo.
func (l *localRefs) push(guest bool) int {
	l.frames = append(l.frames, localFrame{len(l.order), guest})
	return len(l.frames) - 1
}

// popTo closes every frame from depth on and returns the references that end
// with them.
func (l *localRefs) popTo(depth int) (ended []dvm.Ref) {
	if depth < 0 || depth >= len(l.frames) {
		return nil
	}
	start := l.frames[depth].start
	l.frames = l.frames[:depth]
	for _, r := range l.order[start:] {
		if l.drop(r) {
			ended = append(ended, r)
		}
	}
	l.order = l.order[:start]
	return ended
}

func (l localRefs) clone() localRefs {
	return localRefs{maps.Clone(l.live), slices.Clone(l.order), slices.Clone(l.frames)}
}

// local records r, a handle just created for the guest, as a local reference
// and returns it as a JNI return value.
func (e *Emulator) local(r dvm.Ref) uint64 {
	if r != 0 {
		e.jni().refs.add(r)
	}
	return uint64(r)
}

// JNI's jobjectRefType.
const (
	refInvalid    = 0
	refLocal      = 1
	refGlobal     = 2
	refWeakGlobal = 3
)

// newGlobal creates a global reference of the given kind to the object r names.
func (e *Emulator) newGlobal(r dvm.Ref, kind uint8) uint64 {
	o := e.vm.Deref(r)
	if o == nil {
		return 0
	}
	g := e.vm.Box(o)
	if e.globalRefs == nil {
		e.globalRefs = map[dvm.Ref]uint8{}
	}
	e.globalRefs[g] = kind
	return uint64(g)
}

func (e *Emulator) deleteLocal(r dvm.Ref) {
	if e.jni().refs.drop(r) {
		e.vm.Release(r)
	}
}

func (e *Emulator) deleteGlobal(r dvm.Ref) {
	if _, ok := e.globalRefs[r]; ok {
		delete(e.globalRefs, r)
		e.vm.Release(r)
	}
}

// keepRef makes r permanent: it is being stored where the guest may find it
// after deleting its own reference.
func (e *Emulator) keepRef(r dvm.Ref) {
	e.jni().refs.drop(r)
	delete(e.globalRefs, r)
}

func (e *Emulator) refType(r dvm.Ref) uint64 {
	if kind, ok := e.globalRefs[r]; ok {
		return uint64(kind)
	}
	if e.vm.Deref(r) == nil {
		return refInvalid
	}
	return refLocal
}

// popLocalFrame implements PopLocalFrame: result survives, in the surrounding
// frame. Without a matching PushLocalFrame it does nothing.
func (e *Emulator) popLocalFrame(result dvm.Ref) {
	l := &e.jni().refs
	if top := len(l.frames) - 1; top >= 0 && l.frames[top].guest {
		e.endFrames(top, result)
	}
}

// endFrames closes the frames from depth on. result, if it is one of their
// references, is carried over to the surrounding frame.
func (e *Emulator) endFrames(depth int, result dvm.Ref) {
	l := &e.jni().refs
	for _, r := range l.popTo(depth) {
		if r == result {
			l.add(r)
		} else {
			e.vm.Release(r)
		}
	}
}
