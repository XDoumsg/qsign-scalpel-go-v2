package jni

import (
	"encoding/hex"
	"fmt"
	"sort"

	"github.com/sisi0318/gonidbg/dvm"

	"qsign/internal/config"
	"qsign/internal/tracejson"
)

type State struct {
	UIN            string
	AndroidID      string
	GUID           string
	Qimei36        string
	Qua            string
	Version        string
	Code           string
	Package        string
	UID            int32
	RepoRoot       string
	Config         *config.Config
	EpochMS        int64
	RandomSeed     string
	Verbose        bool
	Call           func() string
	Transform      func(mode int32, data []byte) []byte
	AddPacket      func(cmd string, dataHex string, callbackID int64)
	SetGlobal      func(key string, value any)
	GetGlobal      func(key string) (any, bool)
	OnObjectReturn func(signature string, obj *dvm.Object)
	Trace          *tracejson.Sink
}

type CallContext struct {
	VM        *dvm.VM
	Class     *dvm.Class
	Object    *dvm.Object
	Value     *dvm.Object
	Signature string
	Args      *dvm.VaList
	State     *State
}

type ObjectHandler func(*CallContext) *dvm.Object
type VoidHandler func(*CallContext)
type IntHandler func(*CallContext) int32
type BooleanHandler func(*CallContext) bool
type AcceptHandler func(*CallContext) bool

type Registry struct {
	staticObject   map[string]ObjectHandler
	staticField    map[string]ObjectHandler
	staticVoid     map[string]VoidHandler
	staticInt      map[string]IntHandler
	staticBoolean  map[string]BooleanHandler
	staticIntField map[string]IntHandler
	objectField    map[string]ObjectHandler
	intField       map[string]IntHandler
	object         map[string]ObjectHandler
	boolean        map[string]BooleanHandler
	newObject      map[string]ObjectHandler
	void           map[string]VoidHandler
	intValue       map[string]IntHandler
	setObjectField map[string]VoidHandler
	rejectedMethod map[string]bool
	acceptMethod   map[string]AcceptHandler
}

func NewRegistry() *Registry {
	return &Registry{
		staticObject:   make(map[string]ObjectHandler),
		staticField:    make(map[string]ObjectHandler),
		staticVoid:     make(map[string]VoidHandler),
		staticInt:      make(map[string]IntHandler),
		staticBoolean:  make(map[string]BooleanHandler),
		staticIntField: make(map[string]IntHandler),
		objectField:    make(map[string]ObjectHandler),
		intField:       make(map[string]IntHandler),
		object:         make(map[string]ObjectHandler),
		boolean:        make(map[string]BooleanHandler),
		newObject:      make(map[string]ObjectHandler),
		void:           make(map[string]VoidHandler),
		intValue:       make(map[string]IntHandler),
		setObjectField: make(map[string]VoidHandler),
		rejectedMethod: make(map[string]bool),
		acceptMethod:   make(map[string]AcceptHandler),
	}
}

func (r *Registry) RegisterStaticObject(signature string, handler ObjectHandler) {
	r.staticObject[signature] = handler
}

func (r *Registry) RegisterStaticField(signature string, handler ObjectHandler) {
	r.staticField[signature] = handler
}

func (r *Registry) RegisterObjectField(signature string, handler ObjectHandler) {
	r.objectField[signature] = handler
}

func (r *Registry) RegisterIntField(signature string, handler IntHandler) {
	r.intField[signature] = handler
}

func (r *Registry) RegisterStaticIntField(signature string, handler IntHandler) {
	r.staticIntField[signature] = handler
}

func (r *Registry) RegisterStaticVoid(signature string, handler VoidHandler) {
	r.staticVoid[signature] = handler
}

func (r *Registry) RegisterStaticInt(signature string, handler IntHandler) {
	r.staticInt[signature] = handler
}

func (r *Registry) RegisterStaticBoolean(signature string, handler BooleanHandler) {
	r.staticBoolean[signature] = handler
}

func (r *Registry) RegisterObject(signature string, handler ObjectHandler) {
	r.object[signature] = handler
}

func (r *Registry) RegisterBoolean(signature string, handler BooleanHandler) {
	r.boolean[signature] = handler
}

func (r *Registry) RegisterNewObject(signature string, handler ObjectHandler) {
	r.newObject[signature] = handler
}

func (r *Registry) RegisterVoid(signature string, handler VoidHandler) {
	r.void[signature] = handler
}

func (r *Registry) RegisterInt(signature string, handler IntHandler) {
	r.intValue[signature] = handler
}

func (r *Registry) RegisterSetObjectField(signature string, handler VoidHandler) {
	r.setObjectField[signature] = handler
}

func (r *Registry) RejectMethod(signature string) {
	r.rejectedMethod[signature] = true
}

func (r *Registry) RegisterAcceptMethod(signature string, handler AcceptHandler) {
	r.acceptMethod[signature] = handler
}

func (r *Registry) StaticObject(signature string) (ObjectHandler, bool) {
	handler, ok := r.staticObject[signature]
	return handler, ok
}

func (r *Registry) StaticField(signature string) (ObjectHandler, bool) {
	handler, ok := r.staticField[signature]
	return handler, ok
}

func (r *Registry) ObjectField(signature string) (ObjectHandler, bool) {
	handler, ok := r.objectField[signature]
	return handler, ok
}

func (r *Registry) IntField(signature string) (IntHandler, bool) {
	handler, ok := r.intField[signature]
	return handler, ok
}

func (r *Registry) StaticIntField(signature string) (IntHandler, bool) {
	handler, ok := r.staticIntField[signature]
	return handler, ok
}

func (r *Registry) StaticVoid(signature string) (VoidHandler, bool) {
	handler, ok := r.staticVoid[signature]
	return handler, ok
}

func (r *Registry) StaticInt(signature string) (IntHandler, bool) {
	handler, ok := r.staticInt[signature]
	return handler, ok
}

func (r *Registry) StaticBoolean(signature string) (BooleanHandler, bool) {
	handler, ok := r.staticBoolean[signature]
	return handler, ok
}

func (r *Registry) Object(signature string) (ObjectHandler, bool) {
	handler, ok := r.object[signature]
	return handler, ok
}

func (r *Registry) Boolean(signature string) (BooleanHandler, bool) {
	handler, ok := r.boolean[signature]
	return handler, ok
}

func (r *Registry) NewObject(signature string) (ObjectHandler, bool) {
	handler, ok := r.newObject[signature]
	return handler, ok
}

func (r *Registry) Void(signature string) (VoidHandler, bool) {
	handler, ok := r.void[signature]
	return handler, ok
}

func (r *Registry) Int(signature string) (IntHandler, bool) {
	handler, ok := r.intValue[signature]
	return handler, ok
}

func (r *Registry) SetObjectField(signature string) (VoidHandler, bool) {
	handler, ok := r.setObjectField[signature]
	return handler, ok
}

func (r *Registry) MethodAccepted(signature string) bool {
	return !r.rejectedMethod[signature]
}

func (r *Registry) MethodAcceptedContext(ctx *CallContext) bool {
	if r == nil || ctx == nil {
		return true
	}
	if handler, ok := r.acceptMethod[ctx.Signature]; ok {
		return handler(ctx)
	}
	return r.MethodAccepted(ctx.Signature)
}

func (r *Registry) RegisteredSignatures() []string {
	if r == nil {
		return nil
	}
	seen := make(map[string]struct{})
	collect := func(values ...map[string]ObjectHandler) {
		for _, handlers := range values {
			for sig := range handlers {
				seen[sig] = struct{}{}
			}
		}
	}
	collect(r.staticObject, r.staticField, r.objectField, r.object, r.newObject)
	for sig := range r.staticVoid {
		seen[sig] = struct{}{}
	}
	for sig := range r.staticInt {
		seen[sig] = struct{}{}
	}
	for sig := range r.staticBoolean {
		seen[sig] = struct{}{}
	}
	for sig := range r.staticIntField {
		seen[sig] = struct{}{}
	}
	for sig := range r.intField {
		seen[sig] = struct{}{}
	}
	for sig := range r.boolean {
		seen[sig] = struct{}{}
	}
	for sig := range r.void {
		seen[sig] = struct{}{}
	}
	for sig := range r.intValue {
		seen[sig] = struct{}{}
	}
	for sig := range r.setObjectField {
		seen[sig] = struct{}{}
	}
	for sig := range r.rejectedMethod {
		seen[sig] = struct{}{}
	}
	for sig := range r.acceptMethod {
		seen[sig] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for sig := range seen {
		out = append(out, sig)
	}
	sort.Strings(out)
	return out
}

type UnsupportedSignatureError struct {
	Signature string
}

func (e UnsupportedSignatureError) Error() string {
	return fmt.Sprintf("unsupported JNI signature %q", e.Signature)
}

func byteArrayHex(obj *dvm.Object) string {
	if obj == nil {
		return ""
	}
	if data, ok := obj.Value.([]byte); ok {
		return hex.EncodeToString(data)
	}
	return ""
}
