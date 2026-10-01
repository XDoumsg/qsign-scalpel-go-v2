package dvm

// Metadata for Java types boxed or thrown by the current host/JNI handlers.
// This is an Android-compatible baseline, not a complete boot class library.
type builtinClass struct {
	super string
	interfaces []string
	isInterface bool
}

var builtinClasses = map[string]builtinClass{
	"java/lang/Object": {},
	"java/io/Serializable": {isInterface: true},
	"java/lang/Cloneable": {isInterface: true},
	"java/lang/Comparable": {isInterface: true},
	"java/lang/CharSequence": {isInterface: true},
	"java/lang/Runnable": {isInterface: true},
	"java/lang/Iterable": {isInterface: true},
	"java/lang/reflect/Type": {isInterface: true},
	"java/lang/reflect/AnnotatedElement": {isInterface: true},
	"java/util/RandomAccess": {isInterface: true},
	"java/util/Collection": {interfaces: []string{"java/lang/Iterable"}, isInterface: true},
	"java/util/List": {interfaces: []string{"java/util/Collection"}, isInterface: true},
	"java/lang/String": {super: "java/lang/Object", interfaces: []string{"java/io/Serializable", "java/lang/Comparable", "java/lang/CharSequence"}},
	"java/lang/Number": {super: "java/lang/Object", interfaces: []string{"java/io/Serializable"}},
	"java/lang/Byte": {super: "java/lang/Number", interfaces: []string{"java/lang/Comparable"}},
	"java/lang/Short": {super: "java/lang/Number", interfaces: []string{"java/lang/Comparable"}},
	"java/lang/Integer": {super: "java/lang/Number", interfaces: []string{"java/lang/Comparable"}},
	"java/lang/Long": {super: "java/lang/Number", interfaces: []string{"java/lang/Comparable"}},
	"java/lang/Float": {super: "java/lang/Number", interfaces: []string{"java/lang/Comparable"}},
	"java/lang/Double": {super: "java/lang/Number", interfaces: []string{"java/lang/Comparable"}},
	"java/lang/Boolean": {super: "java/lang/Object", interfaces: []string{"java/io/Serializable", "java/lang/Comparable"}},
	"java/lang/Character": {super: "java/lang/Object", interfaces: []string{"java/io/Serializable", "java/lang/Comparable"}},
	"java/lang/Class": {super: "java/lang/Object", interfaces: []string{"java/io/Serializable", "java/lang/reflect/Type", "java/lang/reflect/AnnotatedElement"}},
	"java/lang/ClassLoader": {super: "java/lang/Object"},
	"java/lang/Thread": {super: "java/lang/Object", interfaces: []string{"java/lang/Runnable"}},
	"java/lang/StackTraceElement": {super: "java/lang/Object", interfaces: []string{"java/io/Serializable"}},
	"java/io/File": {super: "java/lang/Object", interfaces: []string{"java/io/Serializable", "java/lang/Comparable"}},
	"java/util/AbstractCollection": {super: "java/lang/Object", interfaces: []string{"java/util/Collection"}},
	"java/util/AbstractList": {super: "java/util/AbstractCollection", interfaces: []string{"java/util/List"}},
	"java/util/ArrayList": {super: "java/util/AbstractList", interfaces: []string{"java/util/List", "java/util/RandomAccess", "java/lang/Cloneable", "java/io/Serializable"}},
	"java/lang/Throwable": {super: "java/lang/Object", interfaces: []string{"java/io/Serializable"}},
	"java/lang/Exception": {super: "java/lang/Throwable"},
	"java/lang/RuntimeException": {super: "java/lang/Exception"},
	"java/lang/IllegalArgumentException": {super: "java/lang/RuntimeException"},
	"java/lang/IllegalStateException": {super: "java/lang/RuntimeException"},
	"java/lang/UnsupportedOperationException": {super: "java/lang/RuntimeException"},
	"java/lang/NullPointerException": {super: "java/lang/RuntimeException"},
	"java/lang/ArrayStoreException": {super: "java/lang/RuntimeException"},
	"java/lang/NegativeArraySizeException": {super: "java/lang/RuntimeException"},
	"java/lang/IndexOutOfBoundsException": {super: "java/lang/RuntimeException"},
	"java/lang/ArrayIndexOutOfBoundsException": {super: "java/lang/IndexOutOfBoundsException"},
	"java/lang/StringIndexOutOfBoundsException": {super: "java/lang/IndexOutOfBoundsException"},
	"java/lang/ReflectiveOperationException": {super: "java/lang/Exception"},
	"java/lang/ClassNotFoundException": {super: "java/lang/ReflectiveOperationException"},
	"java/io/IOException": {super: "java/lang/Exception"},
	"java/io/UnsupportedEncodingException": {super: "java/io/IOException"},
	"java/lang/Error": {super: "java/lang/Throwable"},
	"java/lang/VirtualMachineError": {super: "java/lang/Error"},
	"java/lang/OutOfMemoryError": {super: "java/lang/VirtualMachineError"},
	"java/lang/LinkageError": {super: "java/lang/Error"},
	"java/lang/NoClassDefFoundError": {super: "java/lang/LinkageError"},
	"java/lang/IncompatibleClassChangeError": {super: "java/lang/LinkageError"},
	"java/lang/NoSuchMethodError": {super: "java/lang/IncompatibleClassChangeError"},
}

// Called only for a newly interned class. DEX or host metadata assigned later
// remains authoritative; an explicit superclass (including nil) is preserved.
func (vm *VM) applyBuiltinClassDefaultsLocked(c *Class, defaultSuper bool) {
	metadata, ok := builtinClasses[c.Name]
	if !ok { return }
	if defaultSuper && metadata.super != "" {
		c.Super = vm.resolveClassLocked(metadata.super)
	}
	if metadata.isInterface { c.AccessFlags |= AccInterface }
	for _, name := range metadata.interfaces {
		c.Interfaces = append(c.Interfaces, vm.resolveClassLocked(name))
	}
}
