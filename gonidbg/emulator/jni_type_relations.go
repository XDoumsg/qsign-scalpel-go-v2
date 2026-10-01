package emulator

import "github.com/sisi0318/gonidbg/dvm"

// JNI uses source -> target direction (opposite Class.isAssignableFrom).
// Track pairs because array covariance recursively compares component types,
// while interface and superclass metadata may contain cycles.
func jniAssignable(source, target *dvm.Class) bool {
	type pair struct{ source, target *dvm.Class }
	seen := map[pair]bool{}
	var assign func(*dvm.Class, *dvm.Class) bool
	assign = func(source, target *dvm.Class) bool {
		if source == nil || target == nil {
			return false
		}
		if source == target {
			return true
		}
		if source.IsPrimitive() || target.IsPrimitive() {
			return source.IsPrimitive() && target.IsPrimitive() && source.Name == target.Name
		}
		if target.Name == "java/lang/Object" {
			return true
		}
		key := pair{source, target}
		if seen[key] {
			return false
		}
		seen[key] = true
		if source.Component != nil {
			if target.Name == "java/lang/Cloneable" || target.Name == "java/io/Serializable" {
				return true
			}
			if target.Component != nil {
				return assign(source.Component, target.Component)
			}
		}
		if target.Component != nil {
			return false
		}
		for _, iface := range source.Interfaces {
			if assign(iface, target) {
				return true
			}
		}
		return assign(source.Super, target)
	}
	return assign(source, target)
}
