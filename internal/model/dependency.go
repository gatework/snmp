package model

import (
	"reflect"
	"slices"
)

// IsNil recognizes both a nil interface and a typed nil dependency.
func IsNil(v any) bool {
	if v == nil {
		return true
	}
	value := reflect.ValueOf(v)
	nullable := []reflect.Kind{reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface}
	return slices.Contains(nullable, value.Kind()) && value.IsNil()
}
