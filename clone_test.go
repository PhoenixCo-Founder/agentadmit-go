package agentadmit

import (
	"reflect"
	"testing"
)

// fill gives every pointer, list and string below v a value.
func fill(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem())
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Field(i).CanSet() {
				fill(v.Field(i))
			}
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0))
	case reflect.String:
		v.SetString("x")
	}
}

func assertNothingShared(t *testing.T, path string, a, b reflect.Value) {
	t.Helper()
	switch a.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map:
		if a.IsNil() {
			t.Errorf("%s was not filled", path)
			return
		}
		if a.Pointer() == b.Pointer() {
			t.Errorf("%s is shared with the clone", path)
		}
		if a.Kind() == reflect.Pointer {
			assertNothingShared(t, path, a.Elem(), b.Elem())
		}
	case reflect.Struct:
		for i := 0; i < a.NumField(); i++ {
			assertNothingShared(t, path+"."+a.Type().Field(i).Name, a.Field(i), b.Field(i))
		}
	}
}

func TestACloneSharesNothing(t *testing.T) {
	info := &TokenInfo{}
	fill(reflect.ValueOf(info).Elem())
	kept := info.clone()
	if !reflect.DeepEqual(info, kept) {
		t.Fatalf("clone differs: %+v and %+v", info, kept)
	}
	assertNothingShared(t, "TokenInfo", reflect.ValueOf(info), reflect.ValueOf(kept))
	if got := (&TokenInfo{}).clone(); got.Scopes != nil {
		t.Error("no scopes became an empty list")
	}
	if got := (&TokenInfo{Scopes: []string{}}).clone(); got.Scopes == nil {
		t.Error("an empty list became none: JSON null in place of []")
	}
}
