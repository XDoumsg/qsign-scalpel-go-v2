package jni

import (
	"github.com/sisi0318/gonidbg/dvm"
	"qsign/internal/profile"
	"testing"
)

func TestMMKVValueUsesKotlinStateBackedBranches(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	globals := map[string]any{
		"qimei36": "q36-global",
	}
	ctx := &CallContext{
		VM: vm,
		State: &State{
			Qimei36:    "q36-state",
			Version:    "9.1.16",
			RandomSeed: "seed-a",
			GetGlobal: func(key string) (any, bool) {
				value, ok := globals[key]
				return value, ok
			},
		},
	}
	handler, ok := registry.StaticObject("com/tencent/mobileqq/dt/app/Dtc->mmKVValue(Ljava/lang/String;)Ljava/lang/String;")
	if !ok {
		t.Fatal("missing mmKVValue handler")
	}

	key := vm.NewObject(vm.ResolveClass("java/lang/String"), "DeviceToken-qimei36-V001")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	if got := handler(ctx).Value; got != "q36-global" {
		t.Fatalf("qimei36 from global = %#v", got)
	}
	delete(globals, "qimei36")
	if got := handler(ctx).Value; got != "q36-state" {
		t.Fatalf("qimei36 from state = %#v", got)
	}

	globals["o3_switch_Xwid"] = "0"
	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "o3_xwid_switch")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	if got := handler(ctx).Value; got != "0" {
		t.Fatalf("o3 switch = %#v", got)
	}

	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "MQQ_SP_DEVICETOKEN_DID_DEVICEIDUUID_202207072241")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	wantDeviceUUID := profile.DeterministicUUID("mmkv-device-uuid:seed-a") + "|9.1.16"
	if got := handler(ctx).Value; got != wantDeviceUUID {
		t.Fatalf("device uuid = %#v, want %q", got, wantDeviceUUID)
	}
	ctx.State.RandomSeed = ""
	wantDeviceUUID = profile.DefaultDeviceUUID + "|9.1.16"
	if got := handler(ctx).Value; got != wantDeviceUUID {
		t.Fatalf("device uuid fallback = %#v, want %q", got, wantDeviceUUID)
	}
	ctx.State.RandomSeed = "seed-a"
	globals["MQQ_SP_DEVICETOKEN_DID_DEVICEIDUUID_202207072241"] = "uuid-global|9.1.16"
	if got := handler(ctx).Value; got != "uuid-global|9.1.16" {
		t.Fatalf("device uuid global = %#v", got)
	}

	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "write1-wvuuid-V001")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	if got := handler(ctx).Value; got != profile.DeterministicUUID("mmkv-wvuuid:seed-a") {
		t.Fatalf("wvuuid seeded = %#v", got)
	}
	ctx.State.RandomSeed = ""
	if got := handler(ctx).Value; got != profile.DefaultWVUUID {
		t.Fatalf("wvuuid fallback = %#v", got)
	}
	ctx.State.RandomSeed = "seed-a"
	globals["write1-wvuuid-V001"] = "wv-global"
	if got := handler(ctx).Value; got != "wv-global" {
		t.Fatalf("wvuuid global = %#v", got)
	}

	for _, tc := range []struct {
		key  string
		want string
	}{
		{key: "o3_sign_duration_20251016", want: "100"},
		{key: "o3_sign_enable_20251016", want: "1"},
		{key: "o3_sign_sample_20251016", want: "9000"},
		{key: "v_c_d_t_t_202521291719", want: "3"},
	} {
		key = vm.NewObject(vm.ResolveClass("java/lang/String"), tc.key)
		ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
		if got := handler(ctx).Value; got != tc.want {
			t.Fatalf("mmKVValue(%s) = %#v, want %q", tc.key, got, tc.want)
		}
	}

	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "unexpected")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	assertPanics(t, func() { handler(ctx) })
	if !vm.ExceptionCheck() {
		t.Fatal("unsupported mmKVValue should set pending exception")
	}
	vm.ExceptionClear()
	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "o3_switch_XXSignPerfTest")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	assertPanics(t, func() { handler(ctx) })
	if !vm.ExceptionCheck() {
		t.Fatal("qsec-only key through mmKVValue should set pending exception")
	}
	vm.ExceptionClear()

	qsec, ok := registry.StaticObject("com/tencent/mobileqq/dt/app/Dtc->mmQsecKVValue(Ljava/lang/String;)Ljava/lang/String;")
	if !ok {
		t.Fatal("missing mmQsecKVValue handler")
	}
	for _, tc := range []struct {
		key  string
		want string
	}{
		{key: "o3_switch_XXSignPerfTest", want: ""},
		{key: "o3_switch_31", want: ""},
		{key: "bootrecord@202407251547", want: ""},
		{key: "HighReliabilityReporterCache", want: ""},
		{key: "QSEC.P.CONFIG.module.20240618", want: "0"},
		{key: "ASSIST-LIST-20241209", want: "[]"},
		{key: "yyb_token_202507301625_1", want: ""},
	} {
		key = vm.NewObject(vm.ResolveClass("java/lang/String"), tc.key)
		ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
		if got := qsec(ctx).Value; got != tc.want {
			t.Fatalf("mmQsecKVValue(%s) = %#v, want %q", tc.key, got, tc.want)
		}
	}
	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "unexpected")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	assertPanics(t, func() { qsec(ctx) })
	if !vm.ExceptionCheck() {
		t.Fatal("unsupported mmQsecKVValue should set pending exception")
	}
	vm.ExceptionClear()
	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "DeviceToken-APN-V001")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	assertPanics(t, func() { qsec(ctx) })
	if !vm.ExceptionCheck() {
		t.Fatal("mmkv-only key through mmQsecKVValue should set pending exception")
	}
	vm.ExceptionClear()
}

func TestMMKVTimeDerivedBranchesUseEpoch(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	ctx := &CallContext{
		VM:    vm,
		State: &State{EpochMS: 1673390476000},
	}
	mmkv, ok := registry.StaticObject("com/tencent/mobileqq/dt/app/Dtc->mmKVValue(Ljava/lang/String;)Ljava/lang/String;")
	if !ok {
		t.Fatal("missing mmKVValue handler")
	}
	qsec, ok := registry.StaticObject("com/tencent/mobileqq/dt/app/Dtc->mmQsecKVValue(Ljava/lang/String;)Ljava/lang/String;")
	if !ok {
		t.Fatal("missing mmQsecKVValue handler")
	}
	for _, key := range []string{"SensorList-20231221", "FONT-LIST-20231221"} {
		keyObj := vm.NewObject(vm.ResolveClass("java/lang/String"), key)
		ctx.Args = dvm.NewVaList(vm, []uint64{uint64(keyObj)})
		if got := mmkv(ctx).Value; got != "bbf3f15dfbffedcac3030fbd619f64e5" {
			t.Fatalf("mmKVValue(%s) = %#v", key, got)
		}
		if got := qsec(ctx).Value; got != "bbf3f15dfbffedcac3030fbd619f64e5" {
			t.Fatalf("mmQsecKVValue(%s) = %#v", key, got)
		}
	}

	keyObj := vm.NewObject(vm.ResolveClass("java/lang/String"), "SYSTEM_STARTTIME-20240104")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(keyObj)})
	if got := mmkv(ctx).Value; got != "1673390326000" {
		t.Fatalf("mmKVValue system start = %#v", got)
	}
	if got := qsec(ctx).Value; got != "1673379024581" {
		t.Fatalf("mmQsecKVValue system start = %#v", got)
	}

	ctx.State.EpochMS = 0
	if got := mmkv(ctx).Value; got != "1673390376000" {
		t.Fatalf("zero epoch fallback = %#v", got)
	}
}

func TestDeepSleepDetectorUsesRandomSeed(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	handler, ok := registry.StaticObject("com/tencent/mobileqq/fe/utils/DeepSleepDetector->getCheckResult()Ljava/lang/String;")
	if !ok {
		t.Fatal("missing DeepSleepDetector handler")
	}
	ctx := &CallContext{VM: vm, State: &State{}}
	if got := handler(ctx).Value; got != "0.05" {
		t.Fatalf("default deep sleep = %#v", got)
	}
	ctx.State.RandomSeed = "seed-a"
	if got := handler(ctx).Value; got != "0.031" {
		t.Fatalf("seeded deep sleep = %#v", got)
	}
	ctx.State.RandomSeed = "seed-b"
	if got := handler(ctx).Value; got != "0.078" {
		t.Fatalf("second seeded deep sleep = %#v", got)
	}
}

func TestDtcDeviceInfoHandlersMatchKotlin(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	globals := map[string]any{"uin": int64(10086)}
	ctx := &CallContext{
		VM: vm,
		State: &State{
			UIN:       "10000",
			AndroidID: "FA88CA2833F243C5",
			GetGlobal: func(key string) (any, bool) {
				value, ok := globals[key]
				return value, ok
			},
		},
	}

	cases := map[string]string{
		"com/tencent/mobileqq/dt/app/Dtc->getNetworkInterfaceNames()Ljava/lang/String;":         "rmnet_data0,dummy0,wlan0,lo",
		"com/tencent/mobileqq/dt/app/Dtc->getBluetoothInfo()Ljava/lang/String;":                 "",
		"com/tencent/mobileqq/dt/app/Dtc->getLoginUins(Ljava/lang/String;)Ljava/lang/String;":   "10086",
		"com/tencent/mobileqq/dt/app/Dtc->getDisplayInfo(Ljava/lang/String;)Ljava/lang/String;": "",
		"com/tencent/mobileqq/dt/app/Dtc->getAndroidID(Ljava/lang/String;)Ljava/lang/String;":   "FA88CA2833F243C5",
	}
	for signature, want := range cases {
		handler, ok := registry.StaticObject(signature)
		if !ok {
			t.Fatalf("missing handler %s", signature)
		}
		if got := handler(ctx).Value; got != want {
			t.Fatalf("%s = %#v, want %q", signature, got, want)
		}
	}
}

func TestSignStackTraceUsesKotlinVersionClassBranch(t *testing.T) {
	call := "sign"
	ctx := &CallContext{State: &State{
		Version: "9.1.16",
		Call: func() string {
			return call
		},
	}}
	frames, ok := stackTraceForCall(ctx)
	if !ok {
		t.Fatal("sign stack should be supported")
	}
	if got := frames[5].ClassName; got != "com.tencent.mobileqq.msf.core.d0.a" {
		t.Fatalf("new sign stack frame = %q", got)
	}

	ctx.State.Version = "9.0.65"
	frames, ok = stackTraceForCall(ctx)
	if !ok {
		t.Fatal("sign stack should be supported")
	}
	if got := frames[5].ClassName; got != "com.tencent.mobileqq.msf.core.a0.a" {
		t.Fatalf("base sign stack frame = %q", got)
	}
	ctx.State.Version = "8.9.99"
	frames, ok = stackTraceForCall(ctx)
	if !ok {
		t.Fatal("sign stack should be supported")
	}
	if got := frames[5].ClassName; got != "com.tencent.mobileqq.msf.core.a0.a" {
		t.Fatalf("old sign stack frame = %q", got)
	}
}

func TestStackTraceRejectsUnknownCallLikeKotlin(t *testing.T) {
	ctx := &CallContext{State: &State{Call: func() string { return "" }}}
	if frames, ok := stackTraceForCall(ctx); ok || frames != nil {
		t.Fatalf("unknown stack call should be unsupported: frames=%+v ok=%v", frames, ok)
	}

	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	handler, ok := registry.Object("java/lang/Thread->getStackTrace()[Ljava/lang/StackTraceElement;")
	if !ok {
		t.Fatal("missing getStackTrace handler")
	}
	assertPanics(t, func() { handler(&CallContext{VM: vm, State: ctx.State}) })
	if !vm.ExceptionCheck() {
		t.Fatal("unknown stack call should set a pending exception")
	}
}

func TestVersionGreaterThan(t *testing.T) {
	if !versionGreaterThan("9.1.16", "9.0.65") {
		t.Fatal("expected 9.1.16 > 9.0.65")
	}
	if versionGreaterThan("9.0.65", "9.0.65") {
		t.Fatal("expected equal versions to be false")
	}
	if versionGreaterThan("8.9.99", "9.0.65") {
		t.Fatal("expected 8.9.99 <= 9.0.65")
	}
	if !versionGreaterThan("9.0.66", "9.0.65") {
		t.Fatal("expected patch comparison")
	}
}

func TestKotlinKVSaveHandlersRoundTrip(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	globals := map[string]any{}
	ctx := &CallContext{
		VM: vm,
		State: &State{
			SetGlobal: func(key string, value any) { globals[key] = value },
			GetGlobal: func(key string) (any, bool) {
				value, ok := globals[key]
				return value, ok
			},
		},
	}

	key := vm.NewObject(vm.ResolveClass("java/lang/String"), "hello")
	value := vm.NewObject(vm.ResolveClass("java/lang/String"), "world")
	save, _ := registry.StaticVoid("com/tencent/mobileqq/dt/app/Dtc->mmKVSaveValue(Ljava/lang/String;Ljava/lang/String;)V")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key), uint64(value)})
	save(ctx)
	if got := globals["hello"]; got != "world" {
		t.Fatalf("mmKVSaveValue = %#v", got)
	}

	qkey := vm.NewObject(vm.ResolveClass("java/lang/String"), "bytes")
	qvalue := vm.NewObject(vm.ResolveClass("[B"), []byte{1, 2, 3})
	saveBytes, _ := registry.StaticVoid("com/tencent/mobileqq/dt/app/Dtc->mmKVQsecSaveValue(Ljava/lang/String;[B)V")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(qkey), uint64(qvalue)})
	saveBytes(ctx)
	readBytes, _ := registry.StaticObject("com/tencent/mobileqq/dt/app/Dtc->mmQsecKVValueBytes(Ljava/lang/String;)[B")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(qkey)})
	out := readBytes(ctx)
	if got := out.Value.([]byte); len(got) != 3 || got[0] != 1 || got[1] != 2 || got[2] != 3 {
		t.Fatalf("mmQsecKVValueBytes = %#v", got)
	}
}

func TestFEBoundTransformUsesInjectedTransformer(t *testing.T) {
	registry := NewDefaultRegistry()
	handler, ok := registry.StaticObject("com/tencent/mobileqq/dt/model/FEBound->transform(I[B)[B")
	if !ok {
		t.Fatal("missing FEBound transform handler")
	}
	vm := dvm.NewVM()
	input := vm.NewObject(vm.ResolveClass("[B"), []byte{0x01, 0x02})
	globals := map[string]any{}
	ctx := &CallContext{
		VM:   vm,
		Args: dvm.NewVaList(vm, []uint64{1, uint64(input)}),
		State: &State{
			Version: "9.1.16",
			Transform: func(mode int32, data []byte) []byte {
				if mode != 1 {
					t.Fatalf("mode = %d, want 1", mode)
				}
				if string(data) != string([]byte{0x01, 0x02}) {
					t.Fatalf("data = %x", data)
				}
				return []byte{0xa0, 0xb0}
			},
			SetGlobal: func(key string, value any) { globals[key] = value },
		},
	}

	out := handler(ctx)
	if got := out.Value.([]byte); string(got) != string([]byte{0xa0, 0xb0}) {
		t.Fatalf("transform output = %x", got)
	}
	if got := globals["FEBound.transform.inputHex"]; got != "0102" {
		t.Fatalf("input global = %#v", got)
	}
}
