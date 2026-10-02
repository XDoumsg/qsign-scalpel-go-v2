package runtime

import (
	cryptoRand "crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/emulator"
	"io"
	"os"
	"path/filepath"
	"qsign/internal/channel"
	"qsign/internal/env"
	"qsign/internal/febound"
	"qsign/internal/profile"
	"qsign/internal/qq"
	"strings"
	"sync"
)

//go:embed testdata/maps.txt
var embeddedMapsFixture string

type MissingFilesystemEnvironmentError struct {
	Path   string
	Reason string
}

func (e MissingFilesystemEnvironmentError) Error() string {
	if e.Reason == "" {
		return fmt.Sprintf("missing filesystem environment for %s", e.Path)
	}
	return fmt.Sprintf("missing filesystem environment for %s: %s", e.Path, e.Reason)
}

func throwMissingFilesystemEnvironment(path string, reason string) {
	panic(MissingFilesystemEnvironmentError{Path: path, Reason: reason})
}

func (r *QSecRuntime) GetXwDebugID(uin string) ([]byte, error) {
	defer r.beginMemoryPatternStage("get-xw-debug-id")()
	ref := r.NewObjectRef("com/tencent/mobileqq/qsec/qsecurity/QSec", nil, true)
	ret, err := r.Emu.CallNativeInstance(
		ref,
		"com/tencent/mobileqq/qsec/qsecurity/QSec",
		"getXwDebugID",
		"(Ljava/lang/String;)[B",
		emulator.ArgString(uin),
	)
	if err != nil {
		return nil, err
	}
	return r.nativeByteResult(ret, "QSec.getXwDebugID")
}

func (r *QSecRuntime) ByteData(req qq.ByteDataRequest) ([]byte, error) {
	defer r.beginMemoryPatternStage("byte-data")()
	contextRef := r.NewObjectRef("android/content/Context", nil, true)
	if r.Emu.HasNativeMethod("com/tencent/mobileqq/qsec/qsecprotocol/ByteData", "getByte", "(Landroid/content/Context;Ljava/lang/Object;)[B") {
		ref := r.NewObjectRef("com/tencent/mobileqq/qsec/qsecprotocol/ByteData", nil, true)
		argsRef := r.byteDataArgs(req)
		ret, err := r.Emu.CallNativeInstance(
			ref,
			"com/tencent/mobileqq/qsec/qsecprotocol/ByteData",
			"getByte",
			"(Landroid/content/Context;Ljava/lang/Object;)[B",
			emulator.ArgRef(contextRef),
			emulator.ArgRef(argsRef),
		)
		if err != nil {
			return nil, err
		}
		return r.nativeByteResult(ret, "ByteData.getByte")
	}
	ref := r.NewObjectRef("com/tencent/secprotocol/ByteData", nil, true)
	argsRef := r.byteDataArgs(req)
	ret, err := r.Emu.CallNativeInstance(
		ref,
		"com/tencent/secprotocol/ByteData",
		"getByte",
		"(Landroid/content/Context;JJJJLjava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)[B",
		emulator.ArgRef(contextRef),
		emulator.ArgLong(1),
		emulator.ArgLong(0),
		emulator.ArgLong(0),
		emulator.ArgLong(0),
		emulator.ArgRef(argsRef),
		emulator.ArgString(""),
		emulator.ArgString(req.UIN),
		emulator.ArgBytes(req.Salt),
	)
	if err != nil {
		return nil, err
	}
	return r.nativeByteResult(ret, "ByteData.getByte")
}

func (r *QSecRuntime) byteDataArgs(req qq.ByteDataRequest) dvm.Ref {
	guid := req.GUID
	if guid == "" {
		guid = r.Env.GUID
	}
	args := []string{"1", "1", req.UIN, req.Data, guid, "0", "", "init", r.Env.PackageName() + ":MSF"}
	return r.VM.NewObject(r.VM.ResolveClass("[Ljava/lang/String;"), args)
}

func (r *QSecRuntime) nativeByteResult(ret uint64, name string) ([]byte, error) {
	obj := r.Emu.NativeObject(ret)
	if obj == nil {
		return nil, fmt.Errorf("%s returned null", name)
	}
	data, ok := obj.Value.([]byte)
	if !ok {
		return nil, fmt.Errorf("%s returned unexpected object %T", name, obj.Value)
	}
	out := make([]byte, len(data))
	copy(out, data)
	return out, nil
}

func stringListValue(value any, name string) ([]string, error) {
	switch typed := value.(type) {
	case []string:
		out := make([]string, len(typed))
		copy(out, typed)
		return out, nil
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			switch v := item.(type) {
			case string:
				out = append(out, v)
			case *dvm.Object:
				text, ok := v.Value.(string)
				if !ok {
					return nil, fmt.Errorf("%s returned non-string item %T", name, v.Value)
				}
				out = append(out, text)
			default:
				return nil, fmt.Errorf("%s returned non-string item %T", name, item)
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%s returned unexpected object %T", name, value)
	}
}

func (r *QSecRuntime) storeEstData(data []byte) {
	if r == nil || r.Global == nil {
		return
	}
	copied := make([]byte, len(data))
	copy(copied, data)
	r.Global.Set("est_data", copied)
}

func feboundTransform(opts Options) func(mode int32, data []byte) []byte {
	kRoot := filepath.Join(opts.RepoRoot)
	transformer, err := febound.Load(opts.Config.DTConfigPath(kRoot, opts.Protocol))
	if err != nil {
		return nil
	}
	return transformer.Transform
}

func FileResolver(opts FileResolverOptions, randomTracker func(RandomRead)) func(string) ([]byte, bool, error) {
	var randomOffset uint64
	emit := func(path string, handled bool, data []byte, err error) {
		if opts.Trace == nil {
			return
		}
		errText := ""
		if err != nil {
			errText = err.Error()
		}
		opts.Trace.Emit("FileResolver", "resolve", map[string]any{
			"path":    path,
			"handled": handled,
			"success": handled && err == nil,
			"size":    len(data),
			"error":   errText,
		})
	}
	return func(path string) ([]byte, bool, error) {
		resolve := func(data []byte, handled bool, err error) ([]byte, bool, error) {
			emit(path, handled, data, err)
			return data, handled, err
		}
		switch path {
		case "/dev/urandom":
			if opts.AllowUrandom != nil && !opts.AllowUrandom() {
				errno := opts.UrandomErrno
				if errno == 0 {
					errno = 2
				}
				errPath := opts.UrandomErrPath
				if errPath == "" {
					errPath = path
				}
				return resolve(nil, true, emulator.FileError(errno, errPath))
			}
			if opts.UrandomFallback {
				return resolve(nil, false, nil)
			}
			offset := randomOffset
			data, pinned, err := randomBytes(profile.RandomReadSize, opts.RandomSeed, offset)
			if err != nil {
				return resolve(nil, true, err)
			}
			randomOffset += uint64(len(data))
			if randomTracker != nil {
				randomTracker(newRandomRead(path, data, opts.RandomSeed, pinned, offset))
			}
			return resolve(data, true, nil)
		case "/proc/cpuinfo":
			return resolve(profile.RuntimeCPUInfo(), true, nil)
		case "/proc/meminfo":
			return resolve(profile.RuntimeMemInfo(), true, nil)
		case "/proc/self/status":
			return resolve(profile.RuntimeProcStatus(0), true, nil)
		case "/proc/self/maps":
			if data, ok := mapsFixture(opts); ok {
				return resolve(data, true, nil)
			}
			throwMissingFilesystemEnvironment(path, "qsign/internal/runtime/testdata/maps.txt is required")
		case "/proc/stat":
			return resolve(profile.RuntimeProcStat(), true, nil)
		case "/proc/mounts":
			return resolve(profile.RuntimeProcMounts(), true, nil)
		case "/sys/devices/soc0/serial_number":
			return resolve(profile.RuntimeSOCSerialNumber(), true, nil)
		case "/proc/sys/kernel/random/boot_id":
			return resolve(profile.RuntimeBootID(""), true, nil)
		case "/proc/self/attr/prev":
			return resolve(profile.RuntimeSELinuxPreviousContext(), true, nil)
		case "/proc/self/cmdline", "/proc/stat/cmdline":
			return resolve(profile.RuntimeCmdline(opts.Env.PackageName()), true, nil)
		}
		if isProcPIDCmdline(path) {
			return resolve(profile.RuntimeCmdline(opts.Env.PackageName()), true, nil)
		}
		if profile.RuntimeNullFile(path) {
			return resolve([]byte{}, true, nil)
		}
		if data, ok, err := realFileMapping(opts, path); ok {
			return resolve(data, true, err)
		}
		if data, ok := profile.RuntimeCPUFreq(path); ok {
			return resolve(data, true, nil)
		}
		if strings.Contains(path, "star_est.xml") {
			return resolve(profile.RuntimeStarESTXML(), true, nil)
		}
		if errno, ok := profile.RuntimeFailureErrno(path); ok {
			return resolve(nil, true, emulator.FileError(errno, path))
		}
		if errno, ok := profile.RuntimeDataUserErrno(path); ok {
			return resolve(nil, true, emulator.FileError(errno, path))
		}
		if errno, ok := profile.RuntimeDataDataErrno(opts.Env.PackageName(), path); ok {
			return resolve(nil, true, emulator.FileError(errno, path))
		}
		if strings.Contains(path, "system_android_l2") || strings.Contains(path, "android_lq") {
			return resolve(profile.RuntimeQSecDataFile(), true, nil)
		}
		if profile.RuntimeEmptyReadablePath(opts.Env.PackageName(), path) {
			return resolve([]byte{}, true, nil)
		}
		if shouldFailFastUnresolvedPath(opts.Env.PackageName(), path) {
			throwMissingFilesystemEnvironment(path, "path is in a modeled Android namespace but no resolver supplied it")
		}
		return resolve(nil, false, nil)
	}
}

func shouldFailFastUnresolvedPath(packageName string, path string) bool {
	if packageName == "" {
		packageName = profile.DefaultPackageName
	}
	return isPackageInstallPath(packageName, path) ||
		strings.HasPrefix(path, "/data/data/"+packageName+"/")
}

func isPackageInstallPath(packageName string, guest string) bool {
	if !strings.HasPrefix(guest, "/data/app/") {
		return false
	}
	return strings.Contains(guest, "/"+packageName+"-")
}

func isProcPIDCmdline(path string) bool {
	if !strings.HasPrefix(path, "/proc/") || !strings.HasSuffix(path, "/cmdline") {
		return false
	}
	pid := strings.TrimSuffix(strings.TrimPrefix(path, "/proc/"), "/cmdline")
	if pid == "" {
		return false
	}
	for _, ch := range pid {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

func realFileMapping(opts FileResolverOptions, guest string) ([]byte, bool, error) {
	repoRoot := opts.RepoRoot
	if repoRoot == "" {
		repoRoot = ".."
	}
	kRoot := filepath.Join(repoRoot)
	commonFiles := commonFilesPath(opts, kRoot)
	if guest == profile.APKPath(opts.Env.PackageName()) {
		return readRequiredGuestFile(commonFiles, "dummy.apk", guest)
	}
	if guest == profile.NativeLibraryDir(opts.Env.PackageName())+"/libfekit.so" {
		data, err := readFixtureFile(coreLibraryFilePath(opts, kRoot, "libfekit.so"))
		return data, true, err
	}
	if guest == "/data/misc/zoneinfo/current/tzdata" || guest == "/system/usr/share/zoneinfo/tzdata" {
		return readRequiredGuestFile(commonFiles, "tzdata", guest)
	}
	if opts.Config == nil {
		return nil, false, nil
	}
	switch guest {
	case profile.NativeLibraryDir(opts.Env.PackageName()) + "/libwtecdh.so":
		data, err := readFixtureFile(coreLibraryFilePath(opts, kRoot, "libwtecdh.so"))
		if err == nil {
			return data, true, nil
		}
		return profile.RuntimeELFStub(), true, nil
	case "/system/lib/libc.so":
		return readGuestFile(commonFiles, "libc.so", guest)
	case "/system/bin/sh":
		return readGuestFile(commonFiles, "sh", guest)
	case "/system/bin/ls":
		return readGuestFile(commonFiles, "ls", guest)
	default:
		return nil, false, nil
	}
}

func commonFilesPath(opts FileResolverOptions, kRoot string) string {
	if opts.Config != nil && opts.Config.CommonFiles != "" {
		return opts.Config.CommonFilesPath(kRoot)
	}
	return filepath.Join(kRoot, "qsign", "library", "common")
}

// fixtureFileCache memoizes the bundled guest-fixture files that the resolver
// hands to the emulator.
//
// These are large and immutable for the lifetime of the process: libfekit.so is
// ~12 MB and the guest reads it in 4 KB chunks. The resolver is consulted on
// every path lookup the guest performs, so re-reading the file each time costs a
// full disk read plus a fresh allocation for content that cannot have changed.
// A guest that stats and opens the same library repeatedly would otherwise pay
// that cost once per lookup.
//
// The key includes size and modification time, so a file that is replaced while
// the process runs is re-read rather than served stale.
type fixtureFileCacheEntry struct {
	data    []byte
	size    int64
	modTime int64
}

var (
	fixtureFileCacheMu sync.Mutex
	fixtureFileCache   = map[string]fixtureFileCacheEntry{}
)

// readFixtureFile returns the contents of a bundled fixture file, reusing a
// previously read copy when the file on disk has not changed.
//
// The returned slice is shared: callers must treat it as read-only. The emulator
// copies what it hands to the guest, so sharing the backing array is safe.
func readFixtureFile(host string) ([]byte, error) {
	info, err := os.Stat(host)
	if err != nil {
		return nil, err
	}
	size, modTime := info.Size(), info.ModTime().UnixNano()

	fixtureFileCacheMu.Lock()
	if entry, ok := fixtureFileCache[host]; ok && entry.size == size && entry.modTime == modTime {
		fixtureFileCacheMu.Unlock()
		return entry.data, nil
	}
	fixtureFileCacheMu.Unlock()

	data, err := os.ReadFile(host)
	if err != nil {
		return nil, err
	}

	fixtureFileCacheMu.Lock()
	fixtureFileCache[host] = fixtureFileCacheEntry{data: data, size: size, modTime: modTime}
	fixtureFileCacheMu.Unlock()
	return data, nil
}

func coreLibraryFilePath(opts FileResolverOptions, kRoot string, name string) string {
	protocolPath := opts.Protocol.Path
	if protocolPath == "" {
		protocolPath = opts.Env.Protocol.Path
	}
	return filepath.Join(kRoot, "qsign", protocolPath, name)
}

func readRequiredGuestFile(dir string, name string, guest string) ([]byte, bool, error) {
	host := filepath.Join(dir, name)
	data, err := readFixtureFile(host)
	if err == nil {
		return data, true, nil
	}
	throwMissingFilesystemEnvironment(guest, fmt.Sprintf("required host file %s: %v", host, err))
	return nil, true, emulator.FileError(profile.ErrnoENOENT, guest)
}

func readGuestFile(dir string, name string, guest string) ([]byte, bool, error) {
	host := filepath.Join(dir, name)
	data, err := readFixtureFile(host)
	if err == nil {
		return data, true, nil
	}
	throwMissingFilesystemEnvironment(guest, fmt.Sprintf("required host file %s: %v", host, err))
	return nil, true, emulator.FileError(profile.ErrnoENOENT, guest)
}

func mapsFixture(opts FileResolverOptions) ([]byte, bool) {
	return parseMapsFixture(embeddedMapsFixture, "embedded qsign/internal/runtime/testdata/maps.txt")
}

func parseMapsFixture(text string, source string) ([]byte, bool) {
	body := strings.TrimSpace(text)
	if body == "" {
		throwMissingFilesystemEnvironment("/proc/self/maps", fmt.Sprintf("invalid maps fixture %s: empty", source))
	}
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimLeft(line, " \t")
	}
	return []byte(strings.Join(lines, "\n") + "\n"), true
}

func DirResolver(envData env.Data, pid ...int) func(string) ([]emulator.DirEntry, bool, error) {
	runtimePID := 0
	if len(pid) > 0 {
		runtimePID = pid[0]
	}
	return func(path string) ([]emulator.DirEntry, bool, error) {
		entries, ok := profile.RuntimeDirEntries(envData.PackageName(), runtimePID, path)
		if !ok {
			return nil, false, nil
		}
		out := make([]emulator.DirEntry, len(entries))
		for i, entry := range entries {
			out[i] = emulator.DirEntry{Name: entry.Name, Dir: entry.Dir}
		}
		return out, true, nil
	}
}

func deterministicRandom(size int, randomSeed string, offset uint64) []byte {
	seed := []byte(randomSeed)
	if len(seed) == 0 {
		seed = []byte(profile.DefaultRandomSeed)
	}
	out := make([]byte, size)
	for i := range out {
		pos := offset + uint64(i)
		out[i] = seed[int(pos%uint64(len(seed)))] ^ byte(pos*31)
	}
	return out
}

func randomBytes(size int, randomSeed string, offset uint64) ([]byte, bool, error) {
	if randomSeed != "" {
		return deterministicRandom(size, randomSeed, offset), true, nil
	}
	out := make([]byte, size)
	if _, err := io.ReadFull(cryptoRand.Reader, out); err != nil {
		return nil, false, fmt.Errorf("read random entropy: %w", err)
	}
	return out, false, nil
}

func newRandomRead(path string, data []byte, seed string, pinned bool, offset uint64) RandomRead {
	sum := sha256.Sum256(data)
	prefixSize := 32
	if len(data) < prefixSize {
		prefixSize = len(data)
	}
	return RandomRead{
		Path:   path,
		Size:   len(data),
		Seed:   seed,
		Pinned: pinned,
		Offset: offset,
		SHA256: hex.EncodeToString(sum[:]),
		Prefix: hex.EncodeToString(data[:prefixSize]),
	}
}

func PropertyProvider(envData env.Data) func(string) (string, bool) {
	props := profile.AndroidProperties()
	return func(key string) (string, bool) {
		value, ok := props[key]
		return value, ok
	}
}

func seedGlobal(global *GlobalStore, envData env.Data) {
	global.Set("PACKET", []channel.SsoPacket{})
	global.Set("qimei36", strings.ToLower(envData.Qimei36))
	global.Set("guid", strings.ToLower(envData.GUID))
	global.Set("uin", fmt.Sprintf("%d", envData.UIN))
}

func applyClassLookupStrategy(emu *emulator.Emulator, packageName string) {
	if emu == nil {
		return
	}
	allow, deny := classLookupLists(packageName)
	emu.SetFoundClassFilter(allow)
	emu.SetNotFoundClasses(deny)
}

func classLookupLists(packageName string) ([]string, []string) {
	switch packageName {
	case profile.DefaultPackageName, "com.tencent.tim":
		return ClassAllowList(), nil
	default:
		return nil, NotFoundClasses()
	}
}
