package profile

import guestprofile "github.com/sisi0318/gonidbg/profile"

const (
	DefaultPackageName          = "com.tencent.mobileqq"
	PackageUID                  = guestprofile.PackageUID
	DefaultPID                  = guestprofile.DefaultPID
	DefaultPPID                 = guestprofile.DefaultPPID
	ErrnoENOENT                 = 2
	ErrnoEACCES                 = 13
	DefaultQSignVersion         = "9.3.70"
	ReportVersion               = "6.100.248"
	ReportAndroidOS             = guestprofile.ReportAndroidOS
	ReportBrand                 = guestprofile.ReportBrand
	ReportModel                 = guestprofile.ReportModel
	RandomReadSize              = 8192
	BuildSDKInt                 = guestprofile.BuildSDKInt
	ApplicationTargetSDKVersion = guestprofile.ApplicationTargetSDKVersion
	DefaultRandomSeed           = "qsign-go-deterministic-urandom-seed-0123456789"
	DefaultBootID               = "64c3a6bf-137c-4736-aaf0-c9686ab91c3f"
	QSecSignatureMD5            = "90721E0B3A587F77503B6ABEDD960C2E"
	DefaultDeviceUUID           = "00000000-0000-4000-8000-000000000001"
	DefaultWVUUID               = "00000000-0000-4000-8000-000000000002"
	MMKVStartOffsetMS           = int64(150000)
	QSecStartOffsetMS           = int64(11451419)
	DefaultTimeMD5Hex           = "bbf3f15dfbffedcac3030fbd619f64e5"
	EnvVerbose                  = "QSIGN_VERBOSE"
	EnvEpoch                    = "QSIGN_EPOCH"
	EnvRandomSeed               = "QSIGN_RANDOM_SEED"
	EnvUID                      = "QSIGN_UID"
	EnvPID                      = "QSIGN_PID"
	EnvPPID                     = "QSIGN_PPID"
)

type RuntimeControls struct {
	Verbose    bool
	Epoch      int64
	RandomSeed string
	UID        int32
	PID        int
	PPID       int
}

type SmokeInputProfile struct {
	UIN       int64
	AndroidID string
	GUID      string
	Qimei36   string
	Cmd       string
	BufferHex string
	Seq       int32
	SignUIN   string
}

type DirEntry struct {
	Name string
	Dir  bool
}

type DTCProfile struct {
	AppVersionName string
	AppVersionCode string
	AppInstallTime string
	Density        string
	FontDPI        string
	ScreenSize     string
	Storage        string
	IME            string
	UID            string
	BatteryCap     string
	PluginInfo     string
}

type QSecEstProfile struct {
	PackageName string
	Version     string
	Code        string
	EpochMS     int64
	RandomSeed  string
}
