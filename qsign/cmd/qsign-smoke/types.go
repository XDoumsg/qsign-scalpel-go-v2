package main

type smokeInput struct {
	Version    string `json:"version"`
	Qua        string `json:"qua"`
	UIN        int64  `json:"uin"`
	AndroidID  string `json:"androidId"`
	GUID       string `json:"guid"`
	Qimei36    string `json:"qimei36"`
	Cmd        string `json:"cmd"`
	BufferHex  string `json:"bufferHex"`
	Seq        int32  `json:"seq"`
	SignUIN    string `json:"signUin"`
	Epoch      int64  `json:"epoch,omitempty"`
	RandomSeed string `json:"randomSeed,omitempty"`
	UID        int32  `json:"uid,omitempty"`
}

type signJSON struct {
	Input   smokeInput   `json:"input"`
	OK      bool         `json:"ok"`
	Result  signResult   `json:"result"`
	Debug   debugJSON    `json:"debug,omitempty"`
	Packets []packetJSON `json:"packets"`
	Compare *comparison  `json:"compare,omitempty"`
}

type compactSignJSON struct {
	Input       smokeInput       `json:"input"`
	OK          bool             `json:"ok"`
	Result      signResult       `json:"result"`
	Debug       compactDebugJSON `json:"debug,omitempty"`
	Packets     []compactPacket  `json:"packets,omitempty"`
	PacketCount int              `json:"packetCount"`
	Compare     *comparison      `json:"compare,omitempty"`
}

type compactDebugJSON struct {
	DetectionSource  string            `json:"detectionSource,omitempty"`
	DetectionSummary *detectionSummary `json:"detectionSummary,omitempty"`
}

type bytesJSON struct {
	Input  smokeInput `json:"input"`
	OK     bool       `json:"ok"`
	Mode   string     `json:"mode"`
	Result byteResult `json:"result"`
	Debug  debugJSON  `json:"debug,omitempty"`
}

type byteResult struct {
	Hex    string `json:"hex"`
	Length int    `json:"length"`
}

type signResult struct {
	Sign            string `json:"sign"`
	Extra           string `json:"extra"`
	Token           string `json:"token"`
	HasNonEmptyPart bool   `json:"hasNonEmptyPart"`
}

type packetJSON struct {
	Cmd        string `json:"cmd"`
	DataHex    string `json:"dataHex"`
	CallbackID int64  `json:"callbackId"`
}

type compactPacket struct {
	Cmd        string `json:"cmd"`
	CallbackID int64  `json:"callbackId"`
	DataLength int    `json:"dataLength"`
	DataPrefix string `json:"dataPrefix,omitempty"`
}

type debugJSON struct {
	Detection                    any               `json:"detection,omitempty"`
	DetectionSource              string            `json:"detectionSource,omitempty"`
	DetectionSummary             *detectionSummary `json:"detectionSummary,omitempty"`
	FEBoundTransformInput        string            `json:"feBoundTransformInput,omitempty"`
	FEBoundTransformInputSummary *hexSummary       `json:"feBoundTransformInputSummary,omitempty"`
	EstDataSummary               *hexSummary       `json:"estDataSummary,omitempty"`
	EstInfo                      string            `json:"estInfo,omitempty"`
	EstInfoMatchesResult         *bool             `json:"estInfoMatchesResult,omitempty"`
	RandomReads                  any               `json:"randomReads,omitempty"`
}

type detectionSummary struct {
	CheckValByteLength int    `json:"checkValByteLength"`
	MemcpyKey          int    `json:"memcpyKey"`
	MemcpyIndex        int    `json:"memcpyIndex"`
	FeatureSuffix      string `json:"featureSuffix"`
	ExtractedHex       string `json:"extractedHex"`
	MaskVal            string `json:"maskVal,omitempty"`
	BitVal             string `json:"bitVal,omitempty"`
	CheckValPrefix     string `json:"checkValPrefix"`
}

type hexSummary struct {
	ByteLength int    `json:"byteLength"`
	SHA256     string `json:"sha256"`
	PrefixHex  string `json:"prefixHex"`
}

type comparison struct {
	BaselinePath        string                        `json:"baselinePath"`
	Matches             map[string]bool               `json:"matches"`
	Notes               []string                      `json:"notes"`
	PacketDiffs         []packetDiff                  `json:"packetDiffs,omitempty"`
	DetectionDiffs      map[string][2]string          `json:"detectionDiffs,omitempty"`
	DetectionFieldDiffs map[string]detectionFieldDiff `json:"detectionFieldDiffs,omitempty"`
	Baseline            *baselineCompare              `json:"baseline,omitempty"`
	Differences         map[string][2]string          `json:"differences,omitempty"`
}

type packetDiff struct {
	Index              int    `json:"index"`
	CmdMatches         bool   `json:"cmdMatches"`
	CallbackIDMatches  bool   `json:"callbackIdMatches"`
	DataMatches        bool   `json:"dataMatches"`
	BaselineDataLength int    `json:"baselineDataLength"`
	OutputDataLength   int    `json:"outputDataLength"`
	FirstDataDiffByte  int    `json:"firstDataDiffByte"`
	BaselineDataSHA256 string `json:"baselineDataSha256"`
	OutputDataSHA256   string `json:"outputDataSha256"`
	BaselineDataPrefix string `json:"baselineDataPrefix"`
	OutputDataPrefix   string `json:"outputDataPrefix"`
}

type detectionFieldDiff struct {
	BaselineLength     int    `json:"baselineLength"`
	OutputLength       int    `json:"outputLength"`
	BaselineByteLength int    `json:"baselineByteLength,omitempty"`
	OutputByteLength   int    `json:"outputByteLength,omitempty"`
	FirstDiffChar      int    `json:"firstDiffChar"`
	FirstDiffByte      *int   `json:"firstDiffByte,omitempty"`
	BaselineSHA256     string `json:"baselineSha256"`
	OutputSHA256       string `json:"outputSha256"`
	BaselinePrefix     string `json:"baselinePrefix"`
	OutputPrefix       string `json:"outputPrefix"`
	BaselineHex        bool   `json:"baselineHex"`
	OutputHex          bool   `json:"outputHex"`
}

type baselineCompare struct {
	Metadata *baselineMetadata `json:"metadata,omitempty"`
	Input    struct {
		Version string `json:"version"`
		Qua     string `json:"qua"`
	} `json:"input"`
	Result    signResult   `json:"result"`
	Detection any          `json:"detection"`
	Packets   []packetJSON `json:"packets"`
}

type baselineMetadata struct {
	GeneratedAtEpochMillis int64  `json:"generatedAtEpochMillis,omitempty"`
	GeneratedAtISO8601     string `json:"generatedAtIso8601,omitempty"`
}

type vmProbeRecord struct {
	Seq     uint64            `json:"seq"`
	Offset  string            `json:"offset"`
	PC      string            `json:"pc"`
	Regs    map[string]string `json:"regs"`
	CtxHits map[string]string `json:"ctxHits,omitempty"`
}

type vmTraceRecord struct {
	Seq     uint64               `json:"seq"`
	Event   uint64               `json:"event,omitempty"`
	Offset  string               `json:"offset"`
	PC      string               `json:"pc"`
	Current string               `json:"current"`
	Next    string               `json:"next"`
	X19     string               `json:"x19"`
	Regs    map[string]string    `json:"regs"`
	Ctx     map[string]string    `json:"ctx"`
	Derived map[string]string    `json:"derived,omitempty"`
	Mem     map[string]string    `json:"mem,omitempty"`
	Diff    map[string][2]string `json:"diff,omitempty"`
}

type vmRecordWrite struct {
	Seq     uint64            `json:"seq"`
	Event   uint64            `json:"event,omitempty"`
	Addr    string            `json:"addr"`
	Base    string            `json:"base"`
	Size    int               `json:"size"`
	Value   string            `json:"value"`
	PC      string            `json:"pc"`
	Handler string            `json:"handler,omitempty"`
	Type    string            `json:"type,omitempty"`
	Raw     string            `json:"raw,omitempty"`
	Regs    map[string]string `json:"regs,omitempty"`
	CtxHits map[string]string `json:"ctxHits,omitempty"`
	Deref   map[string]string `json:"deref,omitempty"`
}

var vmEventSeq uint64

type vmWatchTraceRecord struct {
	Seq     uint64            `json:"seq"`
	Event   uint64            `json:"event,omitempty"`
	Addr    string            `json:"addr"`
	Size    int               `json:"size"`
	Value   string            `json:"value"`
	PC      string            `json:"pc"`
	Watch   string            `json:"watch"`
	Range   [2]string         `json:"range"`
	Regs    map[string]string `json:"regs,omitempty"`
	Before  string            `json:"before,omitempty"`
	After   string            `json:"after,omitempty"`
	Overlap string            `json:"overlap,omitempty"`
	BaseOff string            `json:"baseOff,omitempty"`
}

type vmWatchRange struct {
	name  string
	base  uint64
	start uint64
	end   uint64
}
