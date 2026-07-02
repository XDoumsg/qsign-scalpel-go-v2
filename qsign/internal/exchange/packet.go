package exchange

const (
	PrefixNone          Prefix = 0
	PrefixUint8         Prefix = 0b0010
	PrefixUint16        Prefix = 0b0100
	PrefixUint32        Prefix = 0b1000
	PrefixIncludeLength Prefix = 0b0001

	DefaultAppID = 537217916
)

type Prefix int

type CipherFunc func([]byte) ([]byte, error)

type SSOResponse struct {
	RetCode  int32
	Command  string
	Response []byte
	Sequence int32
	Extra    string
}

type SSORequest struct {
	Command   string
	Payload   []byte
	Sequence  int32
	AppID     int32
	AndroidID string
	Reserve   []byte
}

type SSOHeader struct {
	Sequence  int32
	AppID     int32
	Command   string
	AndroidID string
	Reserve   []byte
}

type reader struct {
	data []byte
	off  int
}
