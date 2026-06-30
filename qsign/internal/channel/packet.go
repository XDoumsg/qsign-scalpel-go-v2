package channel

type SsoPacket struct {
	Cmd        string
	DataHex    string
	CallbackID int64
}
