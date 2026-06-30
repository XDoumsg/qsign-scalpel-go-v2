package exchange

import (
	"qsign/internal/proto"
	"qsign/internal/sign"
)

func BuildSSOReserve(result sign.Result) []byte {
	return proto.Marshal(
		proto.F(9, proto.Int32(0)),
		proto.F(11, proto.Int32(2052)),
		proto.F(12, proto.String("")),
		proto.F(14, proto.Int32(0)),
		proto.F(16, proto.String("")),
		proto.F(18, proto.Int32(0)),
		proto.F(19, proto.Int32(1)),
		proto.F(20, proto.Int32(1)),
		proto.F(21, proto.Int32(0)),
		proto.F(24, proto.Message{proto.F(1, proto.Bytes(result.Sign))}),
		proto.F(24, proto.Message{proto.F(2, proto.Bytes(result.Token))}),
		proto.F(24, proto.Message{proto.F(3, proto.Bytes(result.Extra))}),
		proto.F(26, proto.Int32(100)),
		proto.F(28, proto.Int32(3)),
	)
}
