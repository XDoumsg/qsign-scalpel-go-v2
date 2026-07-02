package api

import (
	"qsign/internal/channel"
	"qsign/internal/env"
	"qsign/internal/qq"
	"qsign/internal/session"
	"qsign/internal/sign"
)

type fakeSession struct {
	signReq   sign.Request
	energyReq qq.EnergyRequest
	byteReq   qq.ByteDataRequest
	xwUIN     string
}

type fakeSessionController struct {
	addVersion  string
	addCount    int
	initVersion string
	workers     map[string]int
	contains    bool
	registered  env.Data
	status      session.Status
}

type callbackSession struct {
	fakeSession
	signCalls      int
	packets        []channel.SsoPacket
	clearCalls     int
	setCalls       int
	nativeCmd      string
	nativeData     []byte
	nativeCallback int64
}

type fakePacketSender struct {
	sentCmd  string
	sentBody []byte
	closed   bool
}
