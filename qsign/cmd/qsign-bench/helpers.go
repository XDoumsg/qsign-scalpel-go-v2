package main

import (
	"encoding/hex"

	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/profile"
	"qsign/internal/sign"
)

// envDataFor mirrors smokeInput.Env so the benchmark session is configured
// exactly like the smoke tool's.
func envDataFor(defaults profile.SmokeInputProfile, protocol config.Protocol) env.Data {
	return env.Data{
		UIN:       defaults.UIN,
		AndroidID: defaults.AndroidID,
		GUID:      defaults.GUID,
		Qimei36:   defaults.Qimei36,
		Protocol:  protocol,
	}
}

// signRequest mirrors smokeInput.SignRequest.
func signRequest(defaults profile.SmokeInputProfile, protocol config.Protocol) (sign.Request, error) {
	buffer, err := hex.DecodeString(defaults.BufferHex)
	if err != nil {
		return sign.Request{}, err
	}
	return sign.Request{
		Qua:    protocol.Qua,
		Cmd:    defaults.Cmd,
		Buffer: buffer,
		Seq:    defaults.Seq,
		UIN:    defaults.SignUIN,
	}, nil
}
