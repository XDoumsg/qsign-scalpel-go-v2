package env

import (
	"qsign/internal/config"
	"qsign/internal/profile"
)

type Data struct {
	UIN       int64
	AndroidID string
	GUID      string
	Qimei36   string
	ClientIP  string
	Protocol  config.Protocol
}

func (d Data) Qua() string {
	return d.Protocol.Qua
}

func (d Data) Version() string {
	return d.Protocol.Version
}

func (d Data) Code() string {
	return d.Protocol.Code
}

func (d Data) PackageName() string {
	if d.Protocol.PackageName == "" {
		return profile.DefaultPackageName
	}
	return d.Protocol.PackageName
}

func (d Data) AppID() int {
	return d.Protocol.AppID
}
