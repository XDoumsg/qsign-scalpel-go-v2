package compat

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
)

func EnergySaltHex(uin, guid, version, subCmd, mode string) (string, error) {
	salt, err := EnergySalt(uin, guid, version, subCmd, mode)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(salt), nil
}

func EnergySalt(uin, guid, version, subCmd, mode string) ([]byte, error) {
	if mode == "v2" {
		return EnergySaltV2(guid, version, subCmd)
	}
	return EnergySaltV1(uin, guid, version, subCmd)
}

func EnergySaltV1(uin, guid, version, subCmd string) ([]byte, error) {
	guidBytes, err := hex.DecodeString(guid)
	if err != nil {
		return nil, fmt.Errorf("invalid guid hex: %w", err)
	}
	if len(guidBytes) != 16 {
		return nil, fmt.Errorf("guid must decode to 16 bytes")
	}
	sub, err := strconv.ParseInt(subCmd, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid subCmd: %w", err)
	}
	versionBytes := []byte(version)
	if len(versionBytes) > 10 {
		return nil, fmt.Errorf("version is longer than 10 bytes")
	}
	uinValue, err := strconv.ParseUint(uin, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid uin: %w", err)
	}

	out := make([]byte, 42)
	pos := 0
	binary.BigEndian.PutUint64(out[pos:], uinValue)
	pos += 8
	binary.BigEndian.PutUint16(out[pos:], 16)
	pos += 2
	copy(out[pos:], guidBytes)
	pos += 16
	binary.BigEndian.PutUint16(out[pos:], 10)
	pos += 2
	copy(out[pos:], versionBytes)
	pos += len(versionBytes)
	binary.BigEndian.PutUint32(out[pos:], uint32(sub))
	return out, nil
}

func EnergySaltV2(guid, version, subCmd string) ([]byte, error) {
	guidBytes, err := hex.DecodeString(guid)
	if err != nil {
		return nil, fmt.Errorf("invalid guid hex: %w", err)
	}
	if len(guidBytes) != 16 {
		return nil, fmt.Errorf("guid must decode to 16 bytes")
	}
	sub, err := strconv.ParseInt(subCmd, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid subCmd: %w", err)
	}
	versionBytes := []byte(version)
	if len(versionBytes) > 10 {
		return nil, fmt.Errorf("version is longer than 10 bytes")
	}

	out := make([]byte, 42)
	pos := 0
	binary.BigEndian.PutUint32(out[pos:], 0)
	pos += 4
	binary.BigEndian.PutUint16(out[pos:], 16)
	pos += 2
	copy(out[pos:], guidBytes)
	pos += 16
	binary.BigEndian.PutUint16(out[pos:], 10)
	pos += 2
	copy(out[pos:], versionBytes)
	pos += len(versionBytes)
	binary.BigEndian.PutUint32(out[pos:], uint32(sub))
	pos += 4
	binary.BigEndian.PutUint32(out[pos:], 0)
	return out, nil
}
