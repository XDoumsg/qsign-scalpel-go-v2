package crypto

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/md5"
	"crypto/x509"
	"encoding/hex"
	"fmt"
)

const serverPKCS8PrivateKeyHex = "308193020100301306072A8648CE3D020106082A8648CE3D030107047930770201010420CF27C3E5161D04A7095ED00B4AE7AAF19412D310656164926BA1AC395119F289A00A06082A8648CE3D030107A1440342000494FEAC4D3DEC9DB059EF5B82D95B59D207DD96A483E3C5CA9F96A78213447DC0DEE78C3A874E9B3E6F636A0CD80D2EF55D12C1798EFD3CF941BA895CC41C0CC3"

type ECDHSharedKeyDeriver struct {
	privateKey *ecdh.PrivateKey
}

func NewECDHSharedKeyDeriver() (*ECDHSharedKeyDeriver, error) {
	der, err := hex.DecodeString(serverPKCS8PrivateKeyHex)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	var privateKey *ecdh.PrivateKey
	switch k := key.(type) {
	case *ecdh.PrivateKey:
		privateKey = k
	case *ecdsa.PrivateKey:
		privateKey, err = k.ECDH()
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("server key is %T, not an ECDH-compatible key", key)
	}
	return &ECDHSharedKeyDeriver{privateKey: privateKey}, nil
}

func (d *ECDHSharedKeyDeriver) DeriveMD5Key(peerX509DER []byte) ([]byte, error) {
	key, err := x509.ParsePKIXPublicKey(peerX509DER)
	if err != nil {
		return nil, err
	}
	var publicKey *ecdh.PublicKey
	switch k := key.(type) {
	case *ecdh.PublicKey:
		publicKey = k
	case *ecdsa.PublicKey:
		publicKey, err = k.ECDH()
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("peer key is %T, not an ECDH-compatible key", key)
	}
	secret, err := d.privateKey.ECDH(publicKey)
	if err != nil {
		return nil, err
	}
	sum := md5.Sum(secret)
	return sum[:], nil
}
