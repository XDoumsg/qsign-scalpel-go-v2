package qq

type EnergyRequest struct {
	Data string
	Salt []byte
}

type ByteDataRequest struct {
	UIN  string
	Data string
	Salt []byte
	GUID string
}
