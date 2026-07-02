package session

type unexpectedTestError struct {
	name  string
	value any
}

type decodedTestField struct {
	wire   uint64
	varint uint64
	bytes  []byte
}
