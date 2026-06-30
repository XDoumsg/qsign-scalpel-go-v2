package sign

type Request struct {
	Qua    string
	Cmd    string
	Buffer []byte
	Seq    int32
	UIN    string
}

type Result struct {
	Sign  []byte
	Extra []byte
	Token []byte
}

func (r Result) HasNonEmptyPart() bool {
	return len(r.Sign) > 0 || len(r.Extra) > 0 || len(r.Token) > 0
}

func (r *Result) SetField(name string, data []byte) {
	if r == nil {
		return
	}
	switch name {
	case "sign":
		r.Sign = append(r.Sign[:0], data...)
	case "extra":
		r.Extra = append(r.Extra[:0], data...)
	case "token":
		r.Token = append(r.Token[:0], data...)
	}
}
