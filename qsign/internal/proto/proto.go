package proto

import "fmt"

type Field struct {
	Tag   int
	Value Value
}

type Value interface {
	appendTo([]byte, int) []byte
}

type Int32 int32
type Bytes []byte
type String string
type Message []Field

func Marshal(fields ...Field) []byte {
	out := []byte{}
	for _, field := range fields {
		out = field.Value.appendTo(out, field.Tag)
	}
	return out
}

func F(tag int, value Value) Field {
	return Field{Tag: tag, Value: value}
}

func (v Int32) appendTo(out []byte, tag int) []byte {
	out = appendTag(out, tag, 0)
	return appendVarint(out, uint64(int64(v)))
}

func (v Bytes) appendTo(out []byte, tag int) []byte {
	out = appendTag(out, tag, 2)
	out = appendVarint(out, uint64(len(v)))
	return append(out, []byte(v)...)
}

func (v String) appendTo(out []byte, tag int) []byte {
	return Bytes([]byte(v)).appendTo(out, tag)
}

func (m Message) appendTo(out []byte, tag int) []byte {
	data := Marshal(m...)
	out = appendTag(out, tag, 2)
	out = appendVarint(out, uint64(len(data)))
	return append(out, data...)
}

func appendTag(out []byte, tag int, wireType int) []byte {
	if tag <= 0 {
		panic(fmt.Sprintf("invalid protobuf tag %d", tag))
	}
	return appendVarint(out, uint64(tag<<3|wireType))
}

func appendVarint(out []byte, value uint64) []byte {
	for value >= 0x80 {
		out = append(out, byte(value)|0x80)
		value >>= 7
	}
	return append(out, byte(value))
}
