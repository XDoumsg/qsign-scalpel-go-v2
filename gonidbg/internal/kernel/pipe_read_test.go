package kernel

import (
	"errors"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

type pipeReadFaultBackend struct{ *testBackend }

func (b *pipeReadFaultBackend) MemWrite(uint64, []byte) error {
	return errors.New("unwritable guest buffer")
}

func TestReadPipeAvailableFaultPreservesData(t *testing.T) {
	ctx := &Context{B: &pipeReadFaultBackend{newTestBackend()}}
	reader := &openFile{pipe: &pipePair{data: []byte("abc")}, pipeRead: true}
	if got := readPipeAvailable(ctx, reader, 0x8000, 2, 0); got != -EFAULT {
		t.Fatalf("faulting read = %d, want -EFAULT", got)
	}
	if string(reader.pipe.data) != "abc" || reader.pos != 0 {
		t.Fatalf("fault consumed data: buffer=%q pos=%d", reader.pipe.data, reader.pos)
	}
	if got := readPipeAvailable(ctx, &openFile{pipe: reader.pipe}, 0, 0, 0); got != -EBADF {
		t.Fatalf("read from write end = %d, want -EBADF", got)
	}
}

func TestReadPipeAvailableDistinguishesEmptyOpenPipeFromEOF(t *testing.T) {
	be := newTestBackend()
	ctx := &Context{B: be, Mem: memory.NewSpace()}
	ctx.Mem.Map(0x8000, 4096, 3, "pipe buffer")
	pair := &pipePair{}
	readFD := ctx.allocFd()
	ctx.fdTable()[readFD] = &openFile{path: "pipe", pipe: pair, pipeRead: true}
	writeFD := ctx.allocFd()
	ctx.fdTable()[writeFD] = &openFile{path: "pipe", pipe: pair}

	if got := readPipeAvailable(ctx, ctx.fdTable()[readFD], 0x8000, 1, 0); got != -11 {
		t.Fatalf("empty pipe with writer = %d, want -EAGAIN", got)
	}

	reader := ctx.fdTable()[readFD]
	if got := readPipeAvailable(ctx, reader, 0, 0, 0); got != 0 {
		t.Fatalf("zero-length read = %d, want 0", got)
	}
	aliasFD := ctx.allocFd()
	ctx.fdTable()[aliasFD] = ctx.fdTable()[writeFD]
	delete(ctx.fdTable(), writeFD)
	if got := readPipeAvailable(ctx, reader, 0x8000, 1, 0); got != -11 {
		t.Fatalf("writer alias still open = %d, want -EAGAIN", got)
	}
	delete(ctx.fdTable(), aliasFD)
	if got := readPipeAvailable(ctx, ctx.fdTable()[readFD], 0x8000, 1, 0); got != 0 {
		t.Fatalf("empty pipe after writer close = %d, want EOF", got)
	}
}

func TestReadPipeAvailableStillReadsBufferedData(t *testing.T) {
	be := newTestBackend()
	ctx := &Context{B: be, Mem: memory.NewSpace()}
	ctx.Mem.Map(0x8000, 4096, 3, "pipe buffer")
	pair := &pipePair{data: []byte("ok")}
	readFD := ctx.allocFd()
	ctx.fdTable()[readFD] = &openFile{path: "pipe", pipe: pair, pipeRead: true}

	if got := readPipeAvailable(ctx, ctx.fdTable()[readFD], 0x8000, 2, 0); got != 2 {
		t.Fatalf("buffered pipe read = %d, want 2", got)
	}
	data, err := be.MemRead(0x8000, 2)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "ok" {
		t.Fatalf("buffered pipe data = %q, want ok", data)
	}
}
