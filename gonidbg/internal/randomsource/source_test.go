package randomsource

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"
)

func TestSeededStreamBoundaries(t *testing.T) {
	whole := make([]byte, 16384)
	io.ReadFull(New("seed"), whole)
	r := New("seed")
	var got []byte
	for _, n := range []int{1, 15, 17, 4095, 8192, 4064} {
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			t.Fatal(err)
		}
		got = append(got, b...)
	}
	if !bytes.Equal(got, whole) {
		t.Fatal("stream depends on chunking")
	}
	other := make([]byte, len(whole))
	io.ReadFull(New("other"), other)
	if bytes.Equal(other, whole) {
		t.Fatal("seed ignored")
	}
}

func TestSecureDefault(t *testing.T) {
	a, b := make([]byte, 32), make([]byte, 32)
	if _, err := io.ReadFull(New(""), a); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(New(""), b); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("default repeats")
	}
}

type brokenEntropy struct{ err error }

func (b brokenEntropy) Read([]byte) (int, error) { return 0, b.err }
func TestEntropyError(t *testing.T) {
	want := errors.New("entropy unavailable")
	s := &source{reader: brokenEntropy{want}}
	if _, err := io.ReadFull(s, make([]byte, 16)); !errors.Is(err, want) {
		t.Fatalf("error %v", err)
	}
}

func TestConcurrentStreamConsumption(t *testing.T) {
	r := New("concurrent")
	var wg sync.WaitGroup
	chunks := make(chan string, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); b := make([]byte, 32); io.ReadFull(r, b); chunks <- string(b) }()
	}
	wg.Wait()
	close(chunks)
	expected := New("concurrent")
	want := map[string]bool{}
	for i := 0; i < 32; i++ {
		b := make([]byte, 32)
		io.ReadFull(expected, b)
		want[string(b)] = true
	}
	for chunk := range chunks {
		if !want[chunk] {
			t.Fatal("overlapping or unexpected chunk")
		}
		delete(want, chunk)
	}
	if len(want) != 0 {
		t.Fatal("missing chunks")
	}
}
