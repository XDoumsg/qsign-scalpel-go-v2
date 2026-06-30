package tracejson

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

type Sink struct {
	mu   sync.Mutex
	file *os.File
	side string
}

func Open(path string, side string) (*Sink, error) {
	if path == "" {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	file, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	return &Sink{file: file, side: side}, nil
}

func (s *Sink) Close() error {
	if s == nil || s.file == nil {
		return nil
	}
	return s.file.Close()
}

func (s *Sink) Emit(source string, event string, fields map[string]any) {
	if s == nil || s.file == nil {
		return
	}
	record := map[string]any{
		"side":   s.side,
		"source": source,
		"event":  event,
	}
	for key, value := range fields {
		record[key] = value
	}
	data, err := json.Marshal(record)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.file.Write(append(data, '\n'))
}
