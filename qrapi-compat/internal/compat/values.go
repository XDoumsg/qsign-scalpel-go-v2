package compat

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func ReadPlainValues(r *http.Request) (map[string]string, error) {
	values := map[string]string{}
	for key, raw := range r.URL.Query() {
		if len(raw) > 0 {
			values[key] = raw[0]
		}
	}
	if r.Method == http.MethodGet || r.Body == nil {
		return values, nil
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	return MergeBodyValues(values, body, r.Header.Get("Content-Type"))
}

func MergeBodyValues(values map[string]string, body []byte, contentType string) (map[string]string, error) {
	body = []byte(strings.TrimSpace(string(body)))
	if len(body) == 0 {
		return values, nil
	}
	if strings.Contains(contentType, "application/json") || body[0] == '{' {
		var raw map[string]any
		if err := json.Unmarshal(body, &raw); err != nil {
			return nil, fmt.Errorf("parse json body: %w", err)
		}
		for key, value := range raw {
			values[key] = stringify(value)
		}
		return values, nil
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, fmt.Errorf("parse form body: %w", err)
	}
	for key, raw := range form {
		if len(raw) > 0 {
			values[key] = raw[0]
		}
	}
	return values, nil
}

func ValuesFromJSON(body []byte) (map[string]string, error) {
	values := map[string]string{}
	return MergeBodyValues(values, body, "application/json")
}

func Required(values map[string]string, key string) (string, error) {
	value := strings.TrimSpace(values[key])
	if value == "" {
		return "", fmt.Errorf("Lack of param %s", key)
	}
	return value, nil
}

func FirstNonEmpty(values map[string]string, keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(values[key]); value != "" {
			return value
		}
	}
	return ""
}

func stringify(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		return strconv.FormatInt(int64(v), 10)
	case bool:
		return strconv.FormatBool(v)
	default:
		encoded, _ := json.Marshal(v)
		return string(encoded)
	}
}
