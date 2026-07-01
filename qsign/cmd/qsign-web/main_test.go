package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

type captureHandler struct {
	path string
}

func (c *captureHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.path = r.URL.Path
	w.WriteHeader(http.StatusOK)
}

func TestAPIPrefixHandlerStripsAPIPath(t *testing.T) {
	capture := &captureHandler{}
	handler := apiPrefixHandler(capture)

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/sign?uin=10086", nil)
	handler.ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d", resp.Code)
	}
	if capture.path != "/sign" {
		t.Fatalf("path = %q", capture.path)
	}
}

