package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestPanelAccessAndDecision(t *testing.T) {
	calls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/api/v1/admin/reports/r1/approve" || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("unexpected upstream request")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"approved"}`))
	}))
	defer upstream.Close()
	api, _ := url.Parse(upstream.URL)
	host := "127.0.0.1:3111"
	handler := panel(api, "test-token", "session", host)
	for _, tc := range []struct {
		user, host, origin string
		want               int
	}{
		{"", host, "http://" + host, 401}, {"moderator", "other.invalid", "http://" + host, 403},
		{"moderator", host, "https://other.invalid", 403}, {"moderator", host, "http://" + host, 200},
	} {
		req := httptest.NewRequest("POST", "http://"+tc.host+"/reports/r1/approve", strings.NewReader("{}"))
		req.SetBasicAuth(tc.user, "session")
		req.Header.Set("Origin", tc.origin)
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != tc.want || strings.Contains(rr.Body.String(), "test-token") {
			t.Errorf("unexpected response %d", rr.Code)
		}
	}
	if calls != 1 {
		t.Fatalf("received %d upstream calls", calls)
	}
}
