package whatsapp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func sign(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestSendText(t *testing.T) {
	const token = "EAAG-token-rahasia"
	var gotPath, gotAuth string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = w.Write([]byte(`{"messages":[{"id":"wamid.1"}]}`))
	}))
	defer srv.Close()

	c := NewClient(token, "12345", srv.URL, nil)
	if err := c.SendText(context.Background(), "6281000000000", "halo *dunia*"); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/12345/messages" || gotAuth != "Bearer "+token {
		t.Fatalf("path=%q auth=%q", gotPath, gotAuth)
	}
	if gotBody["messaging_product"] != "whatsapp" || gotBody["to"] != "6281000000000" || gotBody["type"] != "text" {
		t.Fatalf("body: %v", gotBody)
	}
	text, ok := gotBody["text"].(map[string]any)
	if !ok || text["body"] != "halo *dunia*" || text["preview_url"] != false {
		t.Fatalf("text: %v", gotBody["text"])
	}
}

func TestSendTextAPIErrorHidesToken(t *testing.T) {
	const token = "EAAG-token-rahasia"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"Invalid OAuth access token","code":190}}`))
	}))
	defer srv.Close()

	err := NewClient(token, "12345", srv.URL, nil).SendText(context.Background(), "6281", "halo")
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("error membocorkan token: %v", err)
	}
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 401 {
		t.Fatalf("APIError = %v", err)
	}
}

func TestScrubTransportError(t *testing.T) {
	const token = "EAAG-token-rahasia"
	c := NewClient(token, "12345", "", nil)
	wrapped := &url.Error{Op: "Get", URL: "https://graph.facebook.com/" + token, Err: errors.New("koneksi putus")}
	if err := c.scrub(wrapped); strings.Contains(err.Error(), token) {
		t.Fatalf("scrub = %v", err)
	}
}

func TestVerifySignature(t *testing.T) {
	const secret = "app-secret-rahasia"
	body := []byte(`{"object":"whatsapp_business_account"}`)
	if !VerifySignature(secret, body, sign(secret, body)) {
		t.Fatal("signature sah ditolak")
	}
	for _, bad := range []string{"", "sha256=deadbeef", "sha1=" + sign(secret, body)[7:], sign("salah", body)} {
		if VerifySignature(secret, body, bad) {
			t.Errorf("signature %q harus ditolak", bad)
		}
	}
	if VerifySignature("", body, sign("", body)) {
		t.Fatal("app secret kosong harus menolak semua")
	}
}
