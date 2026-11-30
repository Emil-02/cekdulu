package whatsapp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Emil-02/cekdulu/internal/check"
	"github.com/Emil-02/cekdulu/internal/report"
	"github.com/Emil-02/cekdulu/internal/secret"
)

const (
	testFrom      = "6281000000001"
	testAppSecret = "app-secret-rahasia"
)

type env struct {
	t      *testing.T
	mu     sync.Mutex
	sent   []string
	store  report.Store
	spy    *spyStore
	hasher *secret.Hasher
	bot    *Bot
	now    time.Time
}

type spyStore struct {
	report.Store
	mu     sync.Mutex
	inputs []report.NewReport
}

func (s *spyStore) CreateReport(ctx context.Context, r report.NewReport) (report.Report, error) {
	s.mu.Lock()
	s.inputs = append(s.inputs, r)
	s.mu.Unlock()
	return s.Store.CreateReport(ctx, r)
}

func newEnv(t *testing.T, mod func(*Options)) *env {
	t.Helper()
	h, err := secret.NewHasher(bytes.Repeat([]byte("k"), 32))
	if err != nil {
		t.Fatal(err)
	}
	spy := &spyStore{Store: report.NewMemory()}
	store := report.Store(spy)
	svc, err := check.New(check.Config{Store: store, Hasher: h})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{
		t: t, store: store, spy: spy, hasher: h,
		now: time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/12345/messages" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Text struct {
				Body string `json:"body"`
			} `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode pesan: %v", err)
		}
		e.mu.Lock()
		e.sent = append(e.sent, body.Text.Body)
		e.mu.Unlock()
		_, _ = io.WriteString(w, `{"messages":[{"id":"wamid.1"}]}`)
	}))
	t.Cleanup(srv.Close)

	opt := Options{
		Client:      NewClient("EAAG-token-rahasia", "12345", srv.URL, nil),
		VerifyToken: "verify-rahasia",
		AppSecret:   testAppSecret,
		Service:     svc,
		Store:       store,
		Hasher:      h,
		CheckRate:   DefaultCheckRate,
		ReportRate:  DefaultReportRate,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:         func() time.Time { return e.now },
	}
	if mod != nil {
		mod(&opt)
	}
	e.bot = New(opt)
	return e
}

func (e *env) last() string {
	e.t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.sent) == 0 {
		e.t.Fatal("bot tidak mengirim pesan")
	}
	s := e.sent[len(e.sent)-1]
	e.sent = nil
	return s
}

func messageEvent(from string, message map[string]any) map[string]any {
	message["from"] = from
	return map[string]any{
		"object": "whatsapp_business_account",
		"entry": []any{map[string]any{
			"changes": []any{map[string]any{"value": map[string]any{
				"messages": []any{message},
			}}},
		}},
	}
}

func textEvent(from, text string) map[string]any {
	return messageEvent(from, map[string]any{"id": "wamid.in", "type": "text", "text": map[string]any{"body": text}})
}

func (e *env) post(payload any, signature bool) *httptest.ResponseRecorder {
	e.t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		e.t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
	if signature {
		req.Header.Set("X-Hub-Signature-256", sign(testAppSecret, body))
	}
	rec := httptest.NewRecorder()
	e.bot.ServeHTTP(rec, req)
	return rec
}

func (e *env) say(text string) string {
	e.t.Helper()
	if rec := e.post(textEvent(testFrom, text), true); rec.Code != http.StatusOK {
		e.t.Fatalf("webhook = %d: %s", rec.Code, rec.Body)
	}
	return e.last()
}

func TestWebhookVerification(t *testing.T) {
	e := newEnv(t, nil)
	get := func(query string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		e.bot.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/webhook?"+query, nil))
		return rec
	}
	if rec := get("hub.mode=subscribe&hub.verify_token=verify-rahasia&hub.challenge=12345"); rec.Code != 200 || rec.Body.String() != "12345" {
		t.Fatalf("verifikasi = %d %q", rec.Code, rec.Body)
	}
	for _, q := range []string{
		"hub.mode=subscribe&hub.verify_token=salah&hub.challenge=12345",
		"hub.mode=subscribe&hub.verify_token=verify-rahasia",
		"hub.verify_token=verify-rahasia&hub.challenge=12345",
	} {
		if rec := get(q); rec.Code != http.StatusForbidden {
			t.Errorf("query %q = %d, ingin 403", q, rec.Code)
		}
	}
}

func TestWebhookSignature(t *testing.T) {
	e := newEnv(t, nil)
	if rec := e.post(textEvent(testFrom, "halo"), false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("tanpa signature = %d", rec.Code)
	}
	if rec := e.post(textEvent(testFrom, "halo"), true); rec.Code != http.StatusOK {
		t.Fatalf("dengan signature = %d", rec.Code)
	}
	if got := e.last(); !strings.Contains(got, "Contoh:") {
		t.Fatalf("balasan = %q", got)
	}
	if rec := e.post(map[string]any{"object": "whatsapp_business_account", "entry": []any{}}, true); rec.Code != 200 {
		t.Fatalf("event kosong = %d", rec.Code)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.sent) != 0 {
		t.Fatalf("event kosong tidak boleh membalas: %v", e.sent)
	}
}

func TestCheckByLinkAndAccount(t *testing.T) {
	e := newEnv(t, nil)
	if got := e.say("cek https://bca-hadiah.xyz/klaim"); !strings.Contains(got, "bca-hadiah[.]xyz") || !strings.Contains(got, "skor") {
		t.Fatalf("balasan link = %q", got)
	}
	if got := e.say("rekening bca 1234567890"); !strings.Contains(got, "skor") || !strings.Contains(got, "🏦") {
		t.Fatalf("balasan rekening = %q", got)
	}
}

func TestReportConversation(t *testing.T) {
	e := newEnv(t, nil)
	if got := e.say("lapor https://toko-palsu.xyz"); !strings.Contains(got, "Jenis penipuannya") || !strings.Contains(got, "1.") {
		t.Fatalf("mulai lapor = %q", got)
	}
	if got := e.say("1"); !strings.Contains(got, "Kategori:") {
		t.Fatalf("kategori = %q", got)
	}
	if got := e.say("terlalu pendek"); !strings.Contains(got, "20–2000") {
		t.Fatalf("deskripsi pendek = %q", got)
	}
	description := "Toko ini mengirim APK palsu dan meminta transfer ke rekening orang lain."
	if got := e.say(description); !strings.Contains(got, "kerugianmu") {
		t.Fatalf("deskripsi = %q", got)
	}
	got := e.say("250000")
	if !strings.Contains(got, "Laporan terkirim") || !strings.Contains(got, "status ") {
		t.Fatalf("konfirmasi = %q", got)
	}

	reports, err := e.store.ListReports(context.Background(), report.StatusPending, 0, 0)
	if err != nil || len(reports) != 1 {
		t.Fatalf("laporan tersimpan = %v, %v", reports, err)
	}
	r := reports[0]
	if r.Category != "phishing" || r.Description != description || r.LossAmount == nil || *r.LossAmount != 250000 {
		t.Fatalf("isi laporan = %+v", r)
	}
	e.spy.mu.Lock()
	input := e.spy.inputs[0]
	e.spy.mu.Unlock()
	wantHash := e.hasher.Hash("contact", "whatsapp:"+testFrom)
	if input.ContactHash != wantHash || strings.Contains(input.Description, testFrom) {
		t.Fatalf("kontak pelapor harus di-hash: %+v", input)
	}
	if got := e.say("batal"); !strings.Contains(got, "Tidak ada laporan") {
		t.Fatalf("batal = %q", got)
	}
}

func TestRateLimits(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		o.CheckRate.N = 1
		o.ReportRate.N = 1
	})
	if got := e.say("https://bca-hadiah.xyz"); !strings.Contains(got, "skor") {
		t.Fatalf("cek pertama = %q", got)
	}
	if got := e.say("https://lain.xyz"); !strings.Contains(got, "Terlalu banyak pengecekan") {
		t.Fatalf("cek kedua = %q", got)
	}

	start := func() string {
		t.Helper()
		e.say("lapor https://toko-palsu.xyz")
		e.say("1")
		e.say("Toko ini mengirim APK palsu dan meminta transfer ke rekening orang lain.")
		return e.say("0")
	}
	if got := start(); !strings.Contains(got, "Laporan terkirim") {
		t.Fatalf("lapor pertama = %q", got)
	}
	if got := start(); !strings.Contains(got, "banyak laporan") {
		t.Fatalf("lapor kedua = %q", got)
	}
}
