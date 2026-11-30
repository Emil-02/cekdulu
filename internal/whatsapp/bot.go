package whatsapp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Emil-02/cekdulu/internal/check"
	"github.com/Emil-02/cekdulu/internal/link"
	"github.com/Emil-02/cekdulu/internal/ratelimit"
	"github.com/Emil-02/cekdulu/internal/report"
	"github.com/Emil-02/cekdulu/internal/secret"
)

// Options configure a Bot.
type Options struct {
	Client *Client
	// VerifyToken is answered on GET /webhook; AppSecret verifies POST bodies.
	VerifyToken string
	AppSecret   string
	Service     *check.Service
	Store       report.Store
	Hasher      *secret.Hasher
	CheckRate   ratelimit.Rate
	ReportRate  ratelimit.Rate
	Logger      *slog.Logger
	Now         func() time.Time
}

// Defaults for Options.
var (
	DefaultCheckRate  = ratelimit.Rate{N: 20, Per: time.Minute}
	DefaultReportRate = ratelimit.Rate{N: 5, Per: 24 * time.Hour}
)

const (
	maxWebhookBody = 1 << 20
	SessionTTL     = 30 * time.Minute
)

// Bot serves the webhook and handles WhatsApp messages.
type Bot struct {
	opt         Options
	log         *slog.Logger
	checkLimit  *ratelimit.Limiter
	reportLimit *ratelimit.Limiter

	mu       sync.Mutex
	sessions map[string]*session
}

// New returns a bot.
func New(opt Options) *Bot {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	return &Bot{
		opt:         opt,
		log:         opt.Logger,
		checkLimit:  ratelimit.New(opt.CheckRate, opt.Now),
		reportLimit: ratelimit.New(opt.ReportRate, opt.Now),
		sessions:    map[string]*session{},
	}
}

// ServeHTTP implements the webhook endpoint registered in the Meta dashboard.
func (b *Bot) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/webhook" {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		b.verify(w, r)
	case http.MethodPost:
		b.webhook(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (b *Bot) verify(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	challenge := q.Get("hub.challenge")
	if challenge == "" || q.Get("hub.mode") != "subscribe" || b.opt.VerifyToken == "" ||
		subtle.ConstantTimeCompare([]byte(q.Get("hub.verify_token")), []byte(b.opt.VerifyToken)) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, challenge)
}

type webhookEvent struct {
	Object string `json:"object"`
	Entry  []struct {
		Changes []struct {
			Value struct {
				Messages []incoming `json:"messages"`
			} `json:"value"`
		} `json:"changes"`
	} `json:"entry"`
}

type incoming struct {
	From string `json:"from"`
	ID   string `json:"id"`
	Type string `json:"type"`
	Text struct {
		Body string `json:"body"`
	} `json:"text"`
	Button struct {
		Payload string `json:"payload"`
	} `json:"button"`
	Interactive struct {
		ButtonReply struct {
			ID string `json:"id"`
		} `json:"button_reply"`
		ListReply struct {
			ID string `json:"id"`
		} `json:"list_reply"`
	} `json:"interactive"`
	Document document `json:"document"`
}

type document struct {
	ID       string `json:"id"`
	Filename string `json:"filename"`
	MimeType string `json:"mime_type"`
}

func (m incoming) text() string {
	switch m.Type {
	case "text":
		return m.Text.Body
	case "button":
		return m.Button.Payload
	case "interactive":
		if id := m.Interactive.ButtonReply.ID; id != "" {
			return id
		}
		return m.Interactive.ListReply.ID
	}
	return ""
}

func (b *Bot) webhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxWebhookBody+1))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if len(body) > maxWebhookBody {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}
	if !VerifySignature(b.opt.AppSecret, body, r.Header.Get("X-Hub-Signature-256")) {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}
	var event webhookEvent
	if err := json.Unmarshal(body, &event); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if event.Object != "" && event.Object != "whatsapp_business_account" {
		w.WriteHeader(http.StatusOK)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	for _, entry := range event.Entry {
		for _, change := range entry.Changes {
			for _, msg := range change.Value.Messages {
				if msg.From != "" {
					b.handle(ctx, msg.From, msg)
				}
			}
		}
	}
	w.WriteHeader(http.StatusOK)
}

// senderKey never exposes the WhatsApp number: it is the same contact HMAC
// stored with reports, or a local SHA-256 when no HMAC key is configured.
func (b *Bot) senderKey(from string) string {
	if b.opt.Hasher != nil {
		return b.opt.Hasher.Hash("contact", "whatsapp:"+from)
	}
	sum := sha256.Sum256([]byte("whatsapp:" + from))
	return hex.EncodeToString(sum[:])
}

func (b *Bot) send(ctx context.Context, from, text string) {
	if text == "" {
		return
	}
	if err := b.opt.Client.SendText(ctx, from, text); err != nil {
		b.log.Warn("gagal mengirim pesan", "err", err)
	}
}

func (b *Bot) handle(ctx context.Context, from string, msg incoming) {
	key := b.senderKey(from)
	text := strings.TrimSpace(msg.text())

	var cmd, args string
	if fields := strings.Fields(text); len(fields) > 0 {
		cmd = strings.ToLower(strings.TrimLeft(fields[0], "/!"))
		args = strings.TrimSpace(text[len(fields[0]):])
	}

	switch cmd {
	case "bantuan", "help", "start":
		if b.dropSession(key) {
			b.send(ctx, from, "Laporan dibatalkan.\n\n"+helpText)
		} else {
			b.send(ctx, from, helpText)
		}
	case "privasi":
		b.send(ctx, from, privacyText)
	case "batal":
		if b.dropSession(key) {
			b.send(ctx, from, "Laporan dibatalkan.")
		} else {
			b.send(ctx, from, "Tidak ada laporan yang sedang dibuat.")
		}
	case "cek":
		items := Extract(args)
		if len(items) == 0 {
			b.send(ctx, from, "Tulis yang mau dicek setelah cek, misalnya: cek https://contoh.xyz")
			return
		}
		b.checkItems(ctx, from, key, items)
	case "rekening":
		provider, number, _ := strings.Cut(args, " ")
		if strings.TrimSpace(number) == "" {
			b.send(ctx, from, "Format: rekening <bank nomor>\nContoh: rekening bca 1234567890")
			return
		}
		b.checkItems(ctx, from, key, []Item{{Kind: ItemAccount, Provider: provider, Value: number}})
	case "lapor":
		b.startReport(ctx, from, key, args)
	case "status":
		b.reportStatus(ctx, from, args)
	default:
		if msg.Type == "document" {
			b.checkDocument(ctx, from, key, msg.Document)
			return
		}
		if s := b.session(key); s != nil {
			b.continueReport(ctx, from, key, s, text)
			return
		}
		items := Extract(text)
		if len(items) == 0 {
			b.send(ctx, from, "Saya tidak menemukan link, nomor HP, atau rekening di pesan ini.\n\n"+
				"Contoh: https://bca-hadiah.xyz, 0812 3456 7890, atau bca 1234567890.\nKetik bantuan untuk panduan.")
			return
		}
		b.checkItems(ctx, from, key, items)
	}
}

func (b *Bot) allowCheck(ctx context.Context, from, key string) bool {
	if b.checkLimit.Allow(key) {
		return true
	}
	b.send(ctx, from, "⏳ Terlalu banyak pengecekan. Tunggu sebentar lalu coba lagi.")
	return false
}

func (b *Bot) checkItems(ctx context.Context, from, key string, items []Item) {
	if !b.allowCheck(ctx, from, key) {
		return
	}
	var results []check.Result
	for _, it := range items {
		var res check.Result
		var err error
		switch it.Kind {
		case ItemLink:
			res, err = b.opt.Service.Link(ctx, it.Value)
		case ItemPhone:
			res, err = b.opt.Service.Phone(ctx, it.Value)
		case ItemAccount:
			res, err = b.opt.Service.Account(ctx, it.Provider, it.Value)
		}
		if err != nil {
			b.log.Error("pengecekan gagal", "kind", it.Kind, "err", err)
			b.send(ctx, from, "Maaf, terjadi kesalahan saat mengecek. Coba lagi nanti.")
			return
		}
		results = append(results, res)
	}
	b.send(ctx, from, FormatResults(results))
}

func isAPK(d document) bool {
	name := strings.ToLower(d.Filename)
	return strings.HasSuffix(name, ".apk") || d.MimeType == "application/vnd.android.package-archive"
}

func (b *Bot) checkDocument(ctx context.Context, from, key string, d document) {
	if !isAPK(d) {
		b.send(ctx, from, "Saat ini saya hanya bisa memeriksa file APK. Untuk tangkapan layar, kirim link atau nomornya sebagai teks.")
		return
	}
	if !b.allowCheck(ctx, from, key) {
		return
	}
	data, err := b.opt.Client.Download(ctx, d.ID)
	if err != nil {
		b.log.Warn("gagal mengunduh APK", "err", err)
		b.send(ctx, from, "Maaf, file tidak bisa diunduh. Coba kirim ulang.")
		return
	}
	name := d.Filename
	if name == "" {
		name = "file.apk"
	}
	res, err := b.opt.Service.APK(ctx, bytes.NewReader(data), int64(len(data)), name)
	if errors.Is(err, check.ErrInvalidAPK) {
		b.send(ctx, from, "File ini tidak bisa dibaca sebagai APK: "+plain(err.Error()))
		return
	}
	if err != nil {
		b.log.Error("pengecekan APK gagal", "err", err)
		b.send(ctx, from, "Maaf, terjadi kesalahan saat memeriksa APK. Coba lagi nanti.")
		return
	}
	b.send(ctx, from, FormatResults([]check.Result{res}))
}

func (b *Bot) reportStatus(ctx context.Context, from, id string) {
	if b.opt.Store == nil {
		b.send(ctx, from, "Fitur laporan belum diaktifkan di bot ini.")
		return
	}
	id = strings.TrimSpace(id)
	if id == "" {
		b.send(ctx, from, "Format: status <id-laporan>")
		return
	}
	r, err := b.opt.Store.GetReport(ctx, id)
	if errors.Is(err, report.ErrNotFound) {
		b.send(ctx, from, "Laporan dengan ID itu tidak ditemukan.")
		return
	}
	if err != nil {
		b.log.Error("membaca laporan gagal", "err", err)
		b.send(ctx, from, "Maaf, terjadi kesalahan. Coba lagi nanti.")
		return
	}
	status := map[string]string{
		report.StatusPending:  "⏳ menunggu pemeriksaan moderator",
		report.StatusApproved: "✅ disetujui dan dipakai dalam hasil cek",
		report.StatusRejected: "❌ tidak disetujui moderator",
	}[r.Status]
	b.send(ctx, from, fmt.Sprintf("Laporan *%s*\n%s *%s*\nStatus: %s", plain(r.ID), kindIcon[kindTarget(r.Kind)], plain(r.Display), status))
}

func kindTarget(kind string) string {
	if kind == report.KindDomain {
		return "link"
	}
	return kind
}

// Steps of the /lapor conversation.
const (
	stepTarget = iota
	stepCategory
	stepDescription
	stepLoss
)

// Report text limits, matching the API and database constraints.
const (
	MinDescription = 20
	MaxDescription = 2000
	MaxLoss        = int64(1e13)
)

var categoryOrder = []string{
	"phishing", "apk", "online_shop", "investment", "loan", "job",
	"impersonation", "prize", "romance", "other",
}

type session struct {
	mu       sync.Mutex
	step     int
	ind      report.Indicator
	category string
	desc     string
	expires  time.Time
}

func (b *Bot) session(key string) *session {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.sessions[key]
	if !ok {
		return nil
	}
	if b.opt.Now().After(s.expires) {
		delete(b.sessions, key)
		return nil
	}
	s.expires = b.opt.Now().Add(SessionTTL)
	return s
}

func (b *Bot) dropSession(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.sessions[key]
	delete(b.sessions, key)
	return ok
}

func (b *Bot) startReport(ctx context.Context, from, key, args string) {
	if b.opt.Store == nil {
		b.send(ctx, from, "Fitur laporan belum diaktifkan di bot ini.")
		return
	}
	now := b.opt.Now()
	s := &session{step: stepTarget, expires: now.Add(SessionTTL)}
	b.mu.Lock()
	for id, old := range b.sessions {
		if now.After(old.expires) {
			delete(b.sessions, id)
		}
	}
	b.sessions[key] = s
	b.mu.Unlock()

	if args != "" {
		b.setTarget(ctx, from, key, s, args)
		return
	}
	b.send(ctx, from, "*Lapor penipuan*\n\nApa yang mau dilaporkan? Kirim salah satu:\n"+
		"• link, mis. https://bca-hadiah.xyz\n• nomor HP, mis. 0812xxxx7890\n"+
		"• rekening, mis. bca 1234567890 atau dana 0812xxxx7890\n"+
		"• SHA-256 file APK\n\nKetik batal untuk membatalkan.")
}

func (b *Bot) continueReport(ctx context.Context, from, key string, s *session, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch s.step {
	case stepTarget:
		b.setTarget(ctx, from, key, s, text)
	case stepCategory:
		b.setCategory(ctx, from, s, text)
	case stepDescription:
		desc := strings.TrimSpace(text)
		n := utf8.RuneCountInString(desc)
		if n < MinDescription || n > MaxDescription {
			b.send(ctx, from, fmt.Sprintf("Ceritakan kronologinya dalam %d–%d karakter (sekarang %d).", MinDescription, MaxDescription, n))
			return
		}
		s.desc = desc
		s.step = stepLoss
		b.send(ctx, from, "Berapa kerugianmu dalam rupiah? Contoh: 250000, 1,5jt, atau 0 jika tidak ada.")
	case stepLoss:
		loss, err := parseRupiah(text)
		if err != nil {
			b.send(ctx, from, "Tulis angka saja, mis. 250000 atau 1,5jt. Kirim 0 jika tidak ada kerugian.")
			return
		}
		b.submitReport(ctx, from, key, s, loss)
	}
}

// setTarget picks what is being reported. A bare word without a scheme is
// treated as a domain; a 64-character hex string is an APK hash.
func (b *Bot) setTarget(ctx context.Context, from, key string, s *session, value string) {
	var kind, provider string
	value = strings.TrimSpace(value)
	if v := strings.ToLower(value); len(v) == 64 && strings.Trim(v, "0123456789abcdef") == "" {
		kind, value = report.KindAPK, v
	} else {
		items := Extract(value)
		if len(items) == 0 && !strings.ContainsAny(value, " \n") {
			if _, err := link.Normalize(value); err == nil {
				items = []Item{{Kind: ItemLink, Value: value}}
			}
		}
		if len(items) == 0 {
			b.send(ctx, from, "Saya tidak mengenali link, nomor HP, atau rekening di pesan itu. Coba lagi, atau batal.")
			return
		}
		it := items[0]
		value, provider = it.Value, it.Provider
		kind = map[string]string{ItemLink: report.KindDomain, ItemPhone: report.KindPhone, ItemAccount: report.KindAccount}[it.Kind]
	}
	ind, err := b.opt.Service.Indicator(kind, value, provider)
	if err != nil {
		b.send(ctx, from, "Tidak bisa dilaporkan: "+plain(err.Error())+"\n\nKirim yang lain, atau batal.")
		return
	}
	s.ind = ind
	s.step = stepCategory
	var list strings.Builder
	list.WriteString("Yang dilaporkan: ")
	list.WriteString(ind.Display)
	list.WriteString("\n\nJenis penipuannya apa? Kirim angka:\n")
	for i, id := range categoryOrder {
		fmt.Fprintf(&list, "%d. %s\n", i+1, report.Categories[id])
	}
	b.send(ctx, from, plain(list.String()))
}

func (b *Bot) setCategory(ctx context.Context, from string, s *session, text string) {
	id := strings.ToLower(strings.TrimSpace(text))
	if n, err := strconv.Atoi(id); err == nil && n >= 1 && n <= len(categoryOrder) {
		id = categoryOrder[n-1]
	}
	if _, ok := report.Categories[id]; !ok {
		b.send(ctx, from, "Pilih angka 1–10 dari daftar kategori, atau ketik batal.")
		return
	}
	s.category = id
	s.step = stepDescription
	b.send(ctx, from, "Kategori: *"+plain(report.Categories[id])+"*\n\nCeritakan kronologinya: bagaimana pelaku menghubungimu, "+
		"apa yang diminta, dan apa yang terjadi. Jangan tulis PIN, OTP, atau password.")
}

func (b *Bot) submitReport(ctx context.Context, from, key string, s *session, loss *int64) {
	s.step = stepLoss + 1
	b.mu.Lock()
	if b.sessions[key] == s {
		delete(b.sessions, key)
	}
	b.mu.Unlock()

	if !b.reportLimit.Allow(key) {
		b.send(ctx, from, "Kamu sudah mengirim banyak laporan hari ini. Coba lagi besok ya.")
		return
	}
	nr := report.NewReport{
		Indicator:   s.ind,
		Category:    s.category,
		Description: s.desc,
		LossAmount:  loss,
	}
	if b.opt.Hasher != nil {
		nr.ContactHash = b.opt.Hasher.Hash("contact", "whatsapp:"+from)
	}
	r, err := b.opt.Store.CreateReport(ctx, nr)
	if err != nil {
		b.log.Error("menyimpan laporan gagal", "err", err)
		b.send(ctx, from, "Maaf, laporan gagal disimpan. Coba lagi nanti.")
		return
	}
	b.send(ctx, from, fmt.Sprintf("*Laporan terkirim.* Terima kasih sudah membantu orang lain.\n\n"+
		"ID: *%s*\nLaporan akan diperiksa moderator sebelum dipakai dalam hasil cek. "+
		"Cek statusnya dengan: status %s\n\nJika uang sudah ditransfer, segera hubungi bank-mu dan laporkan ke "+
		"Indonesia Anti-Scam Centre (iasc.ojk.go.id) agar dana bisa diblokir secepatnya.", plain(r.ID), plain(r.ID)))
}

// parseRupiah accepts "250000", "Rp 250.000", "1,5jt", "300rb" or "0".
// "-", "tidak" and "lewati" mean unknown (nil).
func parseRupiah(s string) (*int64, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "-", "tidak", "tidak ada", "lewati", "skip":
		return nil, nil
	}
	s = strings.TrimPrefix(s, "rp")
	s = strings.ReplaceAll(strings.TrimSpace(s), " ", "")
	mult := 1.0
	for _, suf := range []struct {
		s string
		m float64
	}{{"juta", 1e6}, {"jt", 1e6}, {"ribu", 1e3}, {"rb", 1e3}, {"k", 1e3}} {
		if v, ok := strings.CutSuffix(s, suf.s); ok {
			s, mult = v, suf.m
			break
		}
	}
	var n int64
	if mult > 1 {
		f, err := strconv.ParseFloat(strings.ReplaceAll(s, ",", "."), 64)
		if err != nil || f < 0 {
			return nil, fmt.Errorf("angka tidak valid")
		}
		n = int64(f * mult)
	} else {
		if i := strings.LastIndex(s, ","); i >= 0 && len(s)-i <= 3 {
			s = s[:i]
		}
		v, err := strconv.ParseInt(strings.NewReplacer(".", "", ",", "").Replace(s), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("angka tidak valid")
		}
		n = v
	}
	if n < 0 || n > MaxLoss {
		return nil, fmt.Errorf("di luar batas")
	}
	return &n, nil
}
