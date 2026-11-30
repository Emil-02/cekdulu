package whatsapp

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/Emil-02/cekdulu/internal/check"
	"github.com/Emil-02/cekdulu/internal/link"
	"github.com/Emil-02/cekdulu/internal/score"
)

// MaxMessageLen keeps replies below WhatsApp's 4096 character limit.
const MaxMessageLen = 4000

const helpText = `*CekDulu* — cek dulu sebelum percaya.

Kirim:
• link mencurigakan
• nomor HP yang menghubungimu
• rekening, contoh: bca 1234567890
• file APK (jangan dibuka, kirim saja ke sini)

Kata kunci:
cek <teks> — cek isi pesan
rekening <bank nomor> — cek rekening/e-wallet
lapor — laporkan penipuan
status <id> — cek status laporan
privasi — data apa yang disimpan
batal — batalkan laporan`

const privacyText = `*Privasi CekDulu*

• Isi pesan tidak disimpan. Bot hanya mengambil link, nomor HP, rekening, atau APK untuk dicek.
• Saat melapor, kontak pelapor disimpan sebagai hash HMAC agar tidak bisa dibaca.
• Nomor HP dan rekening ditampilkan tersamar, mis. 0812****890.
• Laporan baru dipakai setelah diperiksa moderator. Indikator yang keliru bisa disanggah.`

const footer = "\n\n_Penilaian otomatis, bukan tuduhan hukum. Skor rendah tidak menjamin aman._"

var kindIcon = map[string]string{
	score.TargetLink:    "🔗",
	score.TargetPhone:   "📱",
	score.TargetAccount: "🏦",
	score.TargetAPK:     "📦",
}

func badge(level string) string {
	switch level {
	case score.LevelDanger:
		return "*BAHAYA*"
	case score.LevelWarning:
		return "*WASPADA*"
	}
	return "*RISIKO RENDAH*"
}

// plain strips characters that would break WhatsApp's *bold* / _italic_
// markup when quoting API data.
func plain(s string) string {
	r := strings.NewReplacer("*", "", "_", "", "`", "", "\r", " ", "\n", " ")
	return r.Replace(s)
}

// defang makes a URL or domain non-clickable: hxxps://bca-hadiah[.]xyz.
func defang(s string) string {
	s = truncate(s, 80)
	s = strings.Replace(s, "http", "hxxp", 1)
	return strings.ReplaceAll(s, ".", "[.]")
}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// FormatResult renders one check result as WhatsApp plain text.
func FormatResult(res check.Result) string {
	var b strings.Builder
	label := plain(res.Input)
	var final string
	if res.Target == score.TargetLink {
		if rep, ok := res.Details.(link.Report); ok {
			if rep.Domain != "" {
				label = rep.Host
			}
			if rep.FinalURL != "" {
				final = rep.Domain
			}
		}
		label = defang(label)
	}
	fmt.Fprintf(&b, "%s *%s*\n%s (skor %d/100)", kindIcon[res.Target], plain(truncate(label, 80)), badge(res.Level), res.Score)
	if final != "" {
		fmt.Fprintf(&b, "\n↪️ Mengarah ke %s", defang(final))
	}

	var shown []score.Reason
	for _, r := range res.Reasons {
		if r.Score > 0 {
			shown = append(shown, r)
		}
	}
	if len(shown) == 0 {
		shown = res.Reasons
	}
	if len(shown) > 4 {
		shown = shown[:4]
	}
	for _, r := range shown {
		fmt.Fprintf(&b, "\n• %s", plain(truncate(r.Message, 300)))
	}
	if len(shown) == 0 {
		switch res.Target {
		case score.TargetPhone, score.TargetAccount:
			b.WriteString("\n• Belum ada laporan terverifikasi. Penipu sering berganti nomor, jadi tetap waspada.")
		default:
			b.WriteString("\n• Tidak ditemukan tanda bahaya pada pemeriksaan ini.")
		}
	}
	for _, r := range shown {
		if r.Advice != "" && r.Score > 0 {
			fmt.Fprintf(&b, "\n💡 %s", plain(truncate(r.Advice, 300)))
			break
		}
	}
	return b.String()
}

// FormatResults joins several results and adds the disclaimer.
func FormatResults(results []check.Result) string {
	var b strings.Builder
	for i, r := range results {
		part := FormatResult(r)
		if i > 0 {
			part = "\n\n" + part
		}
		if utf8.RuneCountInString(b.String()+part+footer) > MaxMessageLen-100 {
			fmt.Fprintf(&b, "\n\n…%d hasil lain tidak ditampilkan. Kirim satu per satu.", len(results)-i)
			break
		}
		b.WriteString(part)
	}
	b.WriteString(footer)
	return b.String()
}
