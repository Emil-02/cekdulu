package whatsapp

import (
	"strings"
	"testing"

	"github.com/Emil-02/cekdulu/internal/check"
	"github.com/Emil-02/cekdulu/internal/score"
)

func TestFormatResult(t *testing.T) {
	out := FormatResult(check.Result{
		Target: score.TargetLink,
		Input:  "https://bca-hadiah.xyz/klaim",
		Level:  score.LevelDanger,
		Score:  92,
		Reasons: []score.Reason{
			{Message: "Domain mirip merek terkenal", Advice: "Jangan isi data pribadi", Score: 40},
		},
	})
	for _, want := range []string{"🔗", "*BAHAYA*", "skor 92/100", "hxxps://bca-hadiah[.]xyz/klaim", "Domain mirip", "💡 Jangan isi data"} {
		if !strings.Contains(out, want) {
			t.Errorf("FormatResult tidak memuat %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "<") || strings.Contains(out, "&lt;") {
		t.Errorf("format harus teks polos, bukan HTML:\n%s", out)
	}
}

func TestFormatResultSanitizesAndTruncates(t *testing.T) {
	out := FormatResult(check.Result{
		Target:  score.TargetPhone,
		Input:   "0812****_7890",
		Level:   score.LevelWarning,
		Score:   30,
		Reasons: []score.Reason{{Message: strings.Repeat("a", 500), Score: 10}},
	})
	if strings.Contains(out, "_") || len([]rune(out)) > MaxMessageLen {
		t.Fatalf("format tidak aman atau terlalu panjang: %q", out)
	}
	if !strings.Contains(out, "*WASPADA*") {
		t.Fatalf("badge hilang: %q", out)
	}
}

func TestFormatResultsFooter(t *testing.T) {
	out := FormatResults(nil)
	if !strings.Contains(out, "Penilaian otomatis") {
		t.Fatalf("footer hilang: %q", out)
	}
}
