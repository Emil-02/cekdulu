// Command cekdulu-whatsapp runs the CekDulu WhatsApp Business Cloud bot.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Emil-02/cekdulu/internal/app"
	"github.com/Emil-02/cekdulu/internal/whatsapp"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	get := func(key string) string {
		return strings.TrimSpace(os.Getenv(key))
	}
	accessToken := get("WHATSAPP_ACCESS_TOKEN")
	phoneID := get("WHATSAPP_PHONE_NUMBER_ID")
	verifyToken := get("WHATSAPP_VERIFY_TOKEN")
	appSecret := get("WHATSAPP_APP_SECRET")
	switch {
	case accessToken == "":
		return fmt.Errorf("WHATSAPP_ACCESS_TOKEN belum diatur")
	case phoneID == "":
		return fmt.Errorf("WHATSAPP_PHONE_NUMBER_ID belum diatur")
	case verifyToken == "":
		return fmt.Errorf("WHATSAPP_VERIFY_TOKEN belum diatur")
	case appSecret == "":
		return fmt.Errorf("WHATSAPP_APP_SECRET belum diatur")
	}

	cfg, err := app.FromEnv(os.Getenv, true)
	if err != nil {
		return err
	}
	openCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	a, err := app.Open(openCtx, cfg)
	cancel()
	if err != nil {
		return err
	}
	defer a.Close()

	if !a.Persistent {
		log.Warn("DATABASE_URL belum diatur: laporan dari bot disimpan di memori dan hilang saat bot berhenti")
	}
	if a.Hasher == nil {
		log.Warn("CEKDULU_HMAC_KEY belum diatur: laporan nomor HP dan rekening dinonaktifkan")
	}

	bot := whatsapp.New(whatsapp.Options{
		Client:      whatsapp.NewClient(accessToken, phoneID, get("WHATSAPP_GRAPH_BASE"), nil),
		VerifyToken: verifyToken,
		AppSecret:   appSecret,
		Service:     a.Service,
		Store:       a.Store,
		Hasher:      a.Hasher,
		CheckRate:   whatsapp.DefaultCheckRate,
		ReportRate:  whatsapp.DefaultReportRate,
		Logger:      log,
	})
	port := get("WHATSAPP_PORT")
	if port == "" {
		port = "8081"
	}
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           bot,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}

	errc := make(chan error, 1)
	go func() {
		log.Info("bot WhatsApp berjalan", "addr", srv.Addr)
		errc <- srv.ListenAndServe()
	}()

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("menghentikan bot WhatsApp")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
	}
	return nil
}
