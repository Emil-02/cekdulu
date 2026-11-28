// Command cekdulu-moderator opens a local moderator console for a CekDulu API.
package main

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"time"
)

//go:embed index.html panel.js
var assets embed.FS

var validID = regexp.MustCompile("^[A-Za-z0-9_-]{1,128}$")

func panel(api *url.URL, token, password, host string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, assets, "index.html") })
	mux.HandleFunc("GET /panel.js", func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, assets, "panel.js") })
	client := &http.Client{Timeout: 35 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	relay := func(w http.ResponseWriter, r *http.Request) {
		for _, key := range []string{"id", "evidence"} {
			if value := r.PathValue(key); value != "" && !validID.MatchString(value) {
				http.Error(w, "ID tidak valid", 400)
				return
			}
		}
		if action := r.PathValue("action"); action != "" && action != "approve" && action != "reject" {
			http.NotFound(w, r)
			return
		}
		target := api.JoinPath("api/v1/admin", r.URL.Path)
		target.RawQuery = r.URL.RawQuery
		var body io.Reader
		if r.Method == http.MethodPost {
			if r.Header.Get("Origin") != "http://"+host || r.Header.Get("Content-Type") != "application/json" {
				http.Error(w, "Permintaan tidak diizinkan", 403)
				return
			}
			body = http.MaxBytesReader(w, r.Body, 16<<10)
		}
		request, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), body)
		if err != nil {
			http.Error(w, "Permintaan tidak valid", 400)
			return
		}
		request.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := client.Do(request)
		if err != nil {
			http.Error(w, "API tidak dapat dihubungi", 502)
			return
		}
		defer response.Body.Close()
		if response.StatusCode >= 300 && response.StatusCode < 400 {
			http.Error(w, "Alamat API mengalihkan permintaan", 502)
			return
		}
		w.Header().Set("Content-Type", response.Header.Get("Content-Type"))
		if r.PathValue("evidence") != "" {
			w.Header().Set("Content-Disposition", "attachment")
			w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
		}
		w.WriteHeader(response.StatusCode)
		io.Copy(w, response.Body)
	}
	for _, route := range []string{"GET /reports", "GET /reports/{id}", "GET /reports/{id}/evidence/{evidence}", "POST /reports/{id}/{action}"} {
		mux.HandleFunc(route, relay)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
		if r.Host != host {
			http.Error(w, "Host tidak diizinkan", 403)
			return
		}
		user, pass, ok := r.BasicAuth()
		if !ok || user != "moderator" || subtle.ConstantTimeCompare([]byte(pass), []byte(password)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="Panel CekDulu"`)
			http.Error(w, "Masuk sebagai moderator", 401)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func main() {
	raw := os.Getenv("CEKDULU_API_URL")
	if raw == "" {
		raw = "http://127.0.0.1:8080"
	}
	api, err := url.Parse(raw)
	if err != nil || api.Hostname() == "" || api.User != nil || api.RawQuery != "" || api.Fragment != "" || !(api.Scheme == "https" || (api.Scheme == "http" && (api.Hostname() == "localhost" || net.ParseIP(api.Hostname()).IsLoopback()))) {
		log.Fatal("CEKDULU_API_URL harus HTTPS atau HTTP loopback")
	}
	token := os.Getenv("CEKDULU_MODERATOR_TOKEN")
	if token == "" {
		log.Fatal("Atur CEKDULU_MODERATOR_TOKEN sesuai token moderator API")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	secret := make([]byte, 24)
	rand.Read(secret)
	pass := base64.RawURLEncoding.EncodeToString(secret)
	host := listener.Addr().String()
	fmt.Fprintf(os.Stderr, "Panel moderator: http://%s\nPengguna: moderator\nSandi sesi lokal: %s\n", host, pass)
	srv := http.Server{Handler: panel(api, token, pass, host), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 45 * time.Second}
	log.Fatal(srv.Serve(listener))
}
