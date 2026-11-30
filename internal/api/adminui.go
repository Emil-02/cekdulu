package api

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

// adminFS holds the dependency-free moderator panel served at /admin/.
//
//go:embed admin/*
var adminFS embed.FS

var adminFiles = func() fs.FS {
	sub, err := fs.Sub(adminFS, "admin")
	if err != nil {
		panic(err)
	}
	return sub
}()

const adminCSP = "default-src 'self'; script-src 'self'; style-src 'self'; " +
	"img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; " +
	"base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

// handleAdminUI serves the static moderator panel. The token never appears in
// the URL or the HTML: admin.js keeps it in sessionStorage and sends it as a
// Bearer header to the same-origin API.
func (s *Server) handleAdminUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", adminCSP)
	if r.URL.Path == "/admin" {
		http.Redirect(w, r, "/admin/", http.StatusFound)
		return
	}
	req := r.Clone(r.Context())
	req.URL.Path = strings.TrimPrefix(r.URL.Path, "/admin")
	if req.URL.Path == "" {
		req.URL.Path = "/"
	}
	http.FileServer(http.FS(adminFiles)).ServeHTTP(w, req)
}
