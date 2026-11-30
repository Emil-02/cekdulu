// Package whatsapp implements a CekDulu bot on Meta's WhatsApp Business Cloud
// API. Incoming webhooks are authenticated with an HMAC-SHA256 signature and
// replies are plain text with defanged links, sent over net/http without any
// third-party dependency.
package whatsapp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultGraphBase is the Graph API version used by the bot. Override with
// WHATSAPP_GRAPH_BASE for testing or proxies.
const DefaultGraphBase = "https://graph.facebook.com/v21.0"

// MaxDownloadSize caps APK downloads from the Graph API (64 MB, matching the
// API's check/apk limit).
const MaxDownloadSize = 64 << 20

const maxResponseSize = 1 << 20

// Client calls the Graph API. Errors never contain the access token.
type Client struct {
	token   string
	phoneID string
	base    string
	http    *http.Client
}

// NewClient returns a client. base defaults to DefaultGraphBase.
func NewClient(token, phoneID, base string, hc *http.Client) *Client {
	if base == "" {
		base = DefaultGraphBase
	}
	if hc == nil {
		hc = &http.Client{Timeout: 90 * time.Second}
	}
	return &Client{
		token:   token,
		phoneID: phoneID,
		base:    strings.TrimRight(base, "/"),
		http:    hc,
	}
}

// APIError is a non-2xx response from the Graph API.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("whatsapp Graph API: HTTP %d: %s", e.Status, e.Message)
}

// scrub removes credentials from transport errors before they are returned
// or logged. url.Error embeds the full request URL, including the token in
// query strings of media URLs.
func (c *Client) scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	msg := err.Error()
	msg = strings.ReplaceAll(msg, c.token, "<token>")
	msg = strings.ReplaceAll(msg, c.phoneID, "<phone-id>")
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("whatsapp: %w", context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("whatsapp: %w", context.DeadlineExceeded)
	}
	return fmt.Errorf("whatsapp: %s", msg)
}

func (c *Client) do(ctx context.Context, req *http.Request) (*http.Response, error) {
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, c.scrub(err)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp, nil
	}
	defer resp.Body.Close()
	var body struct {
		Error struct {
			Message string `json:"message"`
			Code    int    `json:"code"`
		} `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&body)
	msg := body.Error.Message
	if msg == "" {
		msg = http.StatusText(resp.StatusCode)
	}
	msg = strings.ReplaceAll(msg, c.token, "<token>")
	return nil, &APIError{Status: resp.StatusCode, Message: msg}
}

// SendText sends a plain-text message with link previews disabled.
func (c *Client) SendText(ctx context.Context, to, text string) error {
	body := map[string]any{
		"messaging_product": "whatsapp",
		"to":                to,
		"type":              "text",
		"text":              map[string]any{"body": text, "preview_url": false},
	}
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/"+c.phoneID+"/messages", bytes.NewReader(buf))
	if err != nil {
		return c.scrub(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.do(ctx, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseSize))
	return nil
}

// Download fetches a media object by ID, up to MaxDownloadSize bytes.
func (c *Client) Download(ctx context.Context, mediaID string) ([]byte, error) {
	endpoint := c.base + "/" + mediaID + "?phone_number_id=" + url.QueryEscape(c.phoneID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, c.scrub(err)
	}
	resp, err := c.do(ctx, req)
	if err != nil {
		return nil, err
	}
	var meta struct {
		URL string `json:"url"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&meta)
	_ = resp.Body.Close()
	if err != nil || meta.URL == "" {
		return nil, fmt.Errorf("whatsapp: media tidak tersedia")
	}

	req, err = http.NewRequestWithContext(ctx, http.MethodGet, meta.URL, nil)
	if err != nil {
		return nil, c.scrub(err)
	}
	resp, err = c.do(ctx, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxDownloadSize+1))
	if err != nil {
		return nil, c.scrub(err)
	}
	if len(data) > MaxDownloadSize {
		return nil, fmt.Errorf("whatsapp: file lebih dari %d MB", MaxDownloadSize>>20)
	}
	return data, nil
}

// VerifySignature checks Meta's X-Hub-Signature-256 header against the raw
// webhook body. An empty secret always fails.
func VerifySignature(secret string, body []byte, header string) bool {
	if secret == "" {
		return false
	}
	encoded, ok := strings.CutPrefix(header, "sha256=")
	if !ok {
		return false
	}
	given, err := hex.DecodeString(encoded)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return subtle.ConstantTimeCompare(given, mac.Sum(nil)) == 1
}
