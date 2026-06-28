package shinobi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

const userAgent = "shinobi/" + Version + " (+passive recon)"

// Session is a shared HTTP client plus configured API keys, handed to each
// source so they don't each re-implement transport concerns.
type Session struct {
	Client *http.Client
	Keys   map[string]string
}

// NewSession builds a Session honoring timeout, proxy, and TLS settings.
func NewSession(opts *Options, keys map[string]string) (*Session, error) {
	transport := &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     30 * time.Second,
	}
	if opts.Insecure {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	if opts.Proxy != "" {
		p, err := url.Parse(opts.Proxy)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy %q: %w", opts.Proxy, err)
		}
		transport.Proxy = http.ProxyURL(p)
	}
	return &Session{
		Client: &http.Client{
			Transport: transport,
			Timeout:   opts.TimeoutDuration(),
		},
		Keys: keys,
	}, nil
}

// GetText fetches a URL and returns the body as a string.
func (s *Session) GetText(ctx context.Context, rawURL string, headers map[string]string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", userAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// GetJSON fetches a URL and unmarshals the JSON body into out.
func (s *Session) GetJSON(ctx context.Context, rawURL string, headers map[string]string, out interface{}) error {
	text, err := s.GetText(ctx, rawURL, headers)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(text), out)
}
