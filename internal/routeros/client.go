// Package routeros is a small RouterOS v7 REST API transport. Policy and
// route ownership live in internal/routes.
package routeros

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Options struct {
	BaseURL        string
	Username       string
	Password       string
	InsecureTLS    bool
	RequestTimeout time.Duration
}

type Client struct {
	base     *url.URL
	username string
	password string
	http     *http.Client
}

func NewClient(opts Options) (*Client, error) {
	if opts.BaseURL == "" {
		return nil, fmt.Errorf("routeros: empty base URL")
	}
	u, err := url.Parse(strings.TrimRight(opts.BaseURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("routeros: bad base URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("routeros: base URL must be http(s)://host[:port]")
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 10 * time.Second
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: opts.InsecureTLS}} //nolint:gosec // explicit self-signed RouterOS option
	return &Client{
		base: u, username: opts.Username, password: opts.Password,
		http: &http.Client{Timeout: opts.RequestTimeout, Transport: tr},
	}, nil
}

// Do sends one REST request below /rest. out may be nil; a successful empty
// response is accepted for mutations. Response sizes are bounded but large
// enough for trimmed route snapshots.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, in, out any) error {
	u := *c.base
	u.Path = "/rest" + path
	// RouterOS resource identifiers contain a literal '*' (for example
	// *800000E0). Go's default path escaping turns that into %2A, which RouterOS
	// rejects with "missing or invalid resource identifier" on DELETE. Keep the
	// already-composed request path in RawPath so the asterisk is sent literally;
	// query values and JSON request bodies still use their normal encoders.
	u.RawPath = u.Path
	u.RawQuery = ""
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	var reader io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("routeros: encode request: %w", err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return fmt.Errorf("routeros: build request: %w", err)
	}
	req.SetBasicAuth(c.username, c.password)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("routeros %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	const maxBody = 32 << 20
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("routeros %s %s: read response: %w", method, path, err)
	}
	if len(respBody) > maxBody {
		return fmt.Errorf("routeros %s %s: response exceeds %d bytes", method, path, maxBody)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := strings.TrimSpace(string(respBody))
		if len(msg) > 400 {
			msg = msg[:400] + "..."
		}
		return fmt.Errorf("routeros %s %s: HTTP %d: %s", method, path, resp.StatusCode, msg)
	}
	if out == nil || len(bytes.TrimSpace(respBody)) == 0 {
		return nil
	}
	if err := json.Unmarshal(respBody, out); err != nil {
		return fmt.Errorf("routeros %s %s: decode response: %w", method, path, err)
	}
	return nil
}
