package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"
)

const (
	version     = "0.1.2"
	userAgent   = "LessClucked/" + version + " (+https://github.com/caffinatedchicken/LessClucked)"
	maxDownload = 64 << 20
)

type Fetched struct {
	Body               string
	ETag, LastModified string
	NotModified        bool
}

type Fetcher struct {
	Client  *http.Client
	Backoff time.Duration
}

func newFetcher() *Fetcher {
	return &Fetcher{Backoff: 2 * time.Second, Client: &http.Client{
		Timeout: 90 * time.Second,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if r.URL.Scheme != "https" {
				return errors.New("refusing redirect away from https")
			}
			if len(via) > 5 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}}
}

func readLimited(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxDownload+1))
	if err == nil && len(b) > maxDownload {
		err = fmt.Errorf("larger than %d MB", maxDownload>>20)
	}
	return string(b), err
}

// Get downloads a feed. Only temporary problems are retried.
func (f *Fetcher) Get(ctx context.Context, rawURL, etag, lastMod string) (*Fetched, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "file" {
		p := u.Path
		if len(p) > 2 && p[0] == '/' && p[2] == ':' { // file:///C:/lists/x.txt on Windows
			p = p[1:]
		}
		h, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		body, err := readLimited(h)
		return &Fetched{Body: body}, err
	}
	for try := 0; ; try++ {
		res, retry, err := f.once(ctx, rawURL, etag, lastMod)
		if err == nil || !retry || try == 2 {
			return res, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(f.Backoff << try):
		}
	}
}

func (f *Fetcher) once(ctx context.Context, u, etag, lastMod string) (*Fetched, bool, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", userAgent)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastMod != "" {
		req.Header.Set("If-Modified-Since", lastMod)
	}
	res, err := f.Client.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotModified && (etag != "" || lastMod != "") {
		return &Fetched{NotModified: true}, false, nil
	}
	if res.StatusCode != http.StatusOK {
		// 429 is not retried: the next scheduled run is soon enough.
		return nil, res.StatusCode >= 500, fmt.Errorf("server answered %s", res.Status)
	}
	body, err := readLimited(res.Body)
	if err != nil {
		return nil, false, err
	}
	return &Fetched{Body: body, ETag: res.Header.Get("ETag"), LastModified: res.Header.Get("Last-Modified")}, false, nil
}
