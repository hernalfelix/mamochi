package hub

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"
)

// siteHandler serves the embedded website. HTML pages get the content hash
// of the site stamped into asset URLs (__V__), so a deploy shows up at once
// instead of after browser and CDN caches expire.
func siteHandler(site fs.FS) http.Handler {
	files := http.FileServerFS(site)
	version := siteVersion(site)
	pages := map[string][]byte{}
	_ = fs.WalkDir(site, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".html") {
			if b, err := fs.ReadFile(site, p); err == nil {
				pages["/"+p] = bytes.ReplaceAll(b, []byte("__V__"), []byte(version))
			}
		}
		return nil
	})
	started := time.Now()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		// Clean URLs: /docs serves docs.html, and old .html links redirect.
		if strings.HasSuffix(p, ".html") {
			clean := strings.TrimSuffix(strings.TrimSuffix(p, ".html"), "index")
			if q := r.URL.RawQuery; q != "" {
				clean += "?" + q
			}
			http.Redirect(w, r, clean, http.StatusMovedPermanently)
			return
		}
		if strings.HasSuffix(p, "/") {
			p += "index.html"
		} else if _, ok := pages[p+".html"]; ok {
			p += ".html"
		}
		if body, ok := pages[p]; ok {
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			http.ServeContent(w, r, path.Base(p), started, bytes.NewReader(body))
			return
		}
		if r.URL.Query().Get("v") == version {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=300")
		}
		files.ServeHTTP(w, r)
	})
}

func siteVersion(site fs.FS) string {
	var names []string
	_ = fs.WalkDir(site, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			names = append(names, p)
		}
		return nil
	})
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		b, _ := fs.ReadFile(site, n)
		h.Write([]byte(n))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))[:10]
}
