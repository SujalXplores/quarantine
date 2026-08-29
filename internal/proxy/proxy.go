// Package proxy serves the npm registry API, filtering packuments and
// enforcing policy on every tarball before npm can write it to node_modules.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"quarantine/internal/cas"
	"quarantine/internal/policy"
	"quarantine/internal/registry"
	"quarantine/internal/tarball"
)

// Handler answers the registry requests npm makes.
//
// Concurrency model: net/http runs each request on its own goroutine and this
// handler starts none of its own. Upstream fetches pass through a fixed size
// semaphore, and concurrent requests for the same packument or tarball collapse
// into one upstream fetch through an in process flight group, so a burst of npm
// workers cannot multiply into a burst of upstream requests.
type Handler struct {
	store   *cas.Store
	source  registry.Source
	cache   *registry.Cache
	engine  *policy.Engine
	journal *Journal

	sem    chan struct{}
	flight flightGroup
	mu     sync.Mutex
}

// Options configures a Handler.
type Options struct {
	Store   *cas.Store
	Source  registry.Source
	Cache   *registry.Cache
	Engine  *policy.Engine
	Journal *Journal
	// MaxUpstream bounds concurrent upstream fetches. Zero means 8.
	MaxUpstream int
}

// New returns a Handler. Every field of Options except MaxUpstream is
// required.
func New(opts Options) (*Handler, error) {
	switch {
	case opts.Store == nil:
		return nil, errors.New("proxy: a store is required")
	case opts.Source == nil:
		return nil, errors.New("proxy: a source is required")
	case opts.Cache == nil:
		return nil, errors.New("proxy: a packument cache is required")
	case opts.Engine == nil:
		return nil, errors.New("proxy: a policy engine is required")
	case opts.Journal == nil:
		return nil, errors.New("proxy: a decision journal is required")
	}
	max := opts.MaxUpstream
	if max <= 0 {
		max = 8
	}
	return &Handler{
		store:   opts.Store,
		source:  opts.Source,
		cache:   opts.Cache,
		engine:  opts.Engine,
		journal: opts.Journal,
		sem:     make(chan struct{}, max),
	}, nil
}

// ServeHTTP routes the four paths npm actually uses.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		plain(w, http.StatusMethodNotAllowed, "quarantine is a read only proxy, "+r.Method+" is not supported\n")
		return
	}
	escaped := r.URL.EscapedPath()
	switch {
	case escaped == "/":
		plain(w, http.StatusOK, "quarantine proxy, upstream "+h.source.Describe()+"\n")
	case escaped == "/-/ping":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("{}"))
	case strings.HasPrefix(escaped, registry.TarballPrefix):
		h.serveTarball(w, r, escaped)
	case strings.HasPrefix(escaped, "/-/"):
		plain(w, http.StatusNotFound, "quarantine does not implement "+escaped+"\n")
	default:
		h.servePackument(w, r, escaped)
	}
}

func (h *Handler) servePackument(w http.ResponseWriter, r *http.Request, escaped string) {
	name, err := url.PathUnescape(strings.TrimPrefix(escaped, "/"))
	if err != nil || name == "" {
		plain(w, http.StatusBadRequest, "quarantine could not decode the package name in "+escaped+"\n")
		return
	}

	raw, err := h.packument(r.Context(), name)
	if err != nil {
		h.writeFetchError(w, name, err)
		return
	}
	doc, err := registry.Parse(raw)
	if err != nil {
		plain(w, http.StatusBadGateway, fmt.Sprintf("quarantine could not parse the packument for %s: %v\n", name, err))
		return
	}

	var removed []policy.Decision
	for _, version := range doc.Versions() {
		v, ok := doc.Version(version)
		if !ok {
			continue
		}
		published, _ := doc.PublishTime(version)
		ds := h.engine.EvaluateVersion(policy.VersionInput{
			Name:      name,
			Version:   version,
			Publisher: v.Publisher,
			Published: published,
		})
		h.journal.Record(ds...)
		if policy.Worst(ds) != policy.Block {
			continue
		}
		doc.Delete(version)
		removed = append(removed, policy.Blocking(ds)...)
	}
	for _, fix := range doc.FixDistTags() {
		h.journal.Note(tagFixNote(name, fix))
	}
	doc.RewriteTarballs(baseURL(r))

	body, err := doc.Encode()
	if err != nil {
		plain(w, http.StatusInternalServerError, fmt.Sprintf("quarantine could not encode the filtered packument for %s: %v\n", name, err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Quarantine-Removed-Versions", strconv.Itoa(len(removed)))
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}

func tagFixNote(name string, fix registry.TagFix) string {
	if fix.To == "" {
		return fmt.Sprintf("dist-tag %s of %s pointed at %s, which policy removed, and no version survived, so the tag was dropped", fix.Tag, name, fix.From)
	}
	return fmt.Sprintf("dist-tag %s of %s pointed at %s, which policy removed, so it was demoted to %s", fix.Tag, name, fix.From, fix.To)
}

func (h *Handler) serveTarball(w http.ResponseWriter, r *http.Request, escaped string) {
	name, version, ok := registry.ParseTarballPath(escaped)
	if !ok {
		plain(w, http.StatusBadRequest, "quarantine could not read a package name and version out of "+escaped+"\n")
		return
	}
	ctx := r.Context()

	raw, err := h.packument(ctx, name)
	if err != nil {
		h.writeFetchError(w, name, err)
		return
	}
	doc, err := registry.Parse(raw)
	if err != nil {
		plain(w, http.StatusBadGateway, fmt.Sprintf("quarantine could not parse the packument for %s: %v\n", name, err))
		return
	}
	v, ok := doc.Version(version)
	if !ok {
		plain(w, http.StatusNotFound, fmt.Sprintf("quarantine: %s@%s is not in the packument for %s\n", name, version, name))
		return
	}
	published, _ := doc.PublishTime(version)

	// The packument filter already hid blocked versions from npm's resolver.
	// Running the same rules here stops a hand written tarball request from
	// walking around it.
	ds := h.engine.EvaluateVersion(policy.VersionInput{
		Name: name, Version: version, Publisher: v.Publisher, Published: published,
	})
	h.journal.Record(ds...)
	if blocking := policy.Blocking(ds); len(blocking) > 0 {
		h.deny(w, blocking)
		return
	}

	expected := ""
	if v.Integrity != "" {
		hexDigest, err := cas.IntegrityToHex(v.Integrity)
		if err != nil {
			h.journal.Note(fmt.Sprintf("%s@%s: %v, the registry digest cannot be checked", name, version, err))
		} else {
			expected = hexDigest
		}
	} else {
		h.journal.Note(fmt.Sprintf("%s@%s: the packument carries no sha512 integrity, so the first fetch is checked against nothing", name, version))
	}

	data, cached, err := h.tarballBytes(ctx, name, version, expected, v.Tarball)
	if err != nil {
		h.writeFetchError(w, name+"@"+version, err)
		return
	}

	digest := cas.Digest(data)
	info, err := tarball.Inspect(ctx, data)
	if err != nil {
		plain(w, http.StatusBadGateway, fmt.Sprintf("quarantine could not read the tarball for %s@%s: %v\n", name, version, err))
		return
	}
	tds := h.engine.EvaluateTarball(policy.TarballInput{
		Name: name, Version: version, Digest: digest, Expected: expected, Info: info,
	})
	h.journal.Record(tds...)
	if blocking := policy.Blocking(tds); len(blocking) > 0 {
		h.deny(w, blocking)
		return
	}

	if !cached {
		if _, err := h.store.Put(ctx, data); err != nil {
			plain(w, http.StatusInternalServerError, fmt.Sprintf("quarantine could not store %s@%s: %v\n", name, version, err))
			return
		}
		entry := cas.Entry{
			Name: name, Version: version, Digest: digest,
			Publisher: v.Publisher, Published: published,
			UnpackedSize: info.UnpackedSize, InstallScripts: info.InstallScripts(),
		}
		if err := h.store.Record(entry); err != nil {
			plain(w, http.StatusInternalServerError, fmt.Sprintf("quarantine could not record %s@%s: %v\n", name, version, err))
			return
		}
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	if integrity, err := cas.HexToIntegrity(digest); err == nil {
		w.Header().Set("X-Quarantine-Integrity", integrity)
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		w.Write(data)
	}
}

// tarballBytes returns the tarball and whether it came from the local store.
func (h *Handler) tarballBytes(ctx context.Context, name, version, expected, upstreamURL string) ([]byte, bool, error) {
	if expected != "" && h.store.Has(expected) {
		data, err := h.store.Get(ctx, expected)
		if err == nil {
			return data, true, nil
		}
	}
	data, err := h.fetch(ctx, "tarball:"+name+"@"+version, func() ([]byte, error) {
		return h.source.Tarball(ctx, name, version, upstreamURL)
	})
	if err != nil {
		return nil, false, err
	}
	return data, false, nil
}

// packument returns raw upstream bytes, preferring a live fetch and falling
// back to the on disk cache when the source refuses or fails.
func (h *Handler) packument(ctx context.Context, name string) ([]byte, error) {
	body, err := h.fetch(ctx, "packument:"+name, func() ([]byte, error) {
		return h.source.Packument(ctx, name)
	})
	if err == nil {
		h.mu.Lock()
		saveErr := h.cache.Save(name, body)
		h.mu.Unlock()
		if saveErr != nil {
			h.journal.Note("could not cache the packument for " + name + ": " + saveErr.Error())
		}
		return body, nil
	}
	if errors.Is(err, registry.ErrNotFound) {
		return nil, err
	}
	cached, cacheErr := h.cache.Load(name)
	if cacheErr != nil {
		return nil, err
	}
	return cached, nil
}

// fetch runs fn under the upstream semaphore, collapsing concurrent callers
// with the same key into one execution.
func (h *Handler) fetch(ctx context.Context, key string, fn func() ([]byte, error)) ([]byte, error) {
	return h.flight.Do(key, func() ([]byte, error) {
		select {
		case h.sem <- struct{}{}:
			defer func() { <-h.sem }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return fn()
	})
}

func (h *Handler) deny(w http.ResponseWriter, blocking []policy.Decision) {
	var b strings.Builder
	for _, d := range blocking {
		b.WriteString(d.Reason)
		b.WriteByte('\n')
	}
	w.Header().Set("X-Quarantine-Rule", string(blocking[0].Rule))
	// npm prints the npm-notice header verbatim but not the response body, so
	// the reason has to travel in both for a person to see it.
	w.Header().Set("npm-notice", oneLine(blocking[0].Reason))
	plain(w, http.StatusForbidden, b.String())
}

func (h *Handler) writeFetchError(w http.ResponseWriter, what string, err error) {
	switch {
	case errors.Is(err, registry.ErrNotFound):
		plain(w, http.StatusNotFound, "quarantine: "+what+" is not in the upstream registry\n")
	case errors.Is(err, registry.ErrOffline):
		plain(w, http.StatusServiceUnavailable, "quarantine is in offline mode and "+what+" is not in the local cache. Start it without the offline subcommand to fetch it, or point -upstream at a fixture directory.\n")
	case errors.Is(err, context.Canceled):
		plain(w, http.StatusRequestTimeout, "quarantine: the request for "+what+" was cancelled\n")
	default:
		plain(w, http.StatusBadGateway, "quarantine could not fetch "+what+": "+err.Error()+"\n")
	}
}

func plain(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	w.Write([]byte(body))
}

// baseURL is the URL npm reached us on, which is what rewritten tarball URLs
// must point back at.
func baseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}
