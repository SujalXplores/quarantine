package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"quarantine/internal/proxy"
	"quarantine/internal/registry"
)

// serve runs the proxy. In offline mode nothing is fetched upstream: the store
// and packument cache are replayed, and a miss is an error rather than a fetch.
func serve(ctx context.Context, args []string, stdout, stderr io.Writer, offline bool) error {
	name := "up"
	if offline {
		name = "offline"
	}

	var (
		addr        *string
		maxUpstream *int
		timeout     *time.Duration
	)
	s, _, err := start(name, args, stdout, stderr, func(fs *flag.FlagSet) {
		addr = fs.String("addr", ":4873", "address to listen on")
		maxUpstream = fs.Int("max-upstream", 8, "concurrent upstream fetches")
		timeout = fs.Duration("upstream-timeout", 30*time.Second, "upstream request timeout")
	})
	if err != nil {
		return err
	}
	defer s.close()

	var source registry.Source = registry.OfflineSource{}
	if !offline {
		if source, err = s.source(*timeout); err != nil {
			return err
		}
	}

	journal, err := proxy.OpenJournal(filepath.Join(s.cacheDir, "decisions.log"), stderr)
	if err != nil {
		return err
	}
	defer journal.Close()

	handler, err := proxy.New(proxy.Options{
		Store:       s.store,
		Source:      source,
		Cache:       s.cache,
		Engine:      s.engine,
		Journal:     journal,
		MaxUpstream: *maxUpstream,
	})
	if err != nil {
		return err
	}

	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", *addr, err)
	}

	s.printBanner(stdout, listener.Addr().String(), source.Describe())

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}

	idle := make(chan error, 1)
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		idle <- srv.Shutdown(shutdownCtx)
	}()

	if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	if err := <-idle; err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	fmt.Fprintln(stdout, "quarantine stopped")
	return nil
}

// printBanner states the policy in force before the first request arrives, so
// what the proxy will and will not do is on screen rather than assumed.
func (s *session) printBanner(w io.Writer, addr, upstream string) {
	fmt.Fprintf(w, "%s listening on http://%s\n", s.style.Bold("quarantine"), addr)
	fmt.Fprintf(w, "  upstream        %s\n", upstream)
	fmt.Fprintf(w, "  store           %s\n", s.store.Root())
	fmt.Fprintf(w, "  config          %s\n", s.configLabel())
	fmt.Fprintf(w, "  cooldown        %dh\n", s.cfg.CooldownHours)
	fmt.Fprintf(w, "  install scripts %s\n", s.cfg.InstallScripts)
	fmt.Fprintf(w, "  new publisher   %s\n", s.cfg.NewPublisher)
	fmt.Fprintf(w, "  trivial below   %d bytes\n", s.cfg.TrivialBytes)
	if s.store.TruncatedAt >= 0 {
		fmt.Fprintf(w, "  %s\n", s.style.Yellow(fmt.Sprintf(
			"index replayed to byte %d and the torn tail was dropped", s.store.TruncatedAt)))
	}
	fmt.Fprintf(w, "\npoint npm at it:\n  npm config set registry http://%s\n\n", addr)
}
