package main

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

func cmdServe(ctx context.Context, args []string, stdout, stderr io.Writer, offline bool) error {
	name := "up"
	if offline {
		name = "offline"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c common
	c.bind(fs)
	addr := fs.String("addr", ":4873", "address to listen on")
	maxUpstream := fs.Int("max-upstream", 8, "concurrent upstream fetches")
	timeout := fs.Duration("upstream-timeout", 30*time.Second, "upstream request timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	s, err := c.open()
	if err != nil {
		return err
	}
	defer s.close()

	var source registry.Source = registry.OfflineSource{}
	if !offline {
		source, err = s.source(*timeout)
		if err != nil {
			return err
		}
	}

	journal, err := proxy.OpenJournal(filepath.Join(c.cacheDir, "decisions.log"), stderr)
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

	st := newStyle(stdout)
	fmt.Fprintf(stdout, "%s listening on http://%s\n", st.bold("quarantine"), listener.Addr())
	fmt.Fprintf(stdout, "  upstream        %s\n", source.Describe())
	fmt.Fprintf(stdout, "  store           %s\n", s.store.Root())
	fmt.Fprintf(stdout, "  config          %s\n", configLabel(c.configPath, s.configFound))
	fmt.Fprintf(stdout, "  cooldown        %dh\n", s.cfg.CooldownHours)
	fmt.Fprintf(stdout, "  install scripts %s\n", s.cfg.InstallScripts)
	fmt.Fprintf(stdout, "  new publisher   %s\n", s.cfg.NewPublisher)
	fmt.Fprintf(stdout, "  trivial below   %d bytes\n", s.cfg.TrivialBytes)
	if s.store.TruncatedAt >= 0 {
		fmt.Fprintf(stdout, "  %s\n", st.yellow(fmt.Sprintf("index replayed to byte %d and the torn tail was dropped", s.store.TruncatedAt)))
	}
	fmt.Fprintf(stdout, "\npoint npm at it:\n  npm config set registry http://%s\n\n", listener.Addr())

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

func configLabel(path string, found bool) string {
	if found {
		return path
	}
	return path + " (not present, using defaults)"
}
