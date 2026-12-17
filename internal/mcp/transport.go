package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// maxConcurrent bounds in-flight requests on one stdio session.
const maxConcurrent = 16

// ServeStdio reads newline-delimited JSON-RPC messages from r and writes
// replies to w, one per line. Requests run concurrently so a slow run doesn't
// block ping or cancellation. It returns nil at EOF or when ctx is done, after
// every in-flight reply has been written.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wmu      sync.Mutex
		writeErr error
	)
	write := func(b []byte) {
		wmu.Lock()
		defer wmu.Unlock()
		if writeErr != nil {
			return
		}
		if _, err := w.Write(append(b, '\n')); err != nil {
			writeErr = err
			cancel()
		}
	}

	lines := make(chan []byte)
	readErr := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64<<10), MaxMessageBytes)
		for sc.Scan() {
			line := bytes.Clone(sc.Bytes())
			select {
			case lines <- line:
			case <-ctx.Done():
				return
			}
		}
		err := sc.Err()
		if errors.Is(err, bufio.ErrTooLong) {
			err = fmt.Errorf("mcp: message exceeds %d bytes", MaxMessageBytes)
		}
		readErr <- err
	}()

	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrent)
	finish := func(err error) error {
		wg.Wait()
		wmu.Lock()
		defer wmu.Unlock()
		if writeErr != nil {
			return writeErr
		}
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return finish(nil)
		case err := <-readErr:
			return finish(err)
		case line := <-lines:
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return finish(nil)
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				if reply := s.HandleMessage(ctx, line); reply != nil {
					write(reply)
				}
			}()
		}
	}
}

// ServeLoopbackHTTP serves MCP over HTTP on an ephemeral 127.0.0.1 port until
// ctx is done. Every request needs the random bearer token printed to stderr.
// Requests from a browser page on another origin are refused, as are Host
// headers other than the loopback address (DNS rebinding).
func (s *Server) ServeLoopbackHTTP(ctx context.Context, stderr io.Writer) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("mcp: listen on loopback: %w", err)
	}
	defer ln.Close()

	token, err := newToken()
	if err != nil {
		return err
	}
	addr := ln.Addr().String()
	url := "http://" + addr + "/mcp"

	srv := &http.Server{
		Handler:           s.httpHandler(token, addr),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	fmt.Fprintf(stderr, "wirecall MCP server on %s (loopback only)\nAuthorization: Bearer %s\nStop with Ctrl-C.\n", url, token)
	if s.OnListen != nil {
		s.OnListen(url, token)
	}

	stopped := make(chan struct{})
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		select {
		case <-ctx.Done():
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			srv.Shutdown(sctx)
		case <-stopped:
		}
	}()
	err = srv.Serve(ln)
	close(stopped)
	<-shutdownDone
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func newToken() (string, error) {
	b := make([]byte, 32) // 256 bits
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("mcp: generate token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// httpHandler serves POST /mcp with JSON replies. hostport is the bound
// "127.0.0.1:port" address.
func (s *Server) httpHandler(token, hostport string) http.Handler {
	_, port, _ := strings.Cut(hostport, ":")
	hosts := []string{hostport, "localhost:" + port}
	origins := []string{"http://" + hostport, "http://localhost:" + port}
	want := []byte("Bearer " + token)

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if !containsFold(hosts, r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if vs := r.Header.Values("Origin"); len(vs) > 1 || len(vs) == 1 && !containsFold(origins, vs[0]) {
			http.Error(w, "cross-origin requests are not allowed", http.StatusForbidden)
			return
		}
		if len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="wirecall"`)
			http.Error(w, "missing or invalid bearer token", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			// No server-initiated stream and no sessions to delete.
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "use POST", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxMessageBytes))
		if err != nil {
			http.Error(w, "request body too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		reply := s.HandleMessage(r.Context(), body)
		if reply == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		w.Write(reply)
	})
	return mux
}

func containsFold(list []string, v string) bool {
	for _, item := range list {
		if strings.EqualFold(item, v) {
			return true
		}
	}
	return false
}
