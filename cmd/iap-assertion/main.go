// Command iap-assertion serves the verification endpoint: it returns the IAP
// signed assertion that IAP attached to each request. Deploy it as its own
// IAP-protected service whose ingress is restricted to IAP.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/kamichidu/go-iap-bridge/assertion"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           accessLog(logger, assertion.Handler()),
		ReadHeaderTimeout: 10 * time.Second,
	}
	logger.Info("server starting")

	serverErr := make(chan error, 1)
	go func() { serverErr <- srv.ListenAndServe() }()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	select {
	case err := <-serverErr:
		if errors.Is(err, http.ErrServerClosed) {
			logger.Info("server stopped")
			return
		}
		logger.Error("server error", "error_kind", errorKind(err))
		os.Exit(1)
	case sig := <-signals:
		logger.Info("server stopping", "signal", sig.String())
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			logger.Error("server shutdown error", "error_kind", errorKind(err))
			os.Exit(1)
		}
		if err := <-serverErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server error", "error_kind", errorKind(err))
			os.Exit(1)
		}
		logger.Info("server stopped")
	}
}

func errorKind(err error) string {
	return fmt.Sprintf("%T", err)
}

func accessLog(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := newRequestID()
		started := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		logger.Info("http request",
			"request_id", requestID,
			"method", safeMethod(r.Method),
			"path", "[redacted]",
			"status", sw.resultStatus(),
			"duration", time.Since(started).String(),
		)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) resultStatus() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

func (w *statusWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func newRequestID() string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err == nil {
		return hex.EncodeToString(id[:])
	}
	// A fresh timestamp-derived identifier remains server-generated if the OS
	// random source is unavailable; it is not derived from request input.
	return hex.EncodeToString([]byte(time.Now().UTC().Format("20060102150405.000000000")))
}

func safeMethod(method string) string {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return strings.ToUpper(method)
	default:
		return "OTHER"
	}
}
