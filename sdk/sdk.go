// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

// Package sdk embeds KeyCordon's JSON protection without starting a proxy.
package sdk

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"

	"gitlab.soraharu.com/XiaoXi/keycordon/internal/config"
	"gitlab.soraharu.com/XiaoXi/keycordon/internal/detector"
	"gitlab.soraharu.com/XiaoXi/keycordon/internal/protocol"
	"gitlab.soraharu.com/XiaoXi/keycordon/internal/restore"
	"gitlab.soraharu.com/XiaoXi/keycordon/internal/rewrite"
	"gitlab.soraharu.com/XiaoXi/keycordon/internal/vault"
)

var (
	ErrUnsupported = errors.New("keycordon: unsupported endpoint")
	ErrInvalid     = errors.New("keycordon: expected JSON object")
	ErrTooLarge    = errors.New("keycordon: request too large")
	ErrScan        = errors.New("keycordon: scan failed")
)

// Engine is safe for concurrent requests. It uses embedded rules and no disk state.
type Engine struct {
	cfg *config.Config
	reg *protocol.Registry
	rw  rewrite.Rewriter
}

// New initializes the default enforcing policy for embedded applications.
func New() (*Engine, error) {
	c := config.Default()
	reg, err := protocol.Load(protocol.Options{})
	if err != nil {
		return nil, err
	}
	d, err := detector.New(detector.Options{MaxDecodeDepth: *c.Detector.MaxDecodeDepth, MinValueLength: c.Detector.MinValueLength})
	if err != nil {
		return nil, err
	}
	return &Engine{cfg: c, reg: reg, rw: rewrite.Rewriter{Detector: d, MaxDepth: c.Limits.MaxJSONDepth, Inject: *c.Request.InjectInstruction, MinLength: c.Detector.MinValueLength}}, nil
}

// Session holds only this request's mappings. Do not share it across requests.
type Session struct {
	mu     sync.Mutex
	a      *protocol.Adapter
	caller *vault.Caller
	chunks *chunks
}

// Rewrite protects a decoded JSON POST to a supported AI path. Never send the
// original body on error. The returned bytes may alias body. Close the session
// on all terminal paths, including cancellation.
func (e *Engine) Rewrite(ctx context.Context, path string, body []byte) (*Session, []byte, error) {
	if int64(len(body)) > e.cfg.Limits.MaxDecodedBytes {
		return nil, nil, ErrTooLarge
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	a := e.reg.Match("POST", path, false)
	if a == nil || a.Filter != protocol.FilterOn {
		return nil, nil, ErrUnsupported
	}
	if !bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) || !json.Valid(body) {
		return nil, nil, ErrInvalid
	}
	key := make([]byte, 32)
	rand.Read(key)
	c := vault.New(key, vault.Options{MaxEntriesPerCaller: e.cfg.Vault.MaxEntriesPerCaller}).Caller("request")
	ctx, cancel := context.WithTimeout(ctx, e.cfg.Limits.ScanTimeout)
	defer cancel()
	r, err := e.rw.JSON(ctx, a, body, c)
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if errors.Is(err, rewrite.ErrBadRequest) {
		return nil, nil, ErrInvalid
	}
	if err != nil || len(r.Body) == 0 {
		return nil, nil, ErrScan
	}
	s := &Session{a: a}
	if a.Restore && c.Len() > 0 {
		s.caller = c
	}
	return s, r.Body, nil
}

// RestoreJSON restores a complete JSON response. Closed sessions pass through.
func (s *Session) RestoreJSON(body []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.caller == nil || !json.Valid(body) {
		return body
	}
	return restore.JSON(s.a, s.caller, body)
}

// RestoreChunk consumes ordered complete JSON deltas or single-line SSE events.
// A trailing incomplete placeholder prefix needs a subsequent delta to flush.
func (s *Session) RestoreChunk(body []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.caller == nil {
		return body
	}
	if s.chunks == nil {
		s.chunks = &chunks{a: s.a, lookup: s.caller, pending: make(map[string]string)}
	}
	return s.chunks.Apply(body)
}

// Close releases mappings and pending text. It is idempotent.
func (s *Session) Close() { s.mu.Lock(); defer s.mu.Unlock(); s.caller = nil; s.chunks = nil }
