// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestTokenStorePersistsHashedTokensAcrossRestart(t *testing.T) {
	stateDir := t.TempDir()
	client := &FunnelClient{
		ID:     "test-client",
		Secret: "client-secret-must-not-be-in-token-store",
	}
	server := New(nil, stateDir, true, false, false)
	server.funnelClients[client.ID] = client
	server.code["authorization-code"] = &AuthRequest{ClientID: client.ID}

	accessToken := "raw-access-token-must-not-be-persisted"
	refreshToken := "raw-refresh-token-must-not-be-persisted"
	accessAuth := &AuthRequest{
		ClientID:       client.ID,
		FunnelRP:       client,
		Scopes:         []string{"openid", "profile"},
		Resources:      []string{"https://api.example.com"},
		ValidTill:      time.Now().Add(time.Hour),
		IssuedAt:       time.Now(),
		NotValidBefore: time.Now().Add(-time.Minute),
		JTI:            "access-jti",
	}
	refreshAuth := *accessAuth
	refreshAuth.ValidTill = time.Now().Add(24 * time.Hour)

	if err := server.storeTokenPair(accessToken, refreshToken, accessAuth, &refreshAuth, ""); err != nil {
		t.Fatalf("store token pair: %v", err)
	}

	path := filepath.Join(stateDir, tokenStoreFile)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read token store: %v", err)
	}
	for _, secret := range []string{accessToken, refreshToken, client.Secret} {
		if bytes.Contains(data, []byte(secret)) {
			t.Errorf("token store contains secret %q", secret)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat token store: %v", err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Errorf("token store permissions = %04o, want 0600", got)
	}

	restarted := New(nil, stateDir, true, false, false)
	restartedClient := &FunnelClient{ID: client.ID, Secret: client.Secret}
	restarted.funnelClients[client.ID] = restartedClient
	if err := restarted.LoadTokenStore(); err != nil {
		t.Fatalf("load token store: %v", err)
	}

	loadedAccess, ok := restarted.getAccessToken(accessToken)
	if !ok {
		t.Fatal("access token was not restored")
	}
	if loadedAccess.JTI != accessAuth.JTI {
		t.Errorf("restored JTI = %q, want %q", loadedAccess.JTI, accessAuth.JTI)
	}
	if loadedAccess.FunnelRP != restartedClient {
		t.Error("restored access token was not rebound to the loaded client")
	}
	if _, ok := restarted.getRefreshToken(refreshToken); !ok {
		t.Fatal("refresh token was not restored")
	}
	if len(restarted.code) != 0 {
		t.Error("authorization codes must not survive a restart")
	}
}

func TestTokenStoreRefreshRotationIsAtomic(t *testing.T) {
	server := New(nil, t.TempDir(), false, false, false)
	valid := time.Now().Add(time.Hour)
	if err := server.storeTokenPair(
		"initial-access",
		"initial-refresh",
		&AuthRequest{ValidTill: valid},
		&AuthRequest{ValidTill: valid},
		"",
	); err != nil {
		t.Fatalf("store initial token pair: %v", err)
	}

	const attempts = 16
	results := make(chan error, attempts)
	var start sync.WaitGroup
	start.Add(1)
	var workers sync.WaitGroup
	workers.Add(attempts)
	for i := range attempts {
		go func() {
			defer workers.Done()
			start.Wait()
			results <- server.storeTokenPair(
				"rotated-access-"+strconv.Itoa(i),
				"rotated-refresh-"+strconv.Itoa(i),
				&AuthRequest{ValidTill: valid},
				&AuthRequest{ValidTill: valid},
				"initial-refresh",
			)
		}()
	}
	start.Done()
	workers.Wait()
	close(results)

	succeeded := 0
	consumed := 0
	for err := range results {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, errRefreshTokenConsumed):
			consumed++
		default:
			t.Fatalf("unexpected rotation error: %v", err)
		}
	}
	if succeeded != 1 || consumed != attempts-1 {
		t.Fatalf("rotation results: %d succeeded, %d consumed; want 1 and %d", succeeded, consumed, attempts-1)
	}
	if _, ok := server.getRefreshToken("initial-refresh"); ok {
		t.Error("consumed refresh token remains usable")
	}
	if got := len(server.refreshToken); got != 1 {
		t.Errorf("refresh token count = %d, want 1", got)
	}

	restarted := New(nil, server.stateDir, false, false, false)
	if err := restarted.LoadTokenStore(); err != nil {
		t.Fatalf("load rotated token store: %v", err)
	}
	if _, ok := restarted.getRefreshToken("initial-refresh"); ok {
		t.Error("consumed refresh token was restored after restart")
	}
	if got := len(restarted.refreshToken); got != 1 {
		t.Errorf("restored refresh token count = %d, want 1", got)
	}
}

func TestTokenStoreWriteFailureDoesNotMutateMemory(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(statePath, []byte("file"), 0600); err != nil {
		t.Fatalf("create invalid state path: %v", err)
	}

	server := New(nil, statePath, false, false, false)
	err := server.storeTokenPair(
		"access",
		"refresh",
		&AuthRequest{ValidTill: time.Now().Add(time.Hour)},
		&AuthRequest{ValidTill: time.Now().Add(time.Hour)},
		"",
	)
	if err == nil {
		t.Fatal("store token pair unexpectedly succeeded")
	}
	if len(server.accessToken) != 0 || len(server.refreshToken) != 0 {
		t.Error("failed persistence mutated in-memory token state")
	}
}
