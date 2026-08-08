// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

const (
	tokenStoreFile    = "oidc-tokens.json"
	tokenStoreVersion = 1
)

var errRefreshTokenConsumed = errors.New("refresh token has already been consumed")

type persistedTokenState struct {
	Version       int                              `json:"version"`
	AccessTokens  map[string]*persistedAuthRequest `json:"access_tokens,omitempty"`
	RefreshTokens map[string]*persistedAuthRequest `json:"refresh_tokens,omitempty"`
}

// persistedAuthRequest excludes FunnelRP so client secrets are not duplicated
// in the token store. Funnel clients are rebound by ID after loading.
type persistedAuthRequest struct {
	LocalRP             bool                   `json:"local_rp,omitempty"`
	RPNodeID            tailcfg.NodeID         `json:"rp_node_id,omitempty"`
	FunnelClientID      string                 `json:"funnel_client_id,omitempty"`
	ClientID            string                 `json:"client_id,omitempty"`
	Nonce               string                 `json:"nonce,omitempty"`
	RedirectURI         string                 `json:"redirect_uri,omitempty"`
	Resources           []string               `json:"resources,omitempty"`
	Scopes              []string               `json:"scopes,omitempty"`
	CodeChallenge       string                 `json:"code_challenge,omitempty"`
	CodeChallengeMethod string                 `json:"code_challenge_method,omitempty"`
	RemoteUser          *apitype.WhoIsResponse `json:"remote_user,omitempty"`
	ValidTill           time.Time              `json:"valid_till"`
	IssuedAt            time.Time              `json:"issued_at,omitempty"`
	NotValidBefore      time.Time              `json:"not_valid_before,omitempty"`
	JTI                 string                 `json:"jti,omitempty"`
	IsExchangedToken    bool                   `json:"is_exchanged_token,omitempty"`
	OriginalClientID    string                 `json:"original_client_id,omitempty"`
	ExchangedBy         string                 `json:"exchanged_by,omitempty"`
	Audiences           []string               `json:"audiences,omitempty"`
	ActorInfo           *ActorClaim            `json:"actor_info,omitempty"`
}

func tokenKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *IDPServer) tokenStorePath() string {
	if s.stateDir == "" {
		return ""
	}
	return filepath.Join(s.stateDir, tokenStoreFile)
}

// LoadTokenStore restores access and refresh tokens from disk. An absent store
// is valid and starts the server with no issued tokens.
func (s *IDPServer) LoadTokenStore() error {
	path := s.tokenStorePath()
	if path == "" {
		return nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read token store: %w", err)
	}

	var stored persistedTokenState
	if err := json.Unmarshal(data, &stored); err != nil {
		return fmt.Errorf("decode token store: %w", err)
	}
	if stored.Version != tokenStoreVersion {
		return fmt.Errorf("unsupported token store version %d", stored.Version)
	}

	accessTokens, err := s.restoreTokenMap(stored.AccessTokens)
	if err != nil {
		return fmt.Errorf("restore access tokens: %w", err)
	}
	refreshTokens, err := s.restoreTokenMap(stored.RefreshTokens)
	if err != nil {
		return fmt.Errorf("restore refresh tokens: %w", err)
	}

	now := time.Now()
	removeExpiredTokens(accessTokens, now)
	removeExpiredTokens(refreshTokens, now)

	s.mu.Lock()
	s.accessToken = accessTokens
	s.refreshToken = refreshTokens
	err = s.persistTokenMapsLocked(accessTokens, refreshTokens)
	s.mu.Unlock()
	return err
}

func (s *IDPServer) restoreTokenMap(stored map[string]*persistedAuthRequest) (map[string]*AuthRequest, error) {
	restored := make(map[string]*AuthRequest, len(stored))
	for key, persisted := range stored {
		if len(key) != sha256.Size*2 {
			return nil, fmt.Errorf("invalid token hash %q", key)
		}
		if _, err := hex.DecodeString(key); err != nil {
			return nil, fmt.Errorf("invalid token hash %q: %w", key, err)
		}

		authRequest := persisted.authRequest()
		if persisted.FunnelClientID != "" {
			client, ok := s.funnelClients[persisted.FunnelClientID]
			if !ok {
				continue
			}
			authRequest.FunnelRP = client
		}
		restored[key] = authRequest
	}
	return restored, nil
}

func (p *persistedAuthRequest) authRequest() *AuthRequest {
	return &AuthRequest{
		LocalRP:             p.LocalRP,
		RPNodeID:            p.RPNodeID,
		ClientID:            p.ClientID,
		Nonce:               p.Nonce,
		RedirectURI:         p.RedirectURI,
		Resources:           p.Resources,
		Scopes:              p.Scopes,
		CodeChallenge:       p.CodeChallenge,
		CodeChallengeMethod: p.CodeChallengeMethod,
		RemoteUser:          p.RemoteUser,
		ValidTill:           p.ValidTill,
		IssuedAt:            p.IssuedAt,
		NotValidBefore:      p.NotValidBefore,
		JTI:                 p.JTI,
		IsExchangedToken:    p.IsExchangedToken,
		OriginalClientID:    p.OriginalClientID,
		ExchangedBy:         p.ExchangedBy,
		Audiences:           p.Audiences,
		ActorInfo:           p.ActorInfo,
	}
}

func persistedAuthRequestFrom(authRequest *AuthRequest) *persistedAuthRequest {
	funnelClientID := ""
	if authRequest.FunnelRP != nil {
		funnelClientID = authRequest.FunnelRP.ID
	}
	return &persistedAuthRequest{
		LocalRP:             authRequest.LocalRP,
		RPNodeID:            authRequest.RPNodeID,
		FunnelClientID:      funnelClientID,
		ClientID:            authRequest.ClientID,
		Nonce:               authRequest.Nonce,
		RedirectURI:         authRequest.RedirectURI,
		Resources:           authRequest.Resources,
		Scopes:              authRequest.Scopes,
		CodeChallenge:       authRequest.CodeChallenge,
		CodeChallengeMethod: authRequest.CodeChallengeMethod,
		RemoteUser:          authRequest.RemoteUser,
		ValidTill:           authRequest.ValidTill,
		IssuedAt:            authRequest.IssuedAt,
		NotValidBefore:      authRequest.NotValidBefore,
		JTI:                 authRequest.JTI,
		IsExchangedToken:    authRequest.IsExchangedToken,
		OriginalClientID:    authRequest.OriginalClientID,
		ExchangedBy:         authRequest.ExchangedBy,
		Audiences:           authRequest.Audiences,
		ActorInfo:           authRequest.ActorInfo,
	}
}

func (s *IDPServer) getAccessToken(token string) (*AuthRequest, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	authRequest, ok := s.accessToken[tokenKey(token)]
	return authRequest, ok
}

func (s *IDPServer) getRefreshToken(token string) (*AuthRequest, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	authRequest, ok := s.refreshToken[tokenKey(token)]
	return authRequest, ok
}

func (s *IDPServer) storeAccessToken(token string, authRequest *AuthRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	accessTokens := cloneTokenMap(s.accessToken)
	accessTokens[tokenKey(token)] = authRequest
	if err := s.persistTokenMapsLocked(accessTokens, s.refreshToken); err != nil {
		return err
	}
	s.accessToken = accessTokens
	return nil
}

func (s *IDPServer) storeTokenPair(accessToken, refreshToken string, accessAuth, refreshAuth *AuthRequest, consumedRefreshToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	accessTokens := cloneTokenMap(s.accessToken)
	refreshTokens := cloneTokenMap(s.refreshToken)
	if consumedRefreshToken != "" {
		consumedKey := tokenKey(consumedRefreshToken)
		if _, ok := refreshTokens[consumedKey]; !ok {
			return errRefreshTokenConsumed
		}
		delete(refreshTokens, consumedKey)
	}

	accessTokens[tokenKey(accessToken)] = accessAuth
	refreshTokens[tokenKey(refreshToken)] = refreshAuth
	if err := s.persistTokenMapsLocked(accessTokens, refreshTokens); err != nil {
		return err
	}
	s.accessToken = accessTokens
	s.refreshToken = refreshTokens
	return nil
}

func (s *IDPServer) deleteAccessToken(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := tokenKey(token)
	if _, ok := s.accessToken[key]; !ok {
		return nil
	}
	accessTokens := cloneTokenMap(s.accessToken)
	delete(accessTokens, key)
	if err := s.persistTokenMapsLocked(accessTokens, s.refreshToken); err != nil {
		return err
	}
	s.accessToken = accessTokens
	return nil
}

func (s *IDPServer) removeClientTokensLocked(clientID string) error {
	accessTokens := cloneTokenMap(s.accessToken)
	refreshTokens := cloneTokenMap(s.refreshToken)
	for key, authRequest := range accessTokens {
		if authRequest.ClientID == clientID {
			delete(accessTokens, key)
		}
	}
	for key, authRequest := range refreshTokens {
		if authRequest.ClientID == clientID {
			delete(refreshTokens, key)
		}
	}
	if err := s.persistTokenMapsLocked(accessTokens, refreshTokens); err != nil {
		return err
	}
	s.accessToken = accessTokens
	s.refreshToken = refreshTokens
	return nil
}

func (s *IDPServer) persistTokenMapsLocked(accessTokens, refreshTokens map[string]*AuthRequest) error {
	path := s.tokenStorePath()
	if path == "" {
		return nil
	}

	stored := persistedTokenState{
		Version:       tokenStoreVersion,
		AccessTokens:  make(map[string]*persistedAuthRequest, len(accessTokens)),
		RefreshTokens: make(map[string]*persistedAuthRequest, len(refreshTokens)),
	}
	for key, authRequest := range accessTokens {
		stored.AccessTokens[key] = persistedAuthRequestFrom(authRequest)
	}
	for key, authRequest := range refreshTokens {
		stored.RefreshTokens[key] = persistedAuthRequestFrom(authRequest)
	}

	data, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return fmt.Errorf("encode token store: %w", err)
	}
	data = append(data, '\n')
	if err := atomicWriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("write token store: %w", err)
	}
	return nil
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) (retErr error) {
	temporary, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = temporary.Close()
		if retErr != nil {
			_ = os.Remove(temporaryPath)
		}
	}()

	if err := temporary.Chmod(mode); err != nil {
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	return nil
}

func cloneTokenMap(source map[string]*AuthRequest) map[string]*AuthRequest {
	cloned := make(map[string]*AuthRequest, len(source))
	for key, authRequest := range source {
		cloned[key] = authRequest
	}
	return cloned
}

func removeExpiredTokens(tokens map[string]*AuthRequest, now time.Time) bool {
	changed := false
	for key, authRequest := range tokens {
		if !authRequest.ValidTill.IsZero() && now.After(authRequest.ValidTill) {
			delete(tokens, key)
			changed = true
		}
	}
	return changed
}
