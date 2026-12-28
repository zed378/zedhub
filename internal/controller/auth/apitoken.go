package auth

import (
	"context"
	"errors"

	"github.com/zed378/zedhub/internal/controller/store"
)

// ErrAPIToken covers every missing, malformed, ended or unknown API token.
var ErrAPIToken = errors.New("no valid API token")

// Proof is a fresh check of the password and of the second factor. The store
// checks it once more and uses the factor up.
type Proof struct {
	PasswordHash string
	Factor       store.SecondFactor
}

// Prove asks a user with a session for the password again, and for a code when a
// second factor is enabled. An API token outlives the session, so a stolen
// session alone must not be enough to make one (AB-16).
func (s *Service) Prove(ctx context.Context, userID store.ID, password []byte, code Code) (Proof, error) {
	rec, f, err := s.reauthenticate(ctx, userID, password, code)
	if err != nil {
		return Proof{}, err
	}
	return Proof{PasswordHash: rec.PasswordHash, Factor: f}, nil
}

// AuthenticateAPIToken resolves a token to its user with the rights of the token.
func (s *Service) AuthenticateAPIToken(ctx context.Context, t Token) (*store.Principal, error) {
	if t.IsZero() {
		return nil, ErrAPIToken
	}
	now := s.now().Unix()
	v, p, err := s.repo.AuthenticateAPIToken(ctx, t.APIHash(), now)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrAPIToken
	}
	if err != nil {
		return nil, err
	}
	if v.LastUsedAt == nil || now-*v.LastUsedAt >= store.APITokenTouchSeconds {
		// A busy database must not refuse a valid token. The next request tries again.
		if err := s.repo.TouchAPIToken(ctx, v.TokenID, now); err != nil && !errors.Is(err, store.ErrBusy) {
			return nil, err
		}
	}
	return p, nil
}
