package serve

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/auth/loginlimit"
	"github.com/zed378/zedhub/internal/controller/auth/password"
	"github.com/zed378/zedhub/internal/controller/auth/totp"
	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
)

// AccountsConfig enables logins and the management API (ADR-195, ADR-196).
type AccountsConfig struct {
	// TOTPKey encrypts second-factor secrets. It must differ from the pepper.
	TOTPKey      pepper.Secret
	PublicOrigin string
}

func newManagementAPI(cfg Config, events *EventLogger, seen httpapi.Presence, now func() time.Time) (http.Handler, error) {
	invalid := func(what string) error {
		return fmt.Errorf("%w: %s", store.ErrInvalidInput, what)
	}
	key, ok := cfg.Accounts.TOTPKey.Bytes()
	defer clear(key[:])
	pep, _ := cfg.Pepper.Bytes()
	defer clear(pep[:])
	if !ok || subtle.ConstantTimeCompare(key[:], pep[:]) == 1 {
		return nil, invalid("the TOTP key is missing or equal to the pepper")
	}
	sealer, err := totp.NewSealer(cfg.Accounts.TOTPKey)
	if err != nil {
		return nil, invalid("the TOTP key is not usable")
	}
	hasher, err := password.New()
	if err != nil {
		return nil, fmt.Errorf("prepare password checks: %w", err)
	}
	// The monotonic clock (nil is time.Now), so a clock change gives no extra attempts.
	limits, err := loginlimit.New(cfg.MonoNow)
	if err != nil {
		return nil, fmt.Errorf("prepare login limits: %w", err)
	}
	service, err := auth.New(auth.Config{Repo: cfg.Repo, Passwords: hasher, Limits: limits, Sealer: sealer, Now: now})
	if err != nil {
		return nil, invalid("account service")
	}
	api, err := httpapi.New(httpapi.Config{
		Auth: service, Repo: cfg.Repo, Pepper: cfg.Pepper, PublicOrigin: cfg.Accounts.PublicOrigin, SourceIP: transport.TrustedSourceIP, Observer: events, Meter: events.meter, Presence: seen, Now: now,
	})
	if err != nil {
		return nil, invalid("management API")
	}
	return api, nil
}

// Auth records a login or a refused management request by fixed names (AB-21).
func (e *EventLogger) Auth(event, outcome string, failed bool) { e.emit("api_"+event, outcome, failed) }
