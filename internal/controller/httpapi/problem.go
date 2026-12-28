package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/auth/password"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/dnsconf"
)

const problemPrefix = "urn:zedhub:problem:"

func problem(status int, kind, title, detail string) *ProblemDetails {
	return &ProblemDetails{Type: problemPrefix + kind, Title: title, Status: status, Detail: detail}
}

// Error lets handlers return a problem directly.
func (p *ProblemDetails) Error() string { return p.Title }

var (
	errNotFound            = problem(http.StatusNotFound, "not-found", "Not found", "The requested resource was not found.")
	errBadRequest          = problem(http.StatusBadRequest, "invalid-request", "Invalid request", "The request body is not valid.")
	errTooLarge            = problem(http.StatusRequestEntityTooLarge, "request-too-large", "Request too large", "The request body is too large.")
	errMediaType           = problem(http.StatusUnsupportedMediaType, "unsupported-media-type", "Unsupported media type", "Send the request body as application/json.")
	errOrigin              = problem(http.StatusForbidden, "origin-rejected", "Origin rejected", "The request did not come from the configured origin.")
	errCSRF                = problem(http.StatusForbidden, "csrf-rejected", "CSRF token rejected", "The X-CSRF-Token header is missing or wrong.")
	errCredentials         = problem(http.StatusUnauthorized, "invalid-credentials", "Authentication failed", "The supplied credentials are invalid.")
	errLoginStep           = problem(http.StatusUnauthorized, "login-expired", "Login expired", "Start the login again.")
	errSession             = problem(http.StatusUnauthorized, "session-required", "Session required", "Log in to continue.")
	errTokenInvalid        = problem(http.StatusUnauthorized, "token-invalid", "API token not valid", "The API token is not valid or has ended.")
	errTwoCredentials      = problem(http.StatusBadRequest, "ambiguous-credentials", "Two credentials", "Send either the session cookie or an API token.")
	errTokenLimit          = problem(http.StatusConflict, "token-limit", "Too many API tokens", "Revoke an API token first.")
	errSubnetRouteConflict = problem(http.StatusConflict, "route-conflict", "Subnet route conflict", "The prefix overlaps an approved route of another node.")
	errExitLimit           = problem(http.StatusConflict, "route-limit", "Too many approved exit nodes", "Revoke the approval of an exit node first.")
	errSubnetRouteLimit    = problem(http.StatusConflict, "route-limit", "Too many approved subnet routes", "Revoke an approved subnet route first.")
	errTOTPEnabled         = problem(http.StatusConflict, "totp-already-enabled", "Second factor already enabled", "This account already has a second factor.")
	errPassword            = problem(http.StatusUnprocessableEntity, "password-policy", "Password not accepted", "Use 12 to 128 bytes without control characters.")
	errLimited             = problem(http.StatusTooManyRequests, "rate-limited", "Too many requests", "Wait before you try again.")
	errUnavailable         = problem(http.StatusServiceUnavailable, "unavailable", "Temporarily unavailable", "Try again later.")
	errOverloaded          = problem(http.StatusServiceUnavailable, "overloaded", "Too much work", "The controller is busy. Try again shortly.")
	errInternal            = problem(http.StatusInternalServerError, "internal", "Internal error", "The request could not be completed.")
	errForbidden           = problem(http.StatusForbidden, "forbidden", "Not allowed", "Your roles do not allow this action.")
	errOwnPassword         = problem(http.StatusForbidden, "own-password", "Not allowed here", "Change your own password under /me/password.")
	errBadQuery            = problem(http.StatusBadRequest, "invalid-query", "Invalid query", "The query parameters are not valid.")
	errConflict            = problem(http.StatusConflict, "conflict", "Conflict", "The current state does not allow this change.")
	errLastOwner           = problem(http.StatusConflict, "last-owner", "Last owner", "Add another active owner first.")
	errNeedMatch           = problem(http.StatusPreconditionRequired, "precondition-required", "If-Match required", "Read the object and send its ETag as If-Match.")
	errBadMatch            = problem(http.StatusBadRequest, "invalid-if-match", "Invalid If-Match", "Send exactly one strong tag in If-Match.")
	errStale               = problem(http.StatusPreconditionFailed, "precondition-failed", "Object changed", "Read the object again before you change it.")
	errBadReplayKey        = problem(http.StatusBadRequest, "invalid-idempotency-key", "Invalid Idempotency-Key", "Send one key of 1 to 128 printable ASCII characters.")
	errNoReplay            = problem(http.StatusBadRequest, "idempotency-key-unsupported", "Idempotency-Key not supported", "This route does not accept an Idempotency-Key.")
	errReplayOther         = problem(http.StatusUnprocessableEntity, "idempotency-mismatch", "Idempotency-Key already used", "The key belongs to a different request.")
	errGrantsLeft          = problem(http.StatusConflict, "legacy-not-convertible", "Echo grants not convertible", "Revoke the echo grants of nodes that are not active, then try again.")
	errNotPreview          = problem(http.StatusConflict, "legacy-preview-required", "Conversion comes first", "The first policy must equal the one that GET shows.")
	errUnknownTag          = problem(http.StatusUnprocessableEntity, "unknown-tag", "Unknown tag", "The network has no such tag.")
	errTagInUse            = problem(http.StatusConflict, "tag-in-use", "Tag in use", "Remove the tag from all nodes and revoke the pre-auth keys that carry it first.")
	errTagLimit            = problem(http.StatusConflict, "tag-limit", "Too many tags", "Delete a tag of this network first.")
	errDNSRouteConflict    = problem(http.StatusConflict, "dns-route-conflict", "DNS route conflict", "A split DNS route overlaps the base domain.")
	errNotDNSLabel         = problem(http.StatusConflict, "network-name-not-dns-label", "Network name is not a DNS label", "Rename the network to a lower-case DNS label before turning DNS on.")
	errFingerprintMismatch = problem(http.StatusConflict, "fingerprint-mismatch", "Fingerprint mismatch", "The machine fingerprint does not match the login request.")
	secretDelivered        = problem(http.StatusCreated, "secret-already-delivered", "Secret already delivered", "The secret was already delivered. Revoke and replace it if lost.")
	busyRetryWindow        = 2 * time.Second
	replayFullWait         = time.Hour
)

// classify maps an error to a fixed problem. The text of the error itself never
// reaches the client (AB-21).
func classify(err error) (*ProblemDetails, time.Duration) {
	var p *ProblemDetails
	var limited *auth.LimitedError
	var rejected *store.PolicyRejectedError
	switch {
	case errors.As(err, &rejected):
		return policyProblem(rejected.Issue, &rejected.Revision, rejected.Tests), 0
	case errors.Is(err, store.ErrLegacyNotConvertible):
		return errGrantsLeft, 0
	case errors.Is(err, store.ErrUnknownTag):
		return errUnknownTag, 0
	case errors.Is(err, store.ErrTagInUse):
		return errTagInUse, 0
	case errors.Is(err, store.ErrTagLimit):
		return errTagLimit, 0
	case errors.Is(err, store.ErrNotDNSLabel):
		return errNotDNSLabel, 0
	case errors.Is(err, dnsconf.ErrRouteConflict):
		return errDNSRouteConflict, 0
	case errors.Is(err, store.ErrLegacyPreview):
		return errNotPreview, 0
	case errors.Is(err, errOverloaded):
		return errOverloaded, overloadWait
	case errors.As(err, &p):
		return p, 0
	case errors.As(err, &limited):
		return errLimited, limited.RetryAfter
	case errors.Is(err, password.ErrBusy):
		return errLimited, busyRetryWindow
	case errors.Is(err, auth.ErrInvalidCredentials):
		return errCredentials, 0
	case errors.Is(err, auth.ErrChallengeInvalid):
		return errLoginStep, 0
	case errors.Is(err, auth.ErrNoSession):
		return errSession, 0
	case errors.Is(err, auth.ErrAPIToken):
		return errTokenInvalid, 0
	case errors.Is(err, store.ErrAPITokenLimit):
		return errTokenLimit, 0
	case errors.Is(err, store.ErrSubnetRouteConflict):
		return errSubnetRouteConflict, 0
	case errors.Is(err, store.ErrSubnetRouteLimit):
		return errSubnetRouteLimit, 0
	case errors.Is(err, store.ErrExitLimit):
		return errExitLimit, 0
	case errors.Is(err, auth.ErrTOTPEnabled):
		return errTOTPEnabled, 0
	case errors.Is(err, password.ErrPolicy):
		return errPassword, 0
	case errors.Is(err, store.ErrBusy), errors.Is(err, context.DeadlineExceeded):
		return errUnavailable, busyRetryWindow
	case errors.Is(err, store.ErrRevisionExhausted), errors.Is(err, store.ErrOutboxExhausted):
		return errUnavailable, 0
	case errors.Is(err, store.ErrUnauthenticated):
		return errSession, 0
	case errors.Is(err, store.ErrForbidden):
		return errForbidden, 0
	case errors.Is(err, store.ErrNotFound):
		return errNotFound, 0
	case errors.Is(err, store.ErrInvalidInput), errors.Is(err, store.ErrConstraint),
		errors.Is(err, dnsconf.ErrInvalidBaseDomain), errors.Is(err, dnsconf.ErrInvalidRoute),
		errors.Is(err, dnsconf.ErrTooManyRoutes):
		return errBadRequest, 0
	case errors.Is(err, store.ErrLastOwner):
		return errLastOwner, 0
	case errors.Is(err, store.ErrPrecondition):
		return errStale, 0
	case errors.Is(err, store.ErrReplayMismatch):
		return errReplayOther, 0
	case errors.Is(err, store.ErrReplayCapacity):
		return errLimited, replayFullWait
	case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrForeignKey), errors.Is(err, store.ErrInvalidTransition),
		errors.Is(err, store.ErrApprovalUnsupported), errors.Is(err, ipam.ErrNetworkLimit),
		errors.Is(err, store.ErrPoolExhausted), errors.Is(err, store.ErrPolicyActive),
		errors.Is(err, store.ErrNodeTagged), errors.Is(err, store.ErrJoinRequestLimit),
		errors.Is(err, store.ErrMachineKeyUsed):
		return errConflict, 0
	default:
		return errInternal, 0
	}
}

func writeError(w http.ResponseWriter, err error) *ProblemDetails {
	p, wait := classify(err)
	if wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
	}
	if p == errTokenInvalid {
		w.Header().Set("WWW-Authenticate", bearerScheme)
	}
	writeProblem(w, *p)
	return p
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		writeProblem(w, *errInternal)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}
