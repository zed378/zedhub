package httpapi

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/auth/password"
	"github.com/zed378/zedhub/internal/controller/store"
)

const problemPrefix = "urn:zedhub:problem:"

func problem(status int, kind, title, detail string) *ProblemDetails {
	return &ProblemDetails{Type: problemPrefix + kind, Title: title, Status: status, Detail: detail}
}

// Error lets handlers return a problem directly.
func (p *ProblemDetails) Error() string { return p.Title }

var (
	errNotFound     = problem(http.StatusNotFound, "not-found", "Not found", "The requested resource was not found.")
	errBadRequest   = problem(http.StatusBadRequest, "invalid-request", "Invalid request", "The request body is not valid.")
	errTooLarge     = problem(http.StatusRequestEntityTooLarge, "request-too-large", "Request too large", "The request body is too large.")
	errMediaType    = problem(http.StatusUnsupportedMediaType, "unsupported-media-type", "Unsupported media type", "Send the request body as application/json.")
	errOrigin       = problem(http.StatusForbidden, "origin-rejected", "Origin rejected", "The request did not come from the configured origin.")
	errCSRF         = problem(http.StatusForbidden, "csrf-rejected", "CSRF token rejected", "The X-CSRF-Token header is missing or wrong.")
	errCredentials  = problem(http.StatusUnauthorized, "invalid-credentials", "Authentication failed", "The supplied credentials are invalid.")
	errLoginStep    = problem(http.StatusUnauthorized, "login-expired", "Login expired", "Start the login again.")
	errSession      = problem(http.StatusUnauthorized, "session-required", "Session required", "Log in to continue.")
	errTOTPEnabled  = problem(http.StatusConflict, "totp-already-enabled", "Second factor already enabled", "This account already has a second factor.")
	errPassword     = problem(http.StatusUnprocessableEntity, "password-policy", "Password not accepted", "Use 12 to 128 bytes without control characters.")
	errLimited      = problem(http.StatusTooManyRequests, "rate-limited", "Too many requests", "Wait before you try again.")
	errUnavailable  = problem(http.StatusServiceUnavailable, "unavailable", "Temporarily unavailable", "Try again later.")
	errInternal     = problem(http.StatusInternalServerError, "internal", "Internal error", "The request could not be completed.")
	busyRetryWindow = 2 * time.Second
)

// classify maps an error to a fixed problem. The text of the error itself never
// reaches the client (AB-21).
func classify(err error) (*ProblemDetails, time.Duration) {
	var p *ProblemDetails
	var limited *auth.LimitedError
	switch {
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
	case errors.Is(err, auth.ErrTOTPEnabled):
		return errTOTPEnabled, 0
	case errors.Is(err, password.ErrPolicy):
		return errPassword, 0
	case errors.Is(err, store.ErrBusy):
		return errUnavailable, busyRetryWindow
	default:
		return errInternal, 0
	}
}

func writeError(w http.ResponseWriter, err error) *ProblemDetails {
	p, wait := classify(err)
	if wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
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
