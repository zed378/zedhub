package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/zed378/zedhub/internal/diag"
)

const maxSecretInput = 4096 // Initial value, P1-12 section 11.
var errSecretInput = errors.New("use a protected regular pre-auth key file or --preauth-key-stdin (maximum 4096 input bytes)")

func readStdin(ctx context.Context, r io.Reader) (key []byte, err error) {
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if closer, ok := r.(io.ReadCloser); ok {
		done := make(chan struct{})
		// Closing the process input interrupts a pipe read on SIGINT/SIGTERM (P1-12).
		stop := context.AfterFunc(ctx, func() { _ = closer.Close(); close(done) })
		defer func() {
			if !stop() {
				<-done
			}
		}()
	}
	key, err = readSecret(r, true)
	if ctx.Err() != nil {
		clear(key)
		return nil, ctx.Err()
	}
	return key, err
}

// UpPayload owns a transient key buffer; the client clears it after writing (AB-21).
type UpPayload struct {
	ControllerURL  string
	NetworkID      string
	PreauthKey     []byte
	AbandonPending bool
	Login          bool
	NewCode        bool
	Reauth         bool
	RotateKey      bool
}

// AB-21: redact diagnostics at the type boundary; MarshalJSON is transport only.
func (UpPayload) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (UpPayload) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

func (p *UpPayload) Wipe() { clear(p.PreauthKey) }

// MarshalJSON avoids an immutable string copy of the enrollment secret (AB-21).
func (p *UpPayload) MarshalJSON() ([]byte, error) {
	b := []byte{'{'}
	if p.AbandonPending {
		b = append(b, `"abandon_pending":true`...)
	}
	if p.Login {
		if len(b) > 1 {
			b = append(b, ',')
		}
		b = append(b, `"login":true`...)
	}
	if p.NewCode {
		if len(b) > 1 {
			b = append(b, ',')
		}
		b = append(b, `"new_code":true`...)
	}
	if p.Reauth {
		if len(b) > 1 {
			b = append(b, ',')
		}
		b = append(b, `"reauth":true`...)
	}
	if p.RotateKey {
		if len(b) > 1 {
			b = append(b, ',')
		}
		b = append(b, `"rotate_key":true`...)
	}
	if p.ControllerURL != "" {
		u, err := json.Marshal(p.ControllerURL)
		if err != nil {
			return nil, err
		}
		if len(b) > 1 {
			b = append(b, ',')
		}
		b = append(b, `"controller_url":`...)
		b = append(b, u...)
	}
	if p.NetworkID != "" {
		network, err := json.Marshal(p.NetworkID)
		if err != nil {
			return nil, err
		}
		if len(b) > 1 {
			b = append(b, ',')
		}
		b = append(b, `"network":`...)
		b = append(b, network...)
	}
	if len(p.PreauthKey) > 0 {
		if !validPreauth(p.PreauthKey) {
			return nil, errSecretInput
		}
		if len(b) > 1 {
			b = append(b, ',')
		}
		b = append(b, `"preauth_key":"`...)
		b = append(b, p.PreauthKey...)
		b = append(b, '"')
	}
	return append(b, '}'), nil
}

func validPreauth(b []byte) bool {
	if len(b) != 48 || !bytes.HasPrefix(b, []byte("zhpa_")) {
		return false
	}
	var raw [32]byte
	n, err := base64.RawURLEncoding.Strict().Decode(raw[:], b[5:])
	clear(raw[:])
	return err == nil && n == 32
}

func readSecret(r io.Reader, oneLine bool) ([]byte, error) {
	// AB-21: one bounded allocation lets every read buffer be cleared, including
	// partial reads and over-limit input, without abandoned io.ReadAll buffers.
	var input [maxSecretInput + 1]byte
	defer clear(input[:])
	var b []byte
	var err error
	if oneLine {
		n := 0
		for n < len(input) {
			var read int
			read, err = r.Read(input[n : n+1])
			n += read
			if errors.Is(err, io.EOF) {
				err = nil
				break
			}
			if read == 1 && input[n-1] == '\n' {
				break
			}
			if err != nil {
				break
			}
			if read == 0 {
				err = io.ErrNoProgress
				break
			}
		}
		b = input[:n]
	} else {
		n := 0
		for n < len(input) {
			var read int
			read, err = r.Read(input[n:])
			n += read
			if errors.Is(err, io.EOF) {
				err = nil
				break
			}
			if err != nil {
				break
			}
			if read == 0 {
				err = io.ErrNoProgress
				break
			}
		}
		b = input[:n]
	}
	if err != nil || len(b) > maxSecretInput {
		clear(b)
		return nil, errSecretInput
	}
	end := len(b)
	for end > 0 && (b[end-1] == '\r' || b[end-1] == '\n') {
		end--
	}
	if !validPreauth(b[:end]) {
		clear(b)
		return nil, errSecretInput
	}
	result := bytes.Clone(b[:end])
	clear(b)
	return result, nil
}
