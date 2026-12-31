// Package backup handles encrypted backup files, key parsing, retention, and
// crash-safe database replacement (ADR-160, ADR-232). It has no SQL dependency.
package backup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
)

const (
	// MaxKeyFileBytes bounds recipient and identity files (ADR-232 point 3).
	MaxKeyFileBytes = 64 * 1024
	// MaxRecipients is the maximum number of X25519 recipients (ADR-232 point 3).
	MaxRecipients = 16
	// MaxIdentities is the maximum number of X25519 identities (ADR-232 point 3).
	MaxIdentities = 16
	// DefaultMaxDatabaseBytes is the initial decrypted database size limit (ADR-232 point 8).
	DefaultMaxDatabaseBytes int64 = 8 << 30
)

const (
	recipientPrefix = "age1"
	identityPrefix  = "AGE-SECRET-KEY-1"
	copyBufSize     = 32 * 1024
)

var (
	// ErrInvalidRecipients indicates missing, duplicate, unsupported, or malformed recipients.
	ErrInvalidRecipients = errors.New("invalid recipients file")
	// ErrInvalidIdentities indicates missing, duplicate, unsupported, or malformed identities.
	ErrInvalidIdentities = errors.New("invalid identities file")
	// ErrKeyFileTooLarge indicates a recipient or identity file exceeds MaxKeyFileBytes.
	ErrKeyFileTooLarge = errors.New("key file exceeds size limit")
	// ErrWrongIdentity indicates none of the provided identities matched the backup.
	ErrWrongIdentity = errors.New("wrong identity for backup")
	// ErrDamagedBackup indicates corruption, truncation, invalid format, or trailing data.
	ErrDamagedBackup = errors.New("backup file is damaged")
	// ErrTooLarge indicates decrypted output exceeds the caller's size limit.
	ErrTooLarge = errors.New("backup output exceeds size limit")
	// ErrInvalidLimit indicates a non-positive decrypt output limit.
	ErrInvalidLimit = errors.New("invalid backup size limit")
)

// ParseRecipients parses 1 to 16 unique X25519 age recipients from r.
// Lines starting with '#' and blank lines are skipped. Error messages never contain input.
func ParseRecipients(r io.Reader) ([]*age.X25519Recipient, error) {
	if r == nil {
		return nil, ErrInvalidRecipients
	}
	data, err := readBounded(r, MaxKeyFileBytes)
	defer clear(data)
	if err != nil {
		if errors.Is(err, ErrKeyFileTooLarge) {
			return nil, ErrKeyFileTooLarge
		}
		return nil, ErrInvalidRecipients
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, ErrInvalidRecipients
	}

	var out []*age.X25519Recipient
	seen := make(map[string]struct{}, MaxRecipients)
	for _, rawLine := range bytes.Split(data, []byte{'\n'}) {
		line := trimASCIIWhitespace(rawLine)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if len(out) >= MaxRecipients {
			return nil, ErrInvalidRecipients
		}
		if !bytes.HasPrefix(line, []byte(recipientPrefix)) {
			return nil, ErrInvalidRecipients
		}
		//lint:ignore SA1019 the age of the supported distributions has no post-quantum keys (PG-67)
		rec, err := age.ParseX25519Recipient(string(line)) //nolint:staticcheck // see above
		if err != nil {
			return nil, ErrInvalidRecipients
		}
		canonical := rec.String()
		if _, dup := seen[canonical]; dup {
			return nil, ErrInvalidRecipients
		}
		seen[canonical] = struct{}{}
		out = append(out, rec)
	}
	if len(out) == 0 {
		return nil, ErrInvalidRecipients
	}
	return out, nil
}

// ParseIdentities parses 1 to 16 unique X25519 age identities from r.
// Lines starting with '#' and blank lines are skipped. Raw input buffers are cleared
// before return; string copies passed to filippo.io/age cannot be cleared in safe Go.
func ParseIdentities(r io.Reader) ([]*age.X25519Identity, error) {
	if r == nil {
		return nil, ErrInvalidIdentities
	}
	data, err := readBounded(r, MaxKeyFileBytes)
	defer clear(data)
	if err != nil {
		if errors.Is(err, ErrKeyFileTooLarge) {
			return nil, ErrKeyFileTooLarge
		}
		return nil, ErrInvalidIdentities
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, ErrInvalidIdentities
	}

	var out []*age.X25519Identity
	seen := make(map[string]struct{}, MaxIdentities)
	for _, rawLine := range bytes.Split(data, []byte{'\n'}) {
		line := trimASCIIWhitespace(rawLine)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if len(out) >= MaxIdentities {
			return nil, ErrInvalidIdentities
		}
		if !bytes.HasPrefix(line, []byte(identityPrefix)) {
			return nil, ErrInvalidIdentities
		}
		id, err := age.ParseX25519Identity(string(line))
		if err != nil {
			return nil, ErrInvalidIdentities
		}
		pub := id.Recipient().String()
		if _, dup := seen[pub]; dup {
			return nil, ErrInvalidIdentities
		}
		seen[pub] = struct{}{}
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, ErrInvalidIdentities
	}
	return out, nil
}

// Encrypt encrypts src to dst using age X25519 recipients.
// It stops promptly when ctx is cancelled.
func Encrypt(ctx context.Context, dst io.Writer, src io.Reader, recipients []*age.X25519Recipient) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if dst == nil || src == nil || len(recipients) == 0 || len(recipients) > MaxRecipients {
		return ErrInvalidRecipients
	}
	ageRecs := make([]age.Recipient, len(recipients))
	for i, r := range recipients {
		if r == nil {
			return ErrInvalidRecipients
		}
		ageRecs[i] = r
	}

	w, err := age.Encrypt(&ctxWriter{ctx: ctx, w: dst}, ageRecs...)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return ErrInvalidRecipients
	}

	buf := make([]byte, copyBufSize)
	defer clear(buf)
	if _, err := io.CopyBuffer(w, &ctxReader{ctx: ctx, r: src}, buf); err != nil {
		_ = w.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}
	if err := w.Close(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}
	return nil
}

// Decrypt decrypts an age stream from src to dst using identities, failing closed
// if decrypted output exceeds limit. Returned errors use fixed categories only:
// ErrWrongIdentity, ErrDamagedBackup, ErrTooLarge, or ctx.Err().
func Decrypt(ctx context.Context, dst io.Writer, src io.Reader, identities []*age.X25519Identity, limit int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if limit <= 0 {
		return ErrInvalidLimit
	}
	if dst == nil || src == nil || len(identities) == 0 || len(identities) > MaxIdentities {
		return ErrInvalidIdentities
	}
	ageIDs := make([]age.Identity, len(identities))
	for i, id := range identities {
		if id == nil {
			return ErrInvalidIdentities
		}
		ageIDs[i] = id
	}

	// Track bytes read so trailing data after the final STREAM chunk can be detected
	// even if age buffers ahead.
	cr := &ctxReader{ctx: ctx, r: src}
	plain, err := age.Decrypt(cr, ageIDs...)
	if err != nil {
		return classifyDecryptError(ctx, err)
	}

	buf := make([]byte, copyBufSize)
	defer clear(buf)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		maxRead := len(buf)
		remaining := limit - total
		if remaining < int64(maxRead) {
			maxRead = int(remaining) + 1
			if maxRead > len(buf) {
				maxRead = len(buf)
			}
		}
		n, readErr := plain.Read(buf[:maxRead])
		if n > 0 {
			if total+int64(n) > limit {
				return ErrTooLarge
			}
			if _, writeErr := (&ctxWriter{ctx: ctx, w: dst}).Write(buf[:n]); writeErr != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return ctxErr
				}
				return writeErr
			}
			total += int64(n)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return classifyDecryptError(ctx, readErr)
		}
	}

	// Check for unconsumed trailing bytes after EOF.
	var tail [1]byte
	tn, terr := cr.Read(tail[:])
	if tn > 0 {
		return ErrDamagedBackup
	}
	if terr != nil && terr != io.EOF {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return ErrDamagedBackup
	}
	return nil
}

func classifyDecryptError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	var noMatch *age.NoIdentityMatchError
	if errors.As(err, &noMatch) {
		return ErrWrongIdentity
	}
	// age returns this exact error message when an X25519 stanza doesn't match.
	if strings.Contains(err.Error(), "no identity matched") {
		return ErrWrongIdentity
	}
	return ErrDamagedBackup
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	lr := io.LimitReader(r, limit+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		clear(data)
		return nil, err
	}
	if int64(len(data)) > limit {
		clear(data)
		return nil, ErrKeyFileTooLarge
	}
	return data, nil
}

func trimASCIIWhitespace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t' || b[0] == '\r') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr *ctxReader) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	return cr.r.Read(p)
}

type ctxWriter struct {
	ctx context.Context
	w   io.Writer
}

func (cw *ctxWriter) Write(p []byte) (int, error) {
	if err := cw.ctx.Err(); err != nil {
		return 0, err
	}
	return cw.w.Write(p)
}
