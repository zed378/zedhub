package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"filippo.io/age"
)

func mustGenerateIdentity(t *testing.T) *age.X25519Identity {
	t.Helper()
	//lint:ignore SA1019 the age of the supported distributions has no post-quantum keys (PG-67)
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // see above
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	return id
}

func TestParseRecipientsValidAndLimits(t *testing.T) {
	id1 := mustGenerateIdentity(t)
	id2 := mustGenerateIdentity(t)

	// Catches failure to skip comments/blanks/CRLF/whitespace or parse valid X25519 recipients.
	input := strings.Join([]string{
		"# comment line",
		"",
		"   " + id1.Recipient().String() + "   \r",
		"\t# indented comment",
		id2.Recipient().String(),
		"",
	}, "\n")
	got, err := ParseRecipients(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseRecipients valid: %v", err)
	}
	if len(got) != 2 || got[0].String() != id1.Recipient().String() || got[1].String() != id2.Recipient().String() {
		t.Fatalf("unexpected recipients parsed: count=%d", len(got))
	}

	// Catches off-by-one on MaxRecipients (16 allowed).
	var sixteen strings.Builder
	for i := 0; i < MaxRecipients; i++ {
		fmt.Fprintln(&sixteen, mustGenerateIdentity(t).Recipient().String())
	}
	got16, err := ParseRecipients(strings.NewReader(sixteen.String()))
	if err != nil {
		t.Fatalf("ParseRecipients 16: %v", err)
	}
	if len(got16) != MaxRecipients {
		t.Fatalf("got %d recipients, want %d", len(got16), MaxRecipients)
	}

	// Catches missing upper bound (17 refused).
	sixteen.WriteString(mustGenerateIdentity(t).Recipient().String() + "\n")
	if _, err := ParseRecipients(strings.NewReader(sixteen.String())); !errors.Is(err, ErrInvalidRecipients) {
		t.Fatalf("ParseRecipients 17: got %v, want %v", err, ErrInvalidRecipients)
	}
}

func TestParseRecipientsRejectsInvalid(t *testing.T) {
	id := mustGenerateIdentity(t)
	rec := id.Recipient().String()

	cases := []struct {
		name string
		in   string
		want error
	}{
		{"empty", "", ErrInvalidRecipients},
		{"comments only", "# hello\n\n   \n", ErrInvalidRecipients},
		{"duplicate", rec + "\n" + rec + "\n", ErrInvalidRecipients},
		{"ssh key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey user@host\n", ErrInvalidRecipients},
		{"plugin", "age1yubikey1qmockpluginrecipient\n", ErrInvalidRecipients},
		{"pq prefix", "age1pq1mockpqrecipient\n", ErrInvalidRecipients},
		{"bad bech32", "age1notavalidrecipient\n", ErrInvalidRecipients},
		{"nul byte", rec + "\x00\n", ErrInvalidRecipients},
		{"invalid utf8", string([]byte{0xff, 0xfe}), ErrInvalidRecipients},
		{"oversized", strings.Repeat("#", MaxKeyFileBytes+1), ErrKeyFileTooLarge},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Catches acceptance of forbidden, malformed, duplicate, or oversized recipient inputs.
			_, err := ParseRecipients(strings.NewReader(tc.in))
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestParseIdentitiesValidAndRejectsInvalid(t *testing.T) {
	id1 := mustGenerateIdentity(t)
	id2 := mustGenerateIdentity(t)

	input := "# offline backup key\r\n" + id1.String() + "\n\n  " + id2.String() + "\t\n"
	got, err := ParseIdentities(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseIdentities valid: %v", err)
	}
	if len(got) != 2 || got[0].Recipient().String() != id1.Recipient().String() {
		t.Fatalf("unexpected identities parsed: count=%d", len(got))
	}

	// Exactly 16 allowed, 17 refused.
	var sb strings.Builder
	for i := 0; i < MaxIdentities; i++ {
		fmt.Fprintln(&sb, mustGenerateIdentity(t).String())
	}
	if got16, err := ParseIdentities(strings.NewReader(sb.String())); err != nil || len(got16) != MaxIdentities {
		t.Fatalf("ParseIdentities 16: got len=%d err=%v", len(got16), err)
	}
	sb.WriteString(mustGenerateIdentity(t).String() + "\n")
	if _, err := ParseIdentities(strings.NewReader(sb.String())); !errors.Is(err, ErrInvalidIdentities) {
		t.Fatalf("ParseIdentities 17: got %v, want %v", err, ErrInvalidIdentities)
	}

	cases := []struct {
		name string
		in   string
		want error
	}{
		{"empty", "", ErrInvalidIdentities},
		{"duplicate", id1.String() + "\n" + id1.String() + "\n", ErrInvalidIdentities},
		{"recipient not identity", id1.Recipient().String() + "\n", ErrInvalidIdentities},
		{"ssh key", "-----BEGIN OPENSSH PRIVATE KEY-----\n", ErrInvalidIdentities},
		{"bad key", "AGE-SECRET-KEY-1INVALID\n", ErrInvalidIdentities},
		{"nul byte", id1.String() + "\x00\n", ErrInvalidIdentities},
		{"oversized", strings.Repeat("#", MaxKeyFileBytes+1), ErrKeyFileTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Catches acceptance of forbidden, malformed, duplicate, or oversized identity inputs.
			_, err := ParseIdentities(strings.NewReader(tc.in))
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	id1 := mustGenerateIdentity(t)
	id2 := mustGenerateIdentity(t)
	ctx := context.Background()

	sizes := []int{0, 1, 1024, 65536, 65537, 2*65536 + 55}
	for _, size := range sizes {
		t.Run(fmt.Sprintf("size_%d", size), func(t *testing.T) {
			plain := bytes.Repeat([]byte("Z"), size)
			var cipher bytes.Buffer
			if err := Encrypt(ctx, &cipher, bytes.NewReader(plain), []*age.X25519Recipient{id1.Recipient(), id2.Recipient()}); err != nil {
				t.Fatalf("Encrypt: %v", err)
			}
			var out bytes.Buffer
			// Catches failure to decrypt multi-recipient or multi-chunk streams.
			if err := Decrypt(ctx, &out, bytes.NewReader(cipher.Bytes()), []*age.X25519Identity{id2}, int64(size)+1); err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			if !bytes.Equal(out.Bytes(), plain) {
				t.Fatalf("decrypted output mismatch: got %d bytes, want %d bytes", out.Len(), len(plain))
			}
		})
	}
}

func TestDecryptRejectsTamperingAndLimits(t *testing.T) {
	id := mustGenerateIdentity(t)
	wrong := mustGenerateIdentity(t)
	ctx := context.Background()

	// Multi-chunk plaintext (> 2 * 64 KiB) to exercise chunk boundaries.
	plain := make([]byte, 2*65536+123)
	for i := range plain {
		plain[i] = byte(i%251 + 1)
	}
	var cipherBuf bytes.Buffer
	if err := Encrypt(ctx, &cipherBuf, bytes.NewReader(plain), []*age.X25519Recipient{id.Recipient()}); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	cipher := cipherBuf.Bytes()

	t.Run("wrong_identity", func(t *testing.T) {
		var out bytes.Buffer
		// Catches wrong error category when decryption identity does not match.
		err := Decrypt(ctx, &out, bytes.NewReader(cipher), []*age.X25519Identity{wrong}, int64(len(plain)))
		if !errors.Is(err, ErrWrongIdentity) {
			t.Fatalf("got %v, want %v", err, ErrWrongIdentity)
		}
	})

	t.Run("flipped_bit", func(t *testing.T) {
		// Flip a byte near the start, middle, and end.
		for _, idx := range []int{0, 20, len(cipher) / 2, len(cipher) - 1} {
			tampered := append([]byte(nil), cipher...)
			tampered[idx] ^= 0x01
			var out bytes.Buffer
			// Catches failure to detect bit flips in header or payload.
			err := Decrypt(ctx, &out, bytes.NewReader(tampered), []*age.X25519Identity{id}, int64(len(plain)))
			if !errors.Is(err, ErrDamagedBackup) {
				t.Fatalf("flip at %d: got %v, want %v", idx, err, ErrDamagedBackup)
			}
		}
	})

	t.Run("truncated_at_chunk_borders", func(t *testing.T) {
		headerEnd := bytes.Index(cipher, []byte("\n--- "))
		if headerEnd < 0 {
			t.Fatalf("could not find age header end")
		}
		nl := bytes.IndexByte(cipher[headerEnd+1:], '\n')
		payloadStart := headerEnd + 1 + nl + 1

		chunkCipherSize := 65536 + 16
		nonceSize := 16
		cuts := []int{
			0,
			headerEnd,
			payloadStart,
			payloadStart + nonceSize,
			payloadStart + nonceSize + chunkCipherSize - 1,
			payloadStart + nonceSize + chunkCipherSize,
			payloadStart + nonceSize + chunkCipherSize + 1,
			payloadStart + nonceSize + 2*chunkCipherSize - 1,
			payloadStart + nonceSize + 2*chunkCipherSize,
			len(cipher) - 1,
		}
		for _, cut := range cuts {
			var out bytes.Buffer
			// Catches acceptance of truncated streams at any chunk boundary.
			err := Decrypt(ctx, &out, bytes.NewReader(cipher[:cut]), []*age.X25519Identity{id}, int64(len(plain)))
			if !errors.Is(err, ErrDamagedBackup) {
				t.Fatalf("cut at %d/%d: got %v, want %v", cut, len(cipher), err, ErrDamagedBackup)
			}
		}
	})

	t.Run("trailing_data", func(t *testing.T) {
		for _, extra := range [][]byte{{0x00}, []byte("trailing-garbage-bytes")} {
			withTail := append(append([]byte(nil), cipher...), extra...)
			var out bytes.Buffer
			// Catches failure to detect trailing data after the final STREAM chunk.
			err := Decrypt(ctx, &out, bytes.NewReader(withTail), []*age.X25519Identity{id}, int64(len(plain)))
			if !errors.Is(err, ErrDamagedBackup) {
				t.Fatalf("trailing %d bytes: got %v, want %v", len(extra), err, ErrDamagedBackup)
			}
		}
	})

	t.Run("output_limit", func(t *testing.T) {
		var out bytes.Buffer
		// Catches off-by-one rejecting valid output at exact limit.
		if err := Decrypt(ctx, &out, bytes.NewReader(cipher), []*age.X25519Identity{id}, int64(len(plain))); err != nil {
			t.Fatalf("exact limit: got %v", err)
		}
		out.Reset()
		// Catches missing output limit enforcement.
		if err := Decrypt(ctx, &out, bytes.NewReader(cipher), []*age.X25519Identity{id}, int64(len(plain)-1)); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("limit-1: got %v, want %v", err, ErrTooLarge)
		}
	})

	t.Run("cancellation", func(t *testing.T) {
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		var enc bytes.Buffer
		// Catches ignoring cancelled context in Encrypt/Decrypt.
		if err := Encrypt(cctx, &enc, bytes.NewReader(plain), []*age.X25519Recipient{id.Recipient()}); !errors.Is(err, context.Canceled) {
			t.Fatalf("Encrypt cancelled: got %v", err)
		}
		var out bytes.Buffer
		if err := Decrypt(cctx, &out, bytes.NewReader(cipher), []*age.X25519Identity{id}, int64(len(plain))); !errors.Is(err, context.Canceled) {
			t.Fatalf("Decrypt cancelled: got %v", err)
		}
	})
}

func TestNoSecretsInErrorText(t *testing.T) {
	id := mustGenerateIdentity(t)
	wrong := mustGenerateIdentity(t)
	recStr := id.Recipient().String()
	idStr := id.String()
	canary := "CANARY_SECRET_PLAINTEXT_9f8e7d6c5b4a"

	var errs []error
	_, err := ParseRecipients(strings.NewReader(recStr + "\n" + recStr + "\n"))
	errs = append(errs, err)
	_, err = ParseRecipients(strings.NewReader("INVALID-" + recStr))
	errs = append(errs, err)
	_, err = ParseIdentities(strings.NewReader(idStr + "\n" + idStr + "\n"))
	errs = append(errs, err)
	_, err = ParseIdentities(strings.NewReader("INVALID-" + idStr))
	errs = append(errs, err)

	var cipher bytes.Buffer
	if err := Encrypt(context.Background(), &cipher, strings.NewReader(canary), []*age.X25519Recipient{id.Recipient()}); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	var out bytes.Buffer
	errs = append(errs, Decrypt(context.Background(), &out, bytes.NewReader(cipher.Bytes()), []*age.X25519Identity{wrong}, 1024))
	errs = append(errs, Decrypt(context.Background(), &out, bytes.NewReader(cipher.Bytes()[:len(cipher.Bytes())-1]), []*age.X25519Identity{id}, 1024))
	errs = append(errs, Decrypt(context.Background(), &out, bytes.NewReader(cipher.Bytes()), []*age.X25519Identity{id}, 4))

	// Catches leaking recipient, identity, or plaintext in any error text.
	for i, e := range errs {
		if e == nil {
			t.Fatalf("error %d unexpectedly nil", i)
		}
		msg := e.Error()
		for _, secret := range []string{recStr, idStr, wrong.String(), wrong.Recipient().String(), canary} {
			if strings.Contains(msg, secret) {
				t.Fatalf("error %d leaked secret material: %q", i, msg)
			}
		}
	}
}
