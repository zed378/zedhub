package controlproto

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func seqBytes(start byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func TestChallengeTranscript_ADR054GoldenVectors(t *testing.T) {
	// Public synthetic inputs from P1-07 section 09 / ADR-054.
	pubHex := "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil {
		t.Fatal(err)
	}
	var machinePub [Ed25519PublicKeySize]byte
	copy(machinePub[:], pubBytes)

	var nonce [NonceSize]byte
	copy(nonce[:], seqBytes(0x00, NonceSize))
	var attemptID [AttemptIDSize]byte
	copy(attemptID[:], seqBytes(0x20, AttemptIDSize))
	var bootEpoch [BootEpochSize]byte
	copy(bootEpoch[:], seqBytes(0x40, BootEpochSize))

	enrollExpectedHex := strings.Join([]string{
		"7a65646875622e636f6e74726f6c2e76312f6d616368696e652d6368616c6c656e67652f7631",
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		"202122232425262728292a2b2c2d2e2f",
		"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
		"404142434445464748494a4b4c4d4e4f",
		"000f",
		"636f6e74726f6c6c65722e74657374",
		"000c",
		"00086e65742d746573740000",
		"00000002",
		"00000001",
		"00000000",
	}, "")
	enrollExpected, err := hex.DecodeString(enrollExpectedHex)
	if err != nil {
		t.Fatal(err)
	}
	if len(enrollExpected) != 177 {
		t.Fatalf("enroll expected len = %d, want 177", len(enrollExpected))
	}

	enrollGot, err := BuildChallengeTranscriptRaw(ChallengeTranscriptParams{
		Nonce:         nonce,
		AttemptID:     attemptID,
		MachinePubKey: machinePub,
		BootEpoch:     bootEpoch,
		ControllerID:  "controller.test",
		NetworkID:     "net-test",
		NodeID:        "",
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		SelectedMajor: 1,
		SelectedMinor: 0,
	})
	if err != nil {
		t.Fatalf("BuildChallengeTranscriptRaw(ENROLL) failed: %v", err)
	}
	if !bytes.Equal(enrollGot, enrollExpected) {
		t.Fatalf("ENROLL transcript mismatch:\ngot:  %x\nwant: %x", enrollGot, enrollExpected)
	}

	// Verify exact field offsets on ENROLL vector.
	if string(enrollGot[0:38]) != "zedhub.control.v1/machine-challenge/v1" {
		t.Fatalf("domain offset mismatch: %q", enrollGot[0:38])
	}
	if binary.BigEndian.Uint16(enrollGot[134:136]) != 15 || string(enrollGot[136:151]) != "controller.test" {
		t.Fatalf("controller_id offset mismatch")
	}
	if binary.BigEndian.Uint16(enrollGot[151:153]) != 12 {
		t.Fatalf("context_length offset mismatch")
	}
	if binary.BigEndian.Uint32(enrollGot[165:169]) != 2 || binary.BigEndian.Uint32(enrollGot[169:173]) != 1 || binary.BigEndian.Uint32(enrollGot[173:177]) != 0 {
		t.Fatalf("operation/version offset mismatch")
	}

	decodedEnroll, err := ParseChallengeTranscriptRaw(enrollGot)
	if err != nil {
		t.Fatalf("ParseChallengeTranscriptRaw(ENROLL) failed: %v", err)
	}
	if decodedEnroll.ControllerID != "controller.test" || decodedEnroll.NetworkID != "net-test" || decodedEnroll.NodeID != "" ||
		decodedEnroll.Operation != controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL ||
		decodedEnroll.SelectedMajor != 1 || decodedEnroll.SelectedMinor != 0 {
		t.Fatalf("decoded ENROLL mismatch: %+v", decodedEnroll)
	}

	authExpectedHex := strings.Join([]string{
		"7a65646875622e636f6e74726f6c2e76312f6d616368696e652d6368616c6c656e67652f7631",
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		"202122232425262728292a2b2c2d2e2f",
		"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
		"404142434445464748494a4b4c4d4e4f",
		"000f",
		"636f6e74726f6c6c65722e74657374",
		"0015",
		"00086e65742d7465737400096e6f64652d74657374",
		"00000001",
		"00000001",
		"00000000",
	}, "")
	authExpected, err := hex.DecodeString(authExpectedHex)
	if err != nil {
		t.Fatal(err)
	}
	if len(authExpected) != 186 {
		t.Fatalf("auth expected len = %d, want 186", len(authExpected))
	}

	authGot, err := BuildChallengeTranscriptRaw(ChallengeTranscriptParams{
		Nonce:         nonce,
		AttemptID:     attemptID,
		MachinePubKey: machinePub,
		BootEpoch:     bootEpoch,
		ControllerID:  "controller.test",
		NetworkID:     "net-test",
		NodeID:        "node-test",
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: 1,
		SelectedMinor: 0,
	})
	if err != nil {
		t.Fatalf("BuildChallengeTranscriptRaw(AUTHENTICATE) failed: %v", err)
	}
	if !bytes.Equal(authGot, authExpected) {
		t.Fatalf("AUTHENTICATE transcript mismatch:\ngot:  %x\nwant: %x", authGot, authExpected)
	}

	decodedAuth, err := ParseChallengeTranscriptRaw(authGot)
	if err != nil {
		t.Fatalf("ParseChallengeTranscriptRaw(AUTHENTICATE) failed: %v", err)
	}
	if decodedAuth.NodeID != "node-test" || decodedAuth.Operation != controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE {
		t.Fatalf("decoded AUTHENTICATE mismatch: %+v", decodedAuth)
	}
}

func TestChallengeTranscript_CanonicalUUIDAndNonzeroMinorVector(t *testing.T) {
	// Third vector with canonical 36-char RFC 9562 UUIDs (ADR-062).
	var nonce [NonceSize]byte
	var attemptID [AttemptIDSize]byte
	var machinePub [Ed25519PublicKeySize]byte
	var bootEpoch [BootEpochSize]byte
	copy(nonce[:], seqBytes(0x10, NonceSize))
	copy(attemptID[:], seqBytes(0x30, AttemptIDSize))
	copy(machinePub[:], seqBytes(0x50, Ed25519PublicKeySize))
	copy(bootEpoch[:], seqBytes(0x70, BootEpochSize))

	// Independently build expected bytes without calling BuildChallengeTranscript.
	ctrlID := "ctrl.example.test"
	var want []byte
	want = append(want, []byte("zedhub.control.v1/machine-challenge/v1")...)
	want = append(want, nonce[:]...)
	want = append(want, attemptID[:]...)
	want = append(want, machinePub[:]...)
	want = append(want, bootEpoch[:]...)
	want = binary.BigEndian.AppendUint16(want, uint16(len(ctrlID)))
	want = append(want, []byte(ctrlID)...)
	// Context K = 4 + 36 + 36 = 76
	want = binary.BigEndian.AppendUint16(want, 76)
	want = binary.BigEndian.AppendUint16(want, 36)
	want = append(want, []byte(testNetworkUUID)...)
	want = binary.BigEndian.AppendUint16(want, 36)
	want = append(want, []byte(testNodeUUID)...)
	want = binary.BigEndian.AppendUint32(want, 1) // AUTHENTICATE
	want = binary.BigEndian.AppendUint32(want, 1) // major
	want = binary.BigEndian.AppendUint32(want, 0) // minor

	got, err := BuildChallengeTranscript(ChallengeTranscriptParams{
		Nonce:         nonce,
		AttemptID:     attemptID,
		MachinePubKey: machinePub,
		BootEpoch:     bootEpoch,
		ControllerID:  ctrlID,
		NetworkID:     testNetworkUUID,
		NodeID:        testNodeUUID,
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: 1,
		SelectedMinor: 0,
	})
	if err != nil {
		t.Fatalf("BuildChallengeTranscript(UUID) failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("canonical UUID transcript mismatch:\ngot:  %x\nwant: %x", got, want)
	}
	parsed, err := ParseChallengeTranscript(got)
	if err != nil {
		t.Fatalf("ParseChallengeTranscript(UUID) failed: %v", err)
	}
	if parsed.NetworkID != testNetworkUUID || parsed.NodeID != testNodeUUID {
		t.Fatalf("parsed UUID mismatch: %+v", parsed)
	}

	// Raw encoder supports nonzero minor when selected in future negotiation tests.
	rawNonzeroMinor, err := BuildChallengeTranscriptRaw(ChallengeTranscriptParams{
		Nonce:         nonce,
		AttemptID:     attemptID,
		MachinePubKey: machinePub,
		BootEpoch:     bootEpoch,
		ControllerID:  strings.Repeat("a", MaxControllerIDBytes),
		NetworkID:     strings.Repeat("b", MaxTranscriptContextIDBytes),
		NodeID:        strings.Repeat("c", MaxTranscriptContextIDBytes),
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: 1,
		SelectedMinor: 2,
	})
	if err != nil {
		t.Fatalf("BuildChallengeTranscriptRaw max-length failed: %v", err)
	}
	if len(rawNonzeroMinor) != MaxChallengeTranscriptBytes {
		t.Fatalf("max-length raw transcript = %d, want %d", len(rawNonzeroMinor), MaxChallengeTranscriptBytes)
	}
	parsedMax, err := ParseChallengeTranscriptRaw(rawNonzeroMinor)
	if err != nil {
		t.Fatalf("ParseChallengeTranscriptRaw max-length failed: %v", err)
	}
	if parsedMax.SelectedMinor != 2 {
		t.Fatalf("SelectedMinor = %d, want 2", parsedMax.SelectedMinor)
	}
}

func TestChallengeTranscript_NegativeBoundaries(t *testing.T) {
	var nonce [NonceSize]byte
	var attemptID [AttemptIDSize]byte
	var machinePub [Ed25519PublicKeySize]byte
	var bootEpoch [BootEpochSize]byte

	// Non-canonical UUID forms rejected by BuildChallengeTranscript (ADR-062).
	for _, badUUID := range []string{
		"AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
		"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaA",
		"11111111111141118111111111111111",
		" " + testNetworkUUID,
		testNetworkUUID + " ",
		"not-a-uuid",
	} {
		if _, err := BuildChallengeTranscript(ChallengeTranscriptParams{
			Nonce:         nonce,
			AttemptID:     attemptID,
			MachinePubKey: machinePub,
			BootEpoch:     bootEpoch,
			ControllerID:  "ctrl.test",
			NetworkID:     badUUID,
			Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
			SelectedMajor: 1,
			SelectedMinor: 0,
		}); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("accepted non-canonical network UUID %q: err=%v", badUUID, err)
		}
		if _, err := BuildChallengeTranscript(ChallengeTranscriptParams{
			Nonce:         nonce,
			AttemptID:     attemptID,
			MachinePubKey: machinePub,
			BootEpoch:     bootEpoch,
			ControllerID:  "ctrl.test",
			NetworkID:     testNetworkUUID,
			NodeID:        badUUID,
			Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			SelectedMajor: 1,
			SelectedMinor: 0,
		}); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("accepted non-canonical node UUID %q: err=%v", badUUID, err)
		}
	}

	// Build-time negative validations.
	negativeParams := []struct {
		name string
		p    ChallengeTranscriptParams
	}{
		{
			name: "empty controller_id",
			p: ChallengeTranscriptParams{
				ControllerID: "", NetworkID: testNetworkUUID, NodeID: "",
				Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, SelectedMajor: 1,
			},
		},
		{
			name: "oversized controller_id",
			p: ChallengeTranscriptParams{
				ControllerID: strings.Repeat("x", MaxControllerIDBytes+1), NetworkID: testNetworkUUID, NodeID: "",
				Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, SelectedMajor: 1,
			},
		},
		{
			name: "invalid UTF-8 controller_id",
			p: ChallengeTranscriptParams{
				ControllerID: "\xff\xfe", NetworkID: testNetworkUUID, NodeID: "",
				Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, SelectedMajor: 1,
			},
		},
		{
			name: "NUL in controller_id",
			p: ChallengeTranscriptParams{
				ControllerID: "ctrl\x00test", NetworkID: testNetworkUUID, NodeID: "",
				Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, SelectedMajor: 1,
			},
		},
		{
			name: "DEL in controller_id",
			p: ChallengeTranscriptParams{
				ControllerID: "ctrl\x7ftest", NetworkID: testNetworkUUID, NodeID: "",
				Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, SelectedMajor: 1,
			},
		},
		{
			name: "ENROLL with non-empty node_id",
			p: ChallengeTranscriptParams{
				ControllerID: "ctrl.test", NetworkID: testNetworkUUID, NodeID: testNodeUUID,
				Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, SelectedMajor: 1,
			},
		},
		{
			name: "AUTHENTICATE with empty node_id",
			p: ChallengeTranscriptParams{
				ControllerID: "ctrl.test", NetworkID: testNetworkUUID, NodeID: "",
				Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE, SelectedMajor: 1,
			},
		},
		{
			name: "operation UNSPECIFIED (0)",
			p: ChallengeTranscriptParams{
				ControllerID: "ctrl.test", NetworkID: testNetworkUUID, NodeID: "",
				Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_UNSPECIFIED, SelectedMajor: 1,
			},
		},
		{
			name: "operation unknown positive (3)",
			p: ChallengeTranscriptParams{
				ControllerID: "ctrl.test", NetworkID: testNetworkUUID, NodeID: "",
				Operation: controlv1.MachineChallengeOperation(3), SelectedMajor: 1,
			},
		},
		{
			name: "operation negative (-1)",
			p: ChallengeTranscriptParams{
				ControllerID: "ctrl.test", NetworkID: testNetworkUUID, NodeID: "",
				Operation: controlv1.MachineChallengeOperation(-1), SelectedMajor: 1,
			},
		},
		{
			name: "selected_major zero",
			p: ChallengeTranscriptParams{
				ControllerID: "ctrl.test", NetworkID: testNetworkUUID, NodeID: "",
				Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, SelectedMajor: 0,
			},
		},
		{
			name: "selected_minor unsupported in P1",
			p: ChallengeTranscriptParams{
				ControllerID: "ctrl.test", NetworkID: testNetworkUUID, NodeID: "",
				Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, SelectedMajor: 1, SelectedMinor: 1,
			},
		},
	}
	for _, tc := range negativeParams {
		tc.p.Nonce = nonce
		tc.p.AttemptID = attemptID
		tc.p.MachinePubKey = machinePub
		tc.p.BootEpoch = bootEpoch
		if _, err := BuildChallengeTranscript(tc.p); err == nil {
			t.Fatalf("BuildChallengeTranscript(%s) unexpectedly succeeded", tc.name)
		}
	}

	// Valid baseline transcript to test parser boundary mutations.
	valid, err := BuildChallengeTranscript(ChallengeTranscriptParams{
		Nonce:         nonce,
		AttemptID:     attemptID,
		MachinePubKey: machinePub,
		BootEpoch:     bootEpoch,
		ControllerID:  "ctrl.test",
		NetworkID:     testNetworkUUID,
		NodeID:        testNodeUUID,
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: 1,
		SelectedMinor: 0,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Reject every truncation boundary.
	for cut := 0; cut < len(valid); cut++ {
		if _, err := ParseChallengeTranscript(valid[:cut]); err == nil {
			t.Fatalf("accepted truncated transcript at %d/%d", cut, len(valid))
		}
	}

	// Reject trailing bytes.
	if _, err := ParseChallengeTranscript(append(bytes.Clone(valid), 0x00)); err == nil {
		t.Fatal("accepted transcript with trailing byte")
	}

	// Reject wrong domain.
	badDomain := bytes.Clone(valid)
	badDomain[0] = 'X'
	if _, err := ParseChallengeTranscript(badDomain); err == nil {
		t.Fatal("accepted transcript with wrong domain")
	}

	// Reject wrong endianness on controller_id_length.
	badEndian := bytes.Clone(valid)
	binary.LittleEndian.PutUint16(badEndian[134:136], uint16(len("ctrl.test")))
	if _, err := ParseChallengeTranscript(badEndian); err == nil {
		t.Fatal("accepted little-endian controller_id_length")
	}

	// Reject nested context_length mismatch (K != 4+N+D).
	badNested := bytes.Clone(valid)
	ctrlLen := int(binary.BigEndian.Uint16(badNested[134:136]))
	ctxLenOff := 136 + ctrlLen
	binary.BigEndian.PutUint16(badNested[ctxLenOff:ctxLenOff+2], 77)
	if _, err := ParseChallengeTranscript(badNested); err == nil {
		t.Fatal("accepted transcript with mismatched context_length")
	}

	// Reject oversized buffer (> MaxChallengeTranscriptBytes).
	if _, err := ParseChallengeTranscriptRaw(make([]byte, MaxChallengeTranscriptBytes+1)); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("oversized raw transcript err = %v, want ErrMessageTooLarge", err)
	}
}

func FuzzParseChallengeTranscript(f *testing.F) {
	var nonce [NonceSize]byte
	var attemptID [AttemptIDSize]byte
	var machinePub [Ed25519PublicKeySize]byte
	var bootEpoch [BootEpochSize]byte
	authRaw, err := BuildChallengeTranscript(ChallengeTranscriptParams{
		Nonce:         nonce,
		AttemptID:     attemptID,
		MachinePubKey: machinePub,
		BootEpoch:     bootEpoch,
		ControllerID:  "ctrl.test",
		NetworkID:     testNetworkUUID,
		NodeID:        testNodeUUID,
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: 1,
		SelectedMinor: 0,
	})
	if err != nil {
		f.Fatal("cannot build synthetic authenticate transcript seed")
	}
	enrollRaw, err := BuildChallengeTranscript(ChallengeTranscriptParams{
		Nonce:         nonce,
		AttemptID:     attemptID,
		MachinePubKey: machinePub,
		BootEpoch:     bootEpoch,
		ControllerID:  "ctrl.test",
		NetworkID:     testNetworkUUID,
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		SelectedMajor: 1,
		SelectedMinor: 0,
	})
	if err != nil {
		f.Fatal("cannot build synthetic enrollment transcript seed")
	}
	f.Add(authRaw)
	f.Add(enrollRaw)
	f.Add([]byte{})
	f.Add([]byte("zedhub.control.v1/machine-challenge/v1"))
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := ParseChallengeTranscript(data)
		if err != nil {
			return
		}
		rebuilt, err := BuildChallengeTranscript(parsed)
		if err != nil {
			t.Fatalf("parsed transcript failed BuildChallengeTranscript: %v", err)
		}
		if !bytes.Equal(rebuilt, data) {
			t.Fatalf("round-trip mismatch")
		}
	})
}
