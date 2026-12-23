package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type fakePublisher struct {
	ready       bool
	accepted    int
	publishErr  error
	waitErr     error
	published   []*controlv1.PublishedCandidate
	publishCall int
	waitedFor   time.Duration
}

func (f *fakePublisher) Publish(ctx context.Context, candidates []*controlv1.PublishedCandidate) (int, error) {
	if !f.ready {
		return 0, errFailed
	}
	f.publishCall++
	f.published = append([]*controlv1.PublishedCandidate(nil), candidates...)
	if f.publishErr != nil {
		return 0, f.publishErr
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return f.accepted, nil
}

func (f *fakePublisher) Wait(ctx context.Context, d time.Duration) error {
	f.waitedFor = d
	if f.waitErr != nil {
		return f.waitErr
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func TestParseArgs(t *testing.T) {
	cfgPath := "/tmp/zhlab-agent/agent.json"
	got, err := parseArgs([]string{"-config", cfgPath, "-duration", "20s"})
	if err != nil {
		t.Fatalf("parseArgs valid: %v", err)
	}
	if got.configPath != cfgPath || got.duration != 20*time.Second {
		t.Fatalf("unexpected config: %+v", got)
	}

	got, err = parseArgs([]string{"-config", cfgPath})
	if err != nil {
		t.Fatalf("parseArgs default duration: %v", err)
	}
	if got.duration != defaultDuration {
		t.Fatalf("default duration = %v, want %v", got.duration, defaultDuration)
	}

	cases := [][]string{
		{},
		{"-config", "relative/agent.json"},
		{"-config", cfgPath, "-duration", "0s"},
		{"-config", cfgPath, "-duration", "-1s"},
		{"-config", cfgPath, "-duration", "3m"},
		{"-config", cfgPath, "extra"},
		{"-unknown"},
	}
	for _, args := range cases {
		if _, err := parseArgs(args); err == nil {
			t.Fatalf("parseArgs(%v) expected error", args)
		}
	}
}

func TestParseCandidates(t *testing.T) {
	// Single allowed-range sink candidate.
	got, err := parseCandidates(strings.NewReader("198.18.99.2:9999\n"))
	if err != nil {
		t.Fatalf("parseCandidates valid: %v", err)
	}
	if len(got) != 1 || got[0].GetAddrPort() != "198.18.99.2:9999" ||
		got[0].GetClass() != controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE {
		t.Fatalf("unexpected candidate: %v", got)
	}

	// All six forbidden-range candidates pass wire syntax parsing so the
	// controller receives and rejects them (AB-07, P2-03 section 9.2).
	forbiddenInput := strings.Join([]string{
		"# lab forbidden set",
		"",
		"127.0.0.1:9999",
		"224.0.0.1:9999",
		"169.254.1.1:9999",
		"192.0.2.1:9999",
		"[100::1]:9999",
		"[2001:db8::1]:9999",
	}, "\r\n") + "\r\n"
	got, err = parseCandidates(strings.NewReader(forbiddenInput))
	if err != nil {
		t.Fatalf("parseCandidates forbidden syntax: %v", err)
	}
	want := []string{
		"127.0.0.1:9999",
		"224.0.0.1:9999",
		"169.254.1.1:9999",
		"192.0.2.1:9999",
		"[100::1]:9999",
		"[2001:db8::1]:9999",
	}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d", len(got), len(want))
	}
	for i, w := range want {
		if got[i].GetAddrPort() != w {
			t.Fatalf("candidate[%d] = %q, want %q", i, got[i].GetAddrPort(), w)
		}
	}

	// Empty stdin publishes zero candidates.
	got, err = parseCandidates(strings.NewReader("  \n# comment\n"))
	if err != nil {
		t.Fatalf("parseCandidates empty: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected 0 candidates, got %d", len(got))
	}

	badInputs := []string{
		"not-an-address:9999\n",
		"198.18.99.2:0\n",
		"198.18.99.2:9999\n198.18.99.2:9999\n",
		"[fe80::1%eth0]:9999\n",
		strings.Repeat("198.18.99.2:9999\n", controlproto.MaxCandidatesPerPeer+1),
		"198.18.1.1:1\n198.18.1.2:1\n198.18.1.3:1\n198.18.1.4:1\n198.18.1.5:1\n198.18.1.6:1\n198.18.1.7:1\n198.18.1.8:1\n198.18.1.9:1\n",
		strings.Repeat("a", maxStdinBytes+1),
	}
	for _, in := range badInputs {
		if _, err := parseCandidates(strings.NewReader(in)); err == nil {
			t.Fatalf("parseCandidates(%q) expected error", in)
		}
	}
}

func TestRunWithPublisherPrintsCountOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pub := &fakePublisher{ready: true, accepted: 1}
		var out bytes.Buffer
		start := time.Now()

		err := runWithPublisher(
			context.Background(),
			strings.NewReader("198.18.99.2:9999\n"),
			&out,
			12*time.Second,
			pub,
		)
		if err != nil {
			t.Fatalf("runWithPublisher: %v", err)
		}
		if elapsed := time.Since(start); elapsed != 12*time.Second {
			t.Fatalf("elapsed = %v, want 12s", elapsed)
		}
		if pub.publishCall != 1 || len(pub.published) != 1 {
			t.Fatalf("publishCall=%d len=%d", pub.publishCall, len(pub.published))
		}
		if out.String() != "1\n" {
			t.Fatalf("stdout = %q, want %q", out.String(), "1\n")
		}
	})
}

func TestRunWithPublisherZeroAccepted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pub := &fakePublisher{ready: true, accepted: 0}
		var out bytes.Buffer

		err := runWithPublisher(
			context.Background(),
			strings.NewReader("127.0.0.1:9999\n224.0.0.1:9999\n"),
			&out,
			8*time.Second,
			pub,
		)
		if err != nil {
			t.Fatalf("runWithPublisher: %v", err)
		}
		if out.String() != "0\n" {
			t.Fatalf("stdout = %q, want %q", out.String(), "0\n")
		}
	})
}

func TestRunWithPublisherErrorsAreRedacted(t *testing.T) {
	secret := "198.18.99.2:9999 node=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa key=zhpa_secret"
	cases := []struct {
		name string
		pub  *fakePublisher
	}{
		{name: "not ready", pub: &fakePublisher{ready: false}},
		{name: "publish failed", pub: &fakePublisher{ready: true, publishErr: errors.New(secret)}},
		{name: "accepted exceeds sent", pub: &fakePublisher{ready: true, accepted: 2}},
		{name: "negative accepted", pub: &fakePublisher{ready: true, accepted: -1}},
		{name: "early disconnect", pub: &fakePublisher{ready: true, accepted: 1, waitErr: errors.New(secret)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := runWithPublisher(context.Background(), strings.NewReader("198.18.99.2:9999\n"), &out, time.Second, tc.pub)
			if err == nil {
				t.Fatal("expected error")
			}
			// AB-21: no address, ID, key, or raw dependency text in errors.
			if strings.Contains(err.Error(), "198.18") || strings.Contains(err.Error(), "zhpa_") || strings.Contains(err.Error(), "aaaa") {
				t.Fatalf("error leaked sensitive data: %q", err.Error())
			}
		})
	}
}

func TestRunWithPublisherCancelStopsWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		pub := &fakePublisher{ready: true, accepted: 1}
		var out bytes.Buffer
		done := make(chan error, 1)
		go func() {
			done <- runWithPublisher(ctx, strings.NewReader("198.18.99.2:9999\n"), &out, time.Minute, pub)
		}()
		synctest.Wait()
		if out.String() != "1\n" {
			t.Fatalf("stdout before cancel = %q, want %q", out.String(), "1\n")
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("runWithPublisher after cancel: %v", err)
		}
	})
}

func TestWaitReportsEarlyStreamEndWithoutRawError(t *testing.T) {
	stream := &streamResult{done: make(chan struct{}), err: errors.New("dial 192.0.2.1:443")}
	close(stream.done)
	pub := &controlPublisher{stream: stream}
	err := pub.Wait(context.Background(), time.Minute)
	var ended *streamEndedError
	if !errors.As(err, &ended) || ended.category != "other" {
		t.Fatalf("Wait error = %v, want a stream end with category other", err)
	}
}
