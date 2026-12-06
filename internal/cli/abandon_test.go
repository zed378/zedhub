package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestAB21_AbandonFlagAndPayload(t *testing.T) {
	key := "zhpa_" + strings.Repeat("A", 43)
	for _, flag := range []string{"--abandon-pending", "--abandon-pending=true", "--abandon-pending=false"} {
		t.Run(flag, func(t *testing.T) {
			var out, errout bytes.Buffer
			called := false
			var borrowed *UpPayload
			r := Runner{Stdin: strings.NewReader(key + "\n"), Stdout: &out, Stderr: &errout, Caller: callFunc(func(_ context.Context, _ string, method string, p any) (json.RawMessage, error) {
				called = true
				borrowed = p.(*UpPayload)
				b, err := json.Marshal(p)
				if err != nil {
					t.Fatal("marshal failed")
				}
				var wire map[string]any
				if err = json.Unmarshal(b, &wire); err != nil {
					t.Fatal(err)
				}
				want := flag != "--abandon-pending=false"
				if method != "up" || (wire["abandon_pending"] == true) != want || wire["preauth_key"] != key {
					t.Fatal("wrong up wire payload")
				}
				if wire["controller_url"] != "https://controller.example" || wire["network"] != "11111111-2222-4333-8444-555555555555" {
					t.Fatal("abandon flag lost controller or network binding")
				}
				clear(b)
				return json.RawMessage(`{"state":"connected"}`), nil
			})}
			if code := r.Run(context.Background(), []string{"up", flag, "--preauth-key-stdin", "--controller", "controller.example", "--network", "11111111-2222-4333-8444-555555555555"}); code != 0 || !called {
				t.Fatalf("up code=%d stderr=%s", code, errout.String())
			}
			for _, b := range borrowed.PreauthKey {
				if b != 0 {
					t.Fatal("credential not wiped")
				}
			}
			if strings.Contains(out.String()+errout.String(), key) {
				t.Fatal("credential echoed")
			}
		})
	}
}

func TestAB21_AbandonInvalidFlagsDoNotCallDaemon(t *testing.T) {
	for _, args := range [][]string{{"up", "--abandon-pending"}, {"up", "--abandon-pending=SYNTHETIC_SECRET_bad"}, {"status", "--abandon-pending"}, {"down", "--abandon-pending"}, {"ping", "peer", "--abandon-pending"}} {
		var out bytes.Buffer
		r := Runner{Stderr: &out, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			t.Fatal("invalid command reached daemon")
			return nil, nil
		})}
		if code := r.Run(context.Background(), args); code != 2 {
			t.Fatalf("code=%d want=2", code)
		}
		if strings.Contains(out.String(), "SYNTHETIC_SECRET_bad") {
			t.Fatal("invalid value echoed")
		}
	}
}
