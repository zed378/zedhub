package sqlite_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// AB-21: domain classification must not bypass the repository's diagnostic boundary.
func TestAB21_EnrollmentAllocatorErrorExcludesCanary(t *testing.T) {
	ctx := context.Background()
	s, netID, now := openNodeNameTestStore(t)
	token := createNodeNameTestCredential(t, s, netID, now)
	params := makeNodeNameEnrollmentParams(t, netID, token, "safe-error", 1, now+1)
	const canary = "SYNTHETIC_SECRET_allocator_diagnostic"
	for _, cause := range []error{store.ErrPoolExhausted, store.ErrInvalidInput, store.ErrStorage, context.Canceled, context.DeadlineExceeded} {
		params.AllocateIPs = func(string, string, [][4]byte, [][16]byte) ([4]byte, [16]byte, error) {
			return [4]byte{}, [16]byte{}, fmt.Errorf("%w: %s", cause, canary)
		}
		result, err := s.EnrollNode(ctx, params)
		if result != nil || !errors.Is(err, cause) {
			t.Fatal("allocator failure must preserve category and return no result")
		}
		for _, output := range []string{err.Error(), fmt.Sprintf("%v", err), fmt.Sprintf("%+v", err)} {
			if strings.Contains(output, canary) {
				t.Error("repository error disclosed synthetic secret")
			}
		}
	}
	params.AllocateIPs = nil
	ip4, ip6 := [4]byte{100, 64, 20, 1}, [16]byte{0xfd, 0x12, 15: 1}
	params.StaticIPv4, params.StaticIPv6 = &ip4, &ip6
	if _, err := s.EnrollNode(ctx, params); err != nil {
		t.Fatal("failed allocation must leave credential usable")
	}
}
