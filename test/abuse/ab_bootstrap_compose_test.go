package abuse

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
)

func TestAB21_BootstrapRejectsMissingConfigWithoutDiagnosticLeak(t *testing.T) {
	var stderr bytes.Buffer
	err := bootstrap.Run(context.Background(), bootstrap.Options{ConfigPath: "SYNTHETIC_SECRET_MISSING_CONFIG", Stderr: &stderr})
	if err == nil {
		t.Fatal("missing configuration accepted")
	}
	if strings.Contains(err.Error()+stderr.String(), "SYNTHETIC_SECRET") {
		t.Fatal("configuration input leaked")
	}
}
