package qai

import (
	"context"
	"strings"
	"testing"
)

// The install allowlist must stay exact-pinned: a floating spec would make
// installs non-reproducible and could silently pull a compromised future
// release into the operator venv.
func TestSDKCatalogPackagesExactPinned(t *testing.T) {
	for _, spec := range SDKCatalog() {
		if spec.BuiltIn {
			continue
		}
		if len(spec.Packages) == 0 {
			t.Errorf("sdk %q: no packages", spec.ID)
			continue
		}
		for _, p := range spec.Packages {
			name, version, ok := strings.Cut(p, "==")
			if !ok || name == "" || version == "" {
				t.Errorf("sdk %q: package %q is not an exact == pin", spec.ID, p)
			}
			if strings.ContainsAny(p, " \t;&|$><`\"'") {
				t.Errorf("sdk %q: package %q contains shell metacharacters", spec.ID, p)
			}
		}
		if !strings.Contains(spec.InstallCmd, spec.Packages[0]) {
			t.Errorf("sdk %q: InstallCmd %q does not show the pinned spec %q", spec.ID, spec.InstallCmd, spec.Packages[0])
		}
	}
}

func TestInstallSDKUnknownID(t *testing.T) {
	if _, err := InstallSDK(context.Background(), "no-such-sdk"); err == nil {
		t.Fatal("expected error for unknown SDK id")
	}
}

func TestCappedBufferKeepsTail(t *testing.T) {
	b := &cappedBuffer{limit: 8}
	_, _ = b.Write([]byte("0123456789"))
	_, _ = b.Write([]byte("ab"))
	if got := string(b.buf); got != "456789ab" {
		t.Fatalf("cappedBuffer = %q, want tail %q", got, "456789ab")
	}
}
