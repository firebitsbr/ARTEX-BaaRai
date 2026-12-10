package pqcscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, root, name, content string) string {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func hasFinding(sum Summary, id, file string) bool {
	for _, f := range sum.Findings {
		if f.ID == id && (file == "" || f.File == file) {
			return true
		}
	}
	return false
}

func TestScanFindsClassicalCryptoAndSkipsSecrets(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "main.go", `package main
import (
  "crypto/rsa"
  "crypto/ecdh"
  "crypto/md5"
)
func main() {
  rsa.GenerateKey(nil, 2048)
  _ = ecdh.X25519()
  sum := md5.Sum([]byte("token"))
  _ = sum
}
`)
	writeFile(t, root, "deploy/nginx.conf", "ssl_ecdh_curve X25519;\n")
	writeFile(t, root, "package.json", `{"dependencies":{"jsonwebtoken":"9.0.0"}}`)
	secret := "SUPERSECRETVALUE12345678901234567890"
	writeFile(t, root, ".env", "API_KEY="+secret+"\n")
	outside := filepath.Join(t.TempDir(), "outside.go")
	if err := os.WriteFile(outside, []byte("package x\nimport \"crypto/rsa\"\nvar _ = rsa.GenerateKey\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(outside, filepath.Join(root, "linked.go"))

	sum, err := Scan(root, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"rsa-signature", "key-agreement", "tls-groups-pinned", "dependency", "md5-hash"} {
		if !hasFinding(sum, id, "") {
			t.Errorf("missing finding %q; got %+v", id, sum.Findings)
		}
	}
	if sum.SkippedSecretFiles < 1 {
		t.Error("expected the .env file to be skipped")
	}
	if sum.SkippedSymlinks < 1 {
		t.Error("expected the symlink to be skipped")
	}
	for _, f := range sum.Findings {
		if strings.Contains(f.Match, secret) || f.File == ".env" {
			t.Fatalf("secret leaked into finding: %+v", f)
		}
	}
}

func TestScanSuppressesWhenPostQuantumPresent(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "a.go", `package a
import "crypto/rsa"
import "crypto/mlkem"
var _ = rsa.GenerateKey
var _ = mlkem.GenerateKey768
`)
	sum, err := Scan(root, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if hasFinding(sum, "rsa-signature", "a.go") {
		t.Error("classical rule should be suppressed in a file that already uses a PQ primitive")
	}
	if !hasFinding(sum, "pq-present", "a.go") {
		t.Error("expected the PQ-present note")
	}
}

func TestScanEscalatesHashInSecurityContext(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "auth.py", "digest = hashlib.md5(password).digest()\n")
	sum, err := Scan(root, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range sum.Findings {
		if f.ID == "md5-hash" {
			if f.Severity != "critical" {
				t.Fatalf("md5 in a password context should escalate, got %q", f.Severity)
			}
			return
		}
	}
	t.Fatal("missing md5 finding")
}

func TestScanLimitsAndMalformedGo(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "broken.go", "package broken\nfunc ( {\n")
	sum, err := Scan(root, DefaultOptions())
	if err != nil {
		t.Fatalf("malformed Go must fall back to text, got %v", err)
	}
	if sum.FilesScanned != 1 {
		t.Fatalf("files scanned = %d", sum.FilesScanned)
	}
	o := DefaultOptions()
	o.MaxFindings = 1
	o.IncludeDocs = true
	for i := 0; i < 10; i++ {
		writeFile(t, root, "f"+string(rune('a'+i))+".go", "package f\nimport \"crypto/rsa\"\nvar _ = rsa.GenerateKey\n")
	}
	sum, err = Scan(root, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Findings) != 1 || !sum.Truncated {
		t.Fatalf("limit not respected: findings=%d truncated=%v", len(sum.Findings), sum.Truncated)
	}
}

func TestRenderMatchRedacts(t *testing.T) {
	r := rule{id: "x", redact: true}
	if got := renderMatch(r, "BEGIN RSA PRIVATE KEY", "line", DefaultOptions()); got != "[redacted key block]" {
		t.Fatalf("key block not redacted: %q", got)
	}
	r = rule{id: "x"}
	o := DefaultOptions()
	o.LineExcerpts = true
	got := renderMatch(r, "token", "api_key = abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123", o)
	if strings.Contains(got, "abcdefghijklmnopqrstuvwxyz") || !strings.Contains(got, "[redacted]") {
		t.Fatalf("long token not redacted: %q", got)
	}
}
