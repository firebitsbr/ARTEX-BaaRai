package qai

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/qai/pqcscan"
)

// ResolveInventoryPath keeps an inventory request inside the server's working
// tree. Absolute paths are accepted only when they resolve below that tree;
// symlink escapes are handled by the scanner itself, which never follows them.
func ResolveInventoryPath(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = "."
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	p := raw
	if !filepath.IsAbs(p) {
		p = filepath.Join(cwd, p)
	}
	p = filepath.Clean(p)
	rel, err := filepath.Rel(cwd, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("inventory path must stay inside the workspace")
	}
	return p, nil
}

// RunInventory validates the requested path and runs a read-only scan.
func RunInventory(raw string, opts pqcscan.Options) (pqcscan.Summary, error) {
	p, err := ResolveInventoryPath(raw)
	if err != nil {
		return pqcscan.Summary{}, err
	}
	return pqcscan.Scan(p, opts)
}
