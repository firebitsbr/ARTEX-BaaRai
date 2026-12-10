package pqcscan

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Finding is one location to review. Match contains only the matched term
// (redacted by default), never the surrounding source line.
type Finding struct {
	ID              string `json:"id"`
	Title           string `json:"title"`
	Severity        string `json:"severity"`
	Category        string `json:"category"`
	Advice          string `json:"advice"`
	File            string `json:"file"`
	Line            int    `json:"line"`
	Match           string `json:"match"`
	Source          string `json:"source"`
	EvidenceLevel   string `json:"evidence_level"`
	DependencyGroup string `json:"dependency_group,omitempty"`
}

// Options bounds a scan. Defaults favour safety: secrets are never opened and
// only matched terms are emitted.
type Options struct {
	IncludeTests    bool   `json:"include_tests"`
	IncludeVendored bool   `json:"include_vendored"`
	IncludeDocs     bool   `json:"include_docs"`
	LineExcerpts    bool   `json:"line_excerpts"`
	MaxFileBytes    int    `json:"max_file_bytes"`
	MaxFindings     int    `json:"max_findings"`
	MaxPerFile      int    `json:"max_per_file"`
	MinSeverity     string `json:"min_severity"`
}

func DefaultOptions() Options {
	return Options{MaxFileBytes: 1_500_000, MaxFindings: 500, MaxPerFile: 40, MinSeverity: "info"}
}

type Summary struct {
	Root               string         `json:"root"`
	Findings           []Finding      `json:"findings"`
	Counts             map[string]int `json:"counts"`
	FilesScanned       int            `json:"files_scanned"`
	SkippedSecretFiles int            `json:"skipped_secret_files"`
	SkippedSymlinks    int            `json:"skipped_symlinks"`
	SkippedLarge       int            `json:"skipped_large"`
	SkippedUnreadable  int            `json:"skipped_unreadable"`
	Truncated          bool           `json:"truncated"`
}

var (
	secretFileRE = regexp.MustCompile(`(?i)(\.env(\.[^/]*)?$|(^|/)\.npmrc$|(^|/)\.netrc$|(^|/)\.pypirc$|credentials\.json$|secrets?\.(ya?ml|json|env|toml)$|[^/]*\.tf(state|vars)(\.json)?$|(^|/)\.htpasswd$)`)
	keyFileRE    = regexp.MustCompile(`(?i)(\.(pem|key|p12|pfx|jks|keystore)$|(^|/)id_(rsa|dsa|ecdsa|ed25519)$)`)
	longTokenRE  = regexp.MustCompile(`[A-Za-z0-9+/_=-]{40,}`)
)

var ignoredDirs = map[string]bool{
	".git": true, ".svn": true, ".hg": true, "node_modules": true,
	"vendor": true, "third_party": true, "third-party": true, "thirdparty": true,
	"dist": true, "build": true, "out": true, "target": true,
	".venv": true, "venv": true, "__pycache__": true, ".next": true,
	".turbo": true, "coverage": true, ".terraform": true, "keys": true,
}

var testDirs = map[string]bool{"test": true, "tests": true, "__tests__": true, "spec": true, "specs": true, "testdata": true}

var codeExt = map[string]bool{
	".go": true, ".js": true, ".jsx": true, ".ts": true, ".tsx": true,
	".py": true, ".java": true, ".php": true, ".rb": true, ".rs": true,
	".cs": true, ".c": true, ".h": true, ".cpp": true, ".kt": true,
}
var configExt = map[string]bool{
	".conf": true, ".cfg": true, ".ini": true, ".yaml": true, ".yml": true,
	".toml": true, ".properties": true, ".sh": true, ".bash": true, ".xml": true,
}
var docExt = map[string]bool{".md": true, ".mdx": true, ".rst": true, ".txt": true}

var manifestNames = map[string]string{
	"package.json": "npm", "package-lock.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm", "bun.lock": "npm",
	"requirements.txt": "pypi", "requirements-dev.txt": "pypi", "pyproject.toml": "pypi", "poetry.lock": "pypi",
	"go.mod": "go", "go.sum": "go",
	"cargo.toml": "cargo", "cargo.lock": "cargo",
	"pom.xml": "maven", "build.gradle": "maven", "build.gradle.kts": "maven",
	"gemfile": "rubygems", "composer.json": "composer",
}

func classify(name string) (kind, ecosystem string) {
	base := strings.ToLower(filepath.Base(name))
	if eco, ok := manifestNames[base]; ok {
		return "manifest", eco
	}
	if strings.HasPrefix(base, "dockerfile") {
		return "config", ""
	}
	if strings.HasSuffix(base, ".csproj") || strings.HasSuffix(base, ".fsproj") || base == "packages.config" {
		return "manifest", "dotnet"
	}
	ext := strings.ToLower(filepath.Ext(name))
	switch {
	case codeExt[ext]:
		return "code", ""
	case configExt[ext]:
		return "config", ""
	case docExt[ext]:
		return "doc", ""
	case keyFileRE.MatchString(name):
		return "keyfile", ""
	default:
		return "", ""
	}
}

// Scan walks root and returns candidate locations. It never follows symlinks,
// never opens files that look like secrets or keys, and stops at the configured
// limits. The scan itself is read-only.
func Scan(root string, opts Options) (Summary, error) {
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = 1_500_000
	}
	if opts.MaxFindings <= 0 {
		opts.MaxFindings = 500
	}
	if opts.MaxPerFile <= 0 {
		opts.MaxPerFile = 40
	}
	if opts.MinSeverity == "" {
		opts.MinSeverity = "info"
	}
	minRank, ok := severityRank[strings.ToLower(opts.MinSeverity)]
	if !ok {
		return Summary{}, fmt.Errorf("unknown severity %q", opts.MinSeverity)
	}
	cleanRoot, err := filepath.Abs(root)
	if err != nil {
		return Summary{}, err
	}
	info, err := os.Stat(cleanRoot)
	if err != nil || !info.IsDir() {
		return Summary{}, fmt.Errorf("scan root is not a directory: %s", root)
	}
	sum := Summary{Root: cleanRoot, Findings: []Finding{}, Counts: map[string]int{}}
	seen := map[string]bool{}
	perFile := map[string]int{}

	err = filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			sum.SkippedUnreadable++
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			sum.SkippedSymlinks++
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(cleanRoot, path)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if path == cleanRoot {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if ignoredDirs[name] || (!opts.IncludeVendored && (name == "deps" || name == "external" || name == "Godeps")) {
				return filepath.SkipDir
			}
			if !opts.IncludeTests && testDirs[strings.ToLower(name)] {
				return filepath.SkipDir
			}
			return nil
		}
		if secretFileRE.MatchString(rel) || keyFileRE.MatchString(rel) {
			sum.SkippedSecretFiles++
			return nil
		}
		kind, ecosystem := classify(path)
		if kind == "" {
			return nil
		}
		if kind == "doc" && !opts.IncludeDocs {
			return nil
		}
		if kind == "config" && strings.HasPrefix(strings.ToLower(filepath.Base(path)), "dockerfile") {
			// Dockerfiles are regular config files.
		}
		fi, ferr := d.Info()
		if ferr != nil || fi.Size() > int64(opts.MaxFileBytes) {
			sum.SkippedLarge++
			return nil
		}
		src, rerr := os.ReadFile(path)
		if rerr != nil {
			sum.SkippedUnreadable++
			return nil
		}
		sum.FilesScanned++
		fileText := string(src)

		var sigs []signal
		if kind == "code" && strings.HasSuffix(strings.ToLower(path), ".go") {
			parsed, perr := goSignals(src, rel)
			if perr == nil {
				sigs = parsed
			} else {
				sigs = textSignals(src)
			}
		} else {
			sigs = textSignals(src)
		}

		for _, r := range rules {
			if !r.applies[kind] {
				continue
			}
			if r.suppress != nil && r.suppress.MatchString(fileText) {
				continue
			}
			for _, s := range sigs {
				if perFile[rel] >= opts.MaxPerFile || len(sum.Findings) >= opts.MaxFindings {
					sum.Truncated = true
					return nil
				}
				matched := r.re.FindString(s.text)
				if matched == "" {
					continue
				}
				if r.require != nil && !r.require.MatchString(s.text) && !r.require.MatchString(fileText) {
					continue
				}
				sev := r.severity
				if r.escalate != nil && r.escalate.MatchString(s.text) && r.escalateTo != "" {
					sev = r.escalateTo
				}
				if severityRank[sev] < minRank {
					continue
				}
				term := renderMatch(r, matched, s.text, opts)
				key := r.id + "\x00" + rel + "\x00" + fmt.Sprint(s.line) + "\x00" + term
				if seen[key] {
					continue
				}
				seen[key] = true
				perFile[rel]++
				sum.Counts[sev]++
				sum.Findings = append(sum.Findings, Finding{
					ID: r.id, Title: r.title, Severity: sev, Category: r.category,
					Advice: r.advice, File: rel, Line: s.line, Match: term,
					Source: kind, EvidenceLevel: "code",
				})
			}
		}
		if kind == "manifest" {
			for name, advice := range libraryAdvisories[ecosystem] {
				if !strings.Contains(strings.ToLower(fileText), strings.ToLower(name)) {
					continue
				}
				if perFile[rel] >= opts.MaxPerFile || len(sum.Findings) >= opts.MaxFindings {
					sum.Truncated = true
					return nil
				}
				key := "dependency" + "\x00" + rel + "\x00" + "\x00" + name
				if seen[key] {
					continue
				}
				seen[key] = true
				perFile[rel]++
				sum.Counts["medium"]++
				sum.Findings = append(sum.Findings, Finding{
					ID: "dependency", Title: "Cryptography-relevant dependency", Severity: "medium",
					Category: "dependency", Advice: advice, File: rel, Match: name,
					Source: "manifest", EvidenceLevel: "declared", DependencyGroup: ecosystem,
				})
			}
		}
		return nil
	})
	if err != nil {
		return Summary{}, err
	}
	sort.SliceStable(sum.Findings, func(i, j int) bool {
		a, b := sum.Findings[i], sum.Findings[j]
		if a.Severity != b.Severity {
			return severityRank[a.Severity] > severityRank[b.Severity]
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.ID < b.ID
	})
	return sum, nil
}

// renderMatch keeps only the matched term by default. Long opaque values are
// replaced so a credential cannot leak through an excerpt.
func renderMatch(r rule, matched, line string, opts Options) string {
	if r.redact {
		return "[redacted key block]"
	}
	text := matched
	if opts.LineExcerpts {
		text = strings.TrimSpace(line)
		if len(text) > 200 {
			text = text[:200] + "…"
		}
	}
	text = longTokenRE.ReplaceAllString(text, "[redacted]")
	if len(text) > 120 {
		text = text[:120] + "…"
	}
	return text
}
