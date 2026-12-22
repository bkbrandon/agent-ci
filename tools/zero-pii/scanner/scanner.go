package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ViolationKind categorizes a detected Zero-PII policy violation.
type ViolationKind string

const (
	ViolationDisallowedEmail      ViolationKind = "disallowed_email"
	ViolationWorkspaceResourceURL ViolationKind = "workspace_resource_url"
	ViolationHardcodedDriveID     ViolationKind = "hardcoded_drive_id"
	ViolationBlockedPersonalToken ViolationKind = "blocked_personal_token"
	ViolationForbiddenPattern     ViolationKind = "forbidden_pattern"
)

// Violation describes a single PII / data-governance policy failure in a repository file.
type Violation struct {
	Path   string        `json:"path"`
	Line   int           `json:"line"`
	Kind   ViolationKind `json:"kind"`
	Detail string        `json:"detail"`
}

func (v Violation) String() string {
	if v.Line > 0 {
		return fmt.Sprintf("%s:%d: [%s] %s", v.Path, v.Line, v.Kind, v.Detail)
	}
	return fmt.Sprintf("%s: [%s] %s", v.Path, v.Kind, v.Detail)
}

var (
	emailCandidateRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	workspaceURLRe   = regexp.MustCompile(`(?i)\b(?:drive\.google\.com/(?:drive/(?:u/\d+/)?folders|file/d|open\?id=)|docs\.google\.com/(?:document|spreadsheets|presentation|forms)/d/|sheets\.google\.com/)[^\s"'` + "`" + `<>)]*`)
	driveIDAssignRe  = regexp.MustCompile(`\bDRIVE_[A-Z0-9_]*_ID\s*[:=]\s*["']?([A-Za-z0-9_-]{20,})["']?`)
	wordTokenRe      = regexp.MustCompile(`[A-Za-z0-9]+`)
)

// Scanner enforces Zero-PII hygiene rules across repository source files.
type Scanner struct {
	cfg            Config
	allowedDomains map[string]struct{}
	allowedExact   map[string]struct{}
	skipPaths      map[string]struct{}
	skipExts       map[string]struct{}
	blockedDigests map[[32]byte]string
}

// NewScanner constructs a Scanner from Config and validates any configured SHA-256 digests.
func NewScanner(cfg Config) (*Scanner, error) {
	if cfg.TokenHashSalt == "" {
		cfg.TokenHashSalt = DefaultTokenHashSalt
	}
	if cfg.CheckWorkspaceURLs == nil {
		cfg.CheckWorkspaceURLs = boolPtr(true)
	}
	if cfg.CheckDriveIDs == nil {
		cfg.CheckDriveIDs = boolPtr(true)
	}

	digests, err := decodeDigestMap(cfg.BlockedTokenDigests)
	if err != nil {
		return nil, err
	}

	allowedDomains := make(map[string]struct{}, len(cfg.AllowedEmailDomains))
	for _, d := range cfg.AllowedEmailDomains {
		clean := strings.ToLower(strings.TrimSpace(d))
		if clean != "" {
			allowedDomains[clean] = struct{}{}
		}
	}

	allowedExact := make(map[string]struct{}, len(cfg.AllowedExactEmails))
	for _, e := range cfg.AllowedExactEmails {
		clean := strings.ToLower(strings.TrimSpace(e))
		if clean != "" {
			allowedExact[clean] = struct{}{}
		}
	}

	skipPaths := make(map[string]struct{}, len(cfg.SkipPaths))
	for _, p := range cfg.SkipPaths {
		clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "./")
		if clean != "" {
			skipPaths[clean] = struct{}{}
		}
	}

	skipExts := make(map[string]struct{}, len(cfg.SkipExtensions))
	for _, ext := range cfg.SkipExtensions {
		clean := strings.ToLower(strings.TrimSpace(ext))
		if clean != "" {
			if !strings.HasPrefix(clean, ".") {
				clean = "." + clean
			}
			skipExts[clean] = struct{}{}
		}
	}

	return &Scanner{
		cfg:            cfg,
		allowedDomains: allowedDomains,
		allowedExact:   allowedExact,
		skipPaths:      skipPaths,
		skipExts:       skipExts,
		blockedDigests: digests,
	}, nil
}

// IsAllowedEmail returns true only when raw matches an allowed exact email, allowed domain,
// RFC 2606 example subdomain, or GCP service account template.
func (s *Scanner) IsAllowedEmail(raw string) bool {
	email := strings.ToLower(strings.TrimSpace(raw))
	if _, ok := s.allowedExact[email]; ok {
		return true
	}
	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at == len(email)-1 {
		return false
	}
	domain := email[at+1:]
	if _, ok := s.allowedDomains[domain]; ok {
		return true
	}
	for allowed := range s.allowedDomains {
		if (allowed == "example.com" || allowed == "example.org" || allowed == "example.net") &&
			strings.HasSuffix(domain, "."+allowed) {
			return true
		}
	}
	if strings.HasSuffix(domain, ".iam.gserviceaccount.com") && len(domain) > len(".iam.gserviceaccount.com") {
		return true
	}
	return false
}

func maskEmail(email string) string {
	at := strings.LastIndexByte(email, '@')
	if at <= 0 {
		return "<redacted>"
	}
	local := email[:at]
	domain := email[at:]
	if len(local) <= 2 {
		return "***" + domain
	}
	return local[:1] + "***" + local[len(local)-1:] + domain
}

func (s *Scanner) isZeroEmailPath(normPath string) bool {
	for _, pat := range s.cfg.ZeroEmailPaths {
		if matchPathPattern(normPath, pat) {
			return true
		}
	}
	return false
}

func (s *Scanner) isSkippedFile(normPath string) bool {
	if _, ok := s.skipPaths[normPath]; ok {
		return true
	}
	base := filepath.Base(normPath)
	if _, ok := s.skipPaths[base]; ok {
		return true
	}
	for pat := range s.skipPaths {
		if matchPathPattern(normPath, pat) {
			return true
		}
	}
	ext := strings.ToLower(filepath.Ext(normPath))
	_, skipExt := s.skipExts[ext]
	return skipExt
}

// ScanContent scans a single file's contents using the Scanner's configured rules.
func (s *Scanner) ScanContent(relPath string, content []byte) []Violation {
	normPath := strings.TrimPrefix(filepath.ToSlash(relPath), "./")
	if s.isSkippedFile(normPath) || looksBinary(content) {
		return nil
	}

	zeroEmailPath := s.isZeroEmailPath(normPath)
	checkURLs := s.cfg.CheckWorkspaceURLs == nil || *s.cfg.CheckWorkspaceURLs
	checkDriveIDs := s.cfg.CheckDriveIDs == nil || *s.cfg.CheckDriveIDs

	var violations []Violation
	lineNum := 0
	for rest := content; len(rest) > 0; {
		var rawLine []byte
		if idx := bytes.IndexByte(rest, '\n'); idx >= 0 {
			rawLine = rest[:idx]
			rest = rest[idx+1:]
		} else {
			rawLine = rest
			rest = nil
		}
		if len(rawLine) > 0 && rawLine[len(rawLine)-1] == '\r' {
			rawLine = rawLine[:len(rawLine)-1]
		}
		lineNum++
		line := string(rawLine)

		// 1. Check email addresses against allowlist (and zero-email paths).
		for _, loc := range emailCandidateRe.FindAllStringIndex(line, -1) {
			if loc[0] > 0 && line[loc[0]-1] == '/' {
				continue
			}
			candidate := line[loc[0]:loc[1]]
			if zeroEmailPath {
				violations = append(violations, Violation{
					Path:   normPath,
					Line:   lineNum,
					Kind:   ViolationDisallowedEmail,
					Detail: fmt.Sprintf("%s forbids all email literals (found %q)", normPath, maskEmail(candidate)),
				})
				continue
			}
			if !s.IsAllowedEmail(candidate) {
				violations = append(violations, Violation{
					Path:   normPath,
					Line:   lineNum,
					Kind:   ViolationDisallowedEmail,
					Detail: fmt.Sprintf("email %q is outside configured allowlist", maskEmail(candidate)),
				})
			}
		}

		// 2. Check hardcoded Google Workspace resource URLs.
		if checkURLs {
			if match := workspaceURLRe.FindString(line); match != "" {
				violations = append(violations, Violation{
					Path:   normPath,
					Line:   lineNum,
					Kind:   ViolationWorkspaceResourceURL,
					Detail: "hardcoded Google Drive/Docs/Sheets resource URL is prohibited in tracked files",
				})
			}
		}

		// 3. Check hardcoded Google Drive folder/file IDs in DRIVE_*_ID assignments.
		if checkDriveIDs {
			for _, sub := range driveIDAssignRe.FindAllStringSubmatch(line, -1) {
				val := sub[1]
				lowerVal := strings.ToLower(val)
				if strings.HasPrefix(lowerVal, "drive_") ||
					strings.HasPrefix(lowerVal, "test_") ||
					strings.HasPrefix(lowerVal, "fake_") ||
					strings.HasPrefix(lowerVal, "mock_") ||
					strings.HasPrefix(lowerVal, "example_") {
					continue
				}
				violations = append(violations, Violation{
					Path:   normPath,
					Line:   lineNum,
					Kind:   ViolationHardcodedDriveID,
					Detail: "hardcoded Google Drive resource ID in DRIVE_*_ID assignment",
				})
			}
		}

		// 4. Check word tokens against salted SHA-256 forbidden personal token digests.
		if len(s.blockedDigests) > 0 {
			for _, word := range wordTokenRe.FindAllString(line, -1) {
				if len(word) < 4 {
					continue
				}
				digest := HashTokenWithSalt(s.cfg.TokenHashSalt, word)
				if label, blocked := s.blockedDigests[digest]; blocked {
					violations = append(violations, Violation{
						Path:   normPath,
						Line:   lineNum,
						Kind:   ViolationBlockedPersonalToken,
						Detail: fmt.Sprintf("detected forbidden %s token", label),
					})
				}
			}
		}

		// 5. Evaluate repo-configured forbidden substring patterns.
		for _, fp := range s.cfg.ForbiddenPatterns {
			if fp.Substring == "" {
				continue
			}
			if fp.PathPrefix != "" && !strings.HasPrefix(normPath, fp.PathPrefix) {
				continue
			}
			if fp.PathSuffix != "" && !strings.HasSuffix(normPath, fp.PathSuffix) {
				continue
			}
			matched := false
			if fp.CaseInsensitive {
				matched = strings.Contains(strings.ToLower(line), strings.ToLower(fp.Substring))
			} else {
				matched = strings.Contains(line, fp.Substring)
			}
			if matched {
				kind := ViolationKind(fp.Kind)
				if kind == "" {
					kind = ViolationForbiddenPattern
				}
				detail := fp.Detail
				if detail == "" {
					detail = fmt.Sprintf("matched forbidden pattern %q", fp.Substring)
				}
				violations = append(violations, Violation{
					Path:   normPath,
					Line:   lineNum,
					Kind:   kind,
					Detail: detail,
				})
			}
		}
	}

	return violations
}

// ScanRepository walks repository files under repoRoot using git ls-files (with a filesystem
// fallback when git metadata is absent) and returns all detected violations.
func (s *Scanner) ScanRepository(repoRoot string) ([]Violation, error) {
	allFiles, err := listRepoFiles(repoRoot)
	if err != nil {
		return nil, err
	}

	var violations []Violation
	for _, relPath := range allFiles {
		if s.isSkippedFile(relPath) {
			continue
		}
		absPath := filepath.Join(repoRoot, filepath.FromSlash(relPath))
		info, statErr := os.Lstat(absPath)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				continue
			}
			return nil, statErr
		}
		if !info.Mode().IsRegular() {
			continue
		}
		data, readErr := os.ReadFile(absPath)
		if readErr != nil {
			return nil, readErr
		}
		violations = append(violations, s.ScanContent(relPath, data)...)
	}

	return violations, nil
}

func listRepoFiles(repoRoot string) ([]string, error) {
	if _, statErr := os.Stat(filepath.Join(repoRoot, ".git")); statErr == nil {
		if _, lookErr := exec.LookPath("git"); lookErr == nil {
			cachedOut, cErr := exec.Command("git", "-C", repoRoot, "ls-files", "-z", "--cached").Output()
			othersOut, oErr := exec.Command("git", "-C", repoRoot, "ls-files", "-z", "--others", "--exclude-standard").Output()
			if cErr == nil && oErr == nil {
				seen := make(map[string]struct{})
				for _, p := range splitNullStrings(cachedOut) {
					seen[filepath.ToSlash(p)] = struct{}{}
				}
				for _, p := range splitNullStrings(othersOut) {
					seen[filepath.ToSlash(p)] = struct{}{}
				}
				all := make([]string, 0, len(seen))
				for p := range seen {
					all = append(all, p)
				}
				sort.Strings(all)
				return all, nil
			}
		}
	}

	var walked []string
	walkErr := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, rErr := filepath.Rel(repoRoot, path)
		if rErr != nil {
			return rErr
		}
		if rel == "." {
			return nil
		}
		norm := filepath.ToSlash(rel)
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", ".venv", "venv", "dist", "dev-dist":
				return filepath.SkipDir
			}
			return nil
		}
		if norm == ".firebaserc" || norm == "firebase/.firebaserc" {
			return nil
		}
		base := filepath.Base(norm)
		if (base == ".env" || strings.HasPrefix(base, ".env.")) && base != ".env.example" {
			return nil
		}
		walked = append(walked, norm)
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	sort.Strings(walked)
	return walked, nil
}

func splitNullStrings(raw []byte) []string {
	parts := bytes.Split(raw, []byte{0})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) > 0 {
			out = append(out, string(p))
		}
	}
	return out
}

func looksBinary(content []byte) bool {
	sample := content
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	return bytes.IndexByte(sample, 0) >= 0
}
