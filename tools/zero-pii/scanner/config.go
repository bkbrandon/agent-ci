package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
)

const DefaultTokenHashSalt = "zero-pii:v1:"

// ForbiddenPattern defines a configurable substring check for repo-specific hygiene invariants.
type ForbiddenPattern struct {
	PathPrefix      string `json:"path_prefix,omitempty"`
	PathSuffix      string `json:"path_suffix,omitempty"`
	Substring       string `json:"substring"`
	CaseInsensitive bool   `json:"case_insensitive,omitempty"`
	Kind            string `json:"kind,omitempty"`
	Detail          string `json:"detail,omitempty"`
}

// Config governs Zero-PII scanning behavior and can be loaded from .zero-pii.json.
type Config struct {
	AllowedEmailDomains []string           `json:"allowed_email_domains"`
	AllowedExactEmails  []string           `json:"allowed_exact_emails"`
	ZeroEmailPaths      []string           `json:"zero_email_paths"`
	CheckWorkspaceURLs  *bool              `json:"check_workspace_urls"`
	CheckDriveIDs       *bool              `json:"check_drive_ids"`
	TokenHashSalt       string             `json:"token_hash_salt"`
	BlockedTokenDigests map[string]string  `json:"blocked_token_digests"`
	ForbiddenPatterns   []ForbiddenPattern `json:"forbidden_patterns"`
	SkipPaths           []string           `json:"skip_paths"`
	SkipExtensions      []string           `json:"skip_extensions"`
}

func boolPtr(v bool) *bool {
	return &v
}

// DefaultConfig returns safe, repo-agnostic Zero-PII scanner defaults with zero personal digests.
func DefaultConfig() Config {
	return Config{
		AllowedEmailDomains: []string{
			"example.com",
			"example.org",
			"example.net",
			"users.noreply.github.com",
		},
		AllowedExactEmails: []string{"local@preview"},
		ZeroEmailPaths:     []string{},
		CheckWorkspaceURLs: boolPtr(true),
		CheckDriveIDs:      boolPtr(true),
		TokenHashSalt:      DefaultTokenHashSalt,
		BlockedTokenDigests: map[string]string{},
		ForbiddenPatterns:   []ForbiddenPattern{},
		SkipPaths: []string{
			"go.sum",
			"api/go.sum",
			"package-lock.json",
			"web/package-lock.json",
			"yarn.lock",
			"pnpm-lock.yaml",
			"Cargo.lock",
			"poetry.lock",
			"uv.lock",
			"Gemfile.lock",
			"composer.lock",
			"flake.lock",
			"Pipfile.lock",
		},
		SkipExtensions: []string{
			".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
			".woff", ".woff2", ".ttf", ".eot", ".fit", ".zip", ".gz", ".exe",
		},
	}
}

// LoadConfig loads a JSON config file when present and merges defaults for unset fields.
// If explicitPath is empty, it checks "<root>/.zero-pii.json" and falls back to DefaultConfig if absent.
func LoadConfig(root, explicitPath string) (Config, error) {
	cfg := DefaultConfig()
	target := strings.TrimSpace(explicitPath)
	explicit := target != ""
	if !explicit && root != "" {
		candidate := root + "/.zero-pii.json"
		if _, err := os.Stat(candidate); err == nil {
			target = candidate
		}
	}
	if target == "" {
		return cfg, nil
	}

	raw, err := os.ReadFile(target)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return Config{}, fmt.Errorf("read zero-pii config %q: %w", target, err)
	}

	var parsed Config
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return Config{}, fmt.Errorf("parse zero-pii config %q: %w", target, err)
	}

	if parsed.AllowedEmailDomains != nil {
		cfg.AllowedEmailDomains = parsed.AllowedEmailDomains
	}
	if parsed.AllowedExactEmails != nil {
		cfg.AllowedExactEmails = parsed.AllowedExactEmails
	}
	if parsed.ZeroEmailPaths != nil {
		cfg.ZeroEmailPaths = parsed.ZeroEmailPaths
	}
	if parsed.CheckWorkspaceURLs != nil {
		cfg.CheckWorkspaceURLs = parsed.CheckWorkspaceURLs
	}
	if parsed.CheckDriveIDs != nil {
		cfg.CheckDriveIDs = parsed.CheckDriveIDs
	}
	if strings.TrimSpace(parsed.TokenHashSalt) != "" {
		cfg.TokenHashSalt = parsed.TokenHashSalt
	}
	if parsed.BlockedTokenDigests != nil {
		for k, v := range parsed.BlockedTokenDigests {
			cfg.BlockedTokenDigests[strings.ToLower(strings.TrimSpace(k))] = v
		}
	}
	if parsed.ForbiddenPatterns != nil {
		cfg.ForbiddenPatterns = parsed.ForbiddenPatterns
	}
	if parsed.SkipPaths != nil {
		cfg.SkipPaths = parsed.SkipPaths
	}
	if parsed.SkipExtensions != nil {
		cfg.SkipExtensions = parsed.SkipExtensions
	}
	return cfg, nil
}

// ParseBlockedDigestsEnv parses a JSON map (`{"<64hex>":"label"}`) or comma/newline-delimited
// `<64hex>=<label>` pairs from an environment variable value.
func ParseBlockedDigestsEnv(raw string) (map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	out := make(map[string]string)
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
			return nil, fmt.Errorf("parse blocked digests JSON: %w", err)
		}
		return out, nil
	}
	Normalized := strings.ReplaceAll(trimmed, ",", "\n")
	for _, line := range strings.Split(Normalized, "\n") {
		entry := strings.TrimSpace(line)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}
		parts := strings.SplitN(entry, "=", 2)
		digestHex := strings.ToLower(strings.TrimSpace(parts[0]))
		label := "personal identifier"
		if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
			label = strings.TrimSpace(parts[1])
		}
		out[digestHex] = label
	}
	return out, nil
}

// HashTokenWithSalt computes SHA-256(salt + strings.ToLower(strings.TrimSpace(token))).
func HashTokenWithSalt(salt, token string) [32]byte {
	if salt == "" {
		salt = DefaultTokenHashSalt
	}
	normalized := strings.ToLower(strings.TrimSpace(token))
	return sha256.Sum256([]byte(salt + normalized))
}

func decodeDigestMap(hexToLabel map[string]string) (map[[32]byte]string, error) {
	out := make(map[[32]byte]string, len(hexToLabel))
	for rawHex, label := range hexToLabel {
		cleanHex := strings.ToLower(strings.TrimSpace(rawHex))
		raw, err := hex.DecodeString(cleanHex)
		if err != nil || len(raw) != sha256.Size {
			return nil, fmt.Errorf("invalid sha256 digest %q", rawHex)
		}
		var key [32]byte
		copy(key[:], raw)
		if strings.TrimSpace(label) == "" {
			label = "personal identifier"
		}
		out[key] = label
	}
	return out, nil
}

func matchPathPattern(normPath, pattern string) bool {
	pat := strings.TrimPrefix(strings.TrimSpace(pattern), "./")
	if pat == "" {
		return false
	}
	if strings.HasPrefix(pat, "**/") {
		suffix := strings.TrimPrefix(pat, "**/")
		if normPath == suffix || strings.HasSuffix(normPath, "/"+suffix) {
			return true
		}
		matched, err := path.Match(suffix, path.Base(normPath))
		return err == nil && matched
	}
	if strings.HasSuffix(pat, "/") {
		return strings.HasPrefix(normPath, pat)
	}
	if normPath == pat {
		return true
	}
	matched, err := path.Match(pat, normPath)
	return err == nil && matched
}
