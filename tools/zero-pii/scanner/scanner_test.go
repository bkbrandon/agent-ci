package scanner

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanContentDetectsDisallowedEmailsAndAllowsSyntheticFixtures(t *testing.T) {
	sc, err := NewScanner(DefaultConfig())
	if err != nil {
		t.Fatalf("NewScanner failed: %v", err)
	}

	allowedSnippet := strings.Join([]string{
		`ALLOWED_EMAIL=`,
		`# Example: person@example.com or reviewer@example.org or user@sub.example.net`,
		`email: ALLOWED_EMAIL || 'local@preview',`,
		`Author: agent-bot[bot] <123456+agent-bot[bot]@users.noreply.github.com>`,
		`const sa = "api-svc@my-project.iam.gserviceaccount.com"`,
		`import react from '@vitejs/plugin-react';`,
		`"@types/react": "^19.0.10"`,
	}, "\n")

	if got := sc.ScanContent("web/src/example.ts", []byte(allowedSnippet)); len(got) != 0 {
		t.Fatalf("expected zero violations on synthetic/system snippet, got: %v", got)
	}

	disallowedCases := []struct {
		name string
		line string
	}{
		{"gmail personal address", "owner = 'runner.person" + "@" + "gmail.com'"},
		{"icloud personal address", "VITE_ALLOWED_EMAIL=athlete.user" + "@" + "icloud.com"},
		{"custom domain address", `ALLOWED_EMAIL="owner` + `@` + `personal-domain.io"`},
	}

	for _, tc := range disallowedCases {
		t.Run(tc.name, func(t *testing.T) {
			got := sc.ScanContent("src/config.ts", []byte(tc.line))
			if len(got) != 1 || got[0].Kind != ViolationDisallowedEmail {
				t.Fatalf("expected 1 %s violation for %q, got: %v", ViolationDisallowedEmail, tc.line, got)
			}
			if strings.Contains(got[0].Detail, "runner.person@") || strings.Contains(got[0].Detail, "athlete.user@") {
				t.Fatalf("expected local-part to be masked in violation output, got: %s", got[0].Detail)
			}
		})
	}
}

func TestZeroEmailPathsForbidEvenSyntheticEmails(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ZeroEmailPaths = []string{"firebase/firestore.rules", "**/*.secret.txt"}

	sc, err := NewScanner(cfg)
	if err != nil {
		t.Fatalf("NewScanner failed: %v", err)
	}

	got := sc.ScanContent("firebase/firestore.rules", []byte("allow read: if request.auth.token.email == 'user@example.com';"))
	if len(got) != 1 || got[0].Kind != ViolationDisallowedEmail {
		t.Fatalf("expected zero_email_paths to reject synthetic email, got: %v", got)
	}

	gotGlob := sc.ScanContent("sub/nested/keys.secret.txt", []byte("email = 'user@example.org'"))
	if len(gotGlob) != 1 || gotGlob[0].Kind != ViolationDisallowedEmail {
		t.Fatalf("expected glob zero_email_paths to reject synthetic email, got: %v", gotGlob)
	}
}

func TestWorkspaceURLsAndDriveIDs(t *testing.T) {
	sc, err := NewScanner(DefaultConfig())
	if err != nil {
		t.Fatalf("NewScanner failed: %v", err)
	}

	const fakeResourceID = "1AbCdEfGhIjKlMnOpQrStUvWxYz123456"
	cases := []struct {
		name     string
		path     string
		content  string
		wantKind ViolationKind
	}{
		{
			name:     "Google Drive folder URL",
			path:     "README.md",
			content:  "Sync folder: https://drive.google" + ".com/drive/folders/" + fakeResourceID,
			wantKind: ViolationWorkspaceResourceURL,
		},
		{
			name:     "Google Sheets URL",
			path:     "deploy.sh",
			content:  `SHEET="https://docs.google` + `.com/spreadsheets/d/` + fakeResourceID + `"`,
			wantKind: ViolationWorkspaceResourceURL,
		},
		{
			name:     "Hardcoded DRIVE_*_ID literal",
			path:     "deploy.sh",
			content:  `DRIVE_ROOT_` + `FOLDER_ID="` + fakeResourceID + `"`,
			wantKind: ViolationHardcodedDriveID,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sc.ScanContent(tc.path, []byte(tc.content))
			if len(got) == 0 || got[0].Kind != tc.wantKind {
				t.Fatalf("expected %s, got: %v", tc.wantKind, got)
			}
		})
	}

	safeDriveRefs := strings.Join([]string{
		`DRIVE_ROOT_ID="${DRIVE_ROOT_FOLDER_ID:-}"`,
		`DriveRootFolderID: os.Getenv("DRIVE_ROOT_FOLDER_ID"),`,
		`DRIVE_ROOT_FOLDER_ID="test_folder_id_for_unit_tests_12345"`,
	}, "\n")
	if got := sc.ScanContent("deploy.sh", []byte(safeDriveRefs)); len(got) != 0 {
		t.Fatalf("expected zero violations on safe DRIVE_*_ID references, got: %v", got)
	}
}

func TestSaltedDigestsAndForbiddenPatterns(t *testing.T) {
	const syntheticToken = "zephyrusathlete"
	digest := HashTokenWithSalt("custom-salt:v1:", syntheticToken)

	cfg := DefaultConfig()
	cfg.TokenHashSalt = "custom-salt:v1:"
	cfg.BlockedTokenDigests[hex.EncodeToString(digest[:])] = "synthetic token"
	cfg.ForbiddenPatterns = []ForbiddenPattern{
		{
			PathPrefix:      "agent/",
			PathSuffix:      ".md",
			Substring:       "(domain-specific-tag)",
			CaseInsensitive: true,
			Kind:            "domain_tag_leak",
			Detail:          "keep skill files domain-agnostic",
		},
	}

	sc, err := NewScanner(cfg)
	if err != nil {
		t.Fatalf("NewScanner failed: %v", err)
	}

	gotToken := sc.ScanContent("docs/notes.md", []byte("Notes for ZephyrusAthlete's sample."))
	if len(gotToken) != 1 || gotToken[0].Kind != ViolationBlockedPersonalToken {
		t.Fatalf("expected blocked token violation, got: %v", gotToken)
	}

	// Composite word boundary should not trigger false positives.
	safe := sc.ScanContent("go.mod", []byte(`module github.com/bkzephyrusathlete/sample`))
	if len(safe) != 0 {
		t.Fatalf("expected composite token not to trigger, got: %v", safe)
	}

	gotPattern := sc.ScanContent("agent/SKILL.md", []byte("# Skill (Domain-Specific-Tag)\n"))
	if len(gotPattern) != 1 || gotPattern[0].Kind != "domain_tag_leak" {
		t.Fatalf("expected custom forbidden pattern violation, got: %v", gotPattern)
	}
}

func TestConfigLoadingAndEnvParsingAndSARIF(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, ".zero-pii.json")
	cfgJSON := `{
  "zero_email_paths": ["rules.txt"],
  "token_hash_salt": "repo-salt:v1:"
}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "rules.txt"), []byte("user = 'person@example.com'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "clean.txt"), []byte("email = 'synthetic@example.org'\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfig(tmp, "")
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}

	parsedEnv, err := ParseBlockedDigestsEnv("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=test label\n")
	if err != nil || parsedEnv["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] != "test label" {
		t.Fatalf("ParseBlockedDigestsEnv failed: %v %v", parsedEnv, err)
	}

	sc, err := NewScanner(cfg)
	if err != nil {
		t.Fatal(err)
	}
	violations, err := sc.ScanRepository(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) != 1 || violations[0].Path != "rules.txt" {
		t.Fatalf("expected 1 violation in rules.txt, got: %v", violations)
	}

	sarifBytes, err := ToSARIF(violations)
	if err != nil {
		t.Fatal(err)
	}
	var sarifDoc map[string]any
	if err := json.Unmarshal(sarifBytes, &sarifDoc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarifDoc["version"] != "2.1.0" {
		t.Fatalf("expected SARIF version 2.1.0, got: %v", sarifDoc["version"])
	}
	runs := sarifDoc["runs"].([]any)
	results := runs[0].(map[string]any)["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("expected 1 SARIF result, got: %d", len(results))
	}
}
