package scanner

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isASCIIAlphaNum(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

func assertValidSARIF(t *testing.T, violations []Violation, sarifBytes []byte) {
	t.Helper()

	var doc struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}

	if err := json.Unmarshal(sarifBytes, &doc); err != nil {
		t.Fatalf("ToSARIF produced invalid JSON: %v", err)
	}
	if doc.Version != "2.1.0" {
		t.Fatalf("expected SARIF version 2.1.0, got %q", doc.Version)
	}
	if doc.Schema == "" {
		t.Fatalf("expected non-empty SARIF $schema")
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("expected exactly 1 SARIF run, got %d", len(doc.Runs))
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Name != "zero-pii" {
		t.Fatalf("expected driver name zero-pii, got %q", run.Tool.Driver.Name)
	}
	if run.Tool.Driver.Rules == nil {
		t.Fatalf("expected non-nil SARIF rules array")
	}
	if len(run.Results) != len(violations) {
		t.Fatalf("expected %d SARIF results, got %d", len(violations), len(run.Results))
	}

	ruleSet := make(map[string]struct{}, len(run.Tool.Driver.Rules))
	for _, r := range run.Tool.Driver.Rules {
		if _, dup := ruleSet[r.ID]; dup {
			t.Fatalf("duplicate SARIF rule ID %q", r.ID)
		}
		ruleSet[r.ID] = struct{}{}
	}

	for i, res := range run.Results {
		v := violations[i]
		wantRuleID := strings.ToValidUTF8("zero-pii/"+string(v.Kind), "\uFFFD")
		if res.RuleID != wantRuleID {
			t.Fatalf("result[%d] ruleId = %q, want %q", i, res.RuleID, wantRuleID)
		}
		if _, ok := ruleSet[res.RuleID]; !ok {
			t.Fatalf("result[%d] ruleId %q missing from driver.rules", i, res.RuleID)
		}
		if res.Level != "error" {
			t.Fatalf("result[%d] level = %q, want error", i, res.Level)
		}
		if len(res.Locations) != 1 {
			t.Fatalf("result[%d] locations len = %d, want 1", i, len(res.Locations))
		}
		if res.Locations[0].PhysicalLocation.Region.StartLine < 1 {
			t.Fatalf("result[%d] startLine = %d, want >= 1", i, res.Locations[0].PhysicalLocation.Region.StartLine)
		}
	}
}

func newFuzzScanner(t testing.TB) (*Scanner, string) {
	t.Helper()
	const syntheticBlockedToken = "zephyrustoken"
	digest := HashTokenWithSalt(DefaultTokenHashSalt, syntheticBlockedToken)
	cfg := DefaultConfig()
	cfg.ZeroEmailPaths = []string{"zero/rules.txt", "**/*.secret.txt"}
	cfg.BlockedTokenDigests[hex.EncodeToString(digest[:])] = "synthetic identifier"
	cfg.ForbiddenPatterns = []ForbiddenPattern{
		{
			PathPrefix:      "docs/",
			PathSuffix:      ".md",
			Substring:       "(forbidden-synthetic-marker)",
			CaseInsensitive: true,
			Kind:            "synthetic_marker",
			Detail:          "synthetic marker prohibited in docs",
		},
	}
	sc, err := NewScanner(cfg)
	if err != nil {
		t.Fatalf("NewScanner failed: %v", err)
	}
	return sc, syntheticBlockedToken
}

func FuzzScanContent(f *testing.F) {
	const fakeID = "1AbCdEfGhIjKlMnOpQrStUvWxYz123456"
	f.Add("src/main.go", []byte(""))
	f.Add("src/main.go", []byte("owner = 'user@example.com'\nauthor = 'bot@users.noreply.github.com'\n"))
	f.Add("src/main.go", []byte("contact = 'alpha.tester"+"@"+"disallowed.invalid'\n"))
	f.Add("zero/rules.txt", []byte("email = 'user@example.org'\r\n"))
	f.Add("docs/guide.md", []byte("marker (FORBIDDEN-SYNTHETIC-MARKER) and ZephyrusToken\n"))
	f.Add("deploy.sh", []byte("url=https://drive.google"+".com/drive/folders/"+fakeID+"\n"))
	f.Add("deploy.sh", []byte("DRIVE_ROOT_"+"ID=\""+fakeID+"\"\n"))
	f.Add("binary.dat", []byte{0x00, 0xff, 0xfe, 'a', 'b', 'c'})
	f.Add("utf8.txt", []byte{0xff, 0xfe, 0x80, 0xc0, 0xaf, '\n', 'z', 'e', 'p', 'h', 'y', 'r', 'u', 's', 't', 'o', 'k', 'e', 'n'})
	f.Add("late_nul.txt", append(append([]byte(strings.Repeat("a", 8200)), 0x00), []byte("\nzephyrustoken\n")...))
	f.Add("long_line.txt", []byte(strings.Repeat("x", 70*1024)+" zephyrustoken\n"))
	f.Add("image.png", []byte("zephyrustoken"))
	f.Add("go.sum", []byte("zephyrustoken"))
	f.Add(".github/workflows/ci.yml", []byte("user@example.com\n"))
	f.Add("src/config.txt", []byte("contact = 'a"+"@"+"zephyrustoken.com'\n"))
	f.Add("", []byte("line1\rline2\r\nline3"))

	sc, syntheticBlockedToken := newFuzzScanner(f)

	f.Fuzz(func(t *testing.T, relPath string, content []byte) {
		violations := sc.ScanContent(relPath, content)

		normPath := strings.TrimPrefix(filepath.ToSlash(relPath), "./")
		if sc.isSkippedFile(normPath) || looksBinary(content) {
			if len(violations) != 0 {
				t.Fatalf("expected 0 violations for skipped/binary input %q, got %d", relPath, len(violations))
			}
		}

		for _, v := range violations {
			if v.Line < 1 {
				t.Fatalf("violation line must be >= 1, got %d (%v)", v.Line, v)
			}
			if v.Kind == "" {
				t.Fatalf("violation kind must be non-empty (%v)", v)
			}
			if v.Detail == "" {
				t.Fatalf("violation detail must be non-empty (%v)", v)
			}
			if v.String() == "" {
				t.Fatalf("violation String() must be non-empty")
			}

			// Redaction / non-leakage invariants on violation details.
			switch v.Kind {
			case ViolationBlockedPersonalToken:
				if strings.Contains(strings.ToLower(v.Detail), syntheticBlockedToken) {
					t.Fatalf("blocked token violation leaked raw token in detail: %q", v.Detail)
				}
			case ViolationWorkspaceResourceURL:
				if strings.Contains(strings.ToLower(v.Detail), "http://") || strings.Contains(strings.ToLower(v.Detail), "https://") {
					t.Fatalf("workspace URL violation leaked raw URL in detail: %q", v.Detail)
				}
			case ViolationHardcodedDriveID:
				if strings.Contains(v.Detail, fakeID) {
					t.Fatalf("drive ID violation leaked raw ID in detail: %q", v.Detail)
				}
			}
		}

		sarifBytes, err := ToSARIF(violations)
		if err != nil {
			t.Fatalf("ToSARIF failed: %v", err)
		}
		assertValidSARIF(t, violations, sarifBytes)

		assertBlockedTokenSARIFNoLeak(t, relPath, violations, syntheticBlockedToken)
	})
}

func assertBlockedTokenSARIFNoLeak(t *testing.T, relPath string, violations []Violation, syntheticBlockedToken string) {
	t.Helper()
	if strings.Contains(strings.ToLower(relPath), syntheticBlockedToken) {
		return
	}
	var blockedOnly []Violation
	for _, v := range violations {
		if v.Kind == ViolationBlockedPersonalToken {
			blockedOnly = append(blockedOnly, v)
		}
	}
	if len(blockedOnly) == 0 {
		return
	}
	blockedSARIF, err := ToSARIF(blockedOnly)
	if err != nil {
		t.Fatalf("ToSARIF(blockedOnly) failed: %v", err)
	}
	if strings.Contains(strings.ToLower(string(blockedSARIF)), syntheticBlockedToken) {
		t.Fatalf("SARIF output for blocked-token violations leaked raw token %q", syntheticBlockedToken)
	}
}

func FuzzLoadConfigJSON(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{invalid`))
	f.Add([]byte(``))
	f.Add([]byte{0x00, 0xff, 0xfe, '{', '}'})
	f.Add([]byte(`{"allowed_email_domains":["example.com"],"zero_email_paths":["rules.txt"],"check_workspace_urls":false,"check_drive_ids":false}`))
	f.Add([]byte(`{"token_hash_salt":"   ","blocked_token_digests":{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":"synthetic"}}`))
	f.Add([]byte(`{"blocked_token_digests":{"not-valid-hex":"synthetic"}}`))
	f.Add([]byte(`{"allowed_email_domains":123}`))
	f.Add([]byte(`{"forbidden_patterns":[{"path_prefix":"docs/","substring":"bad","case_insensitive":true}]}`))

	f.Fuzz(func(t *testing.T, rawJSON []byte) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, ".zero-pii.json")
		if err := os.WriteFile(cfgPath, rawJSON, 0o600); err != nil {
			t.Fatalf("write temp config: %v", err)
		}

		cfg, err := LoadConfig(tmp, cfgPath)
		if err != nil {
			return
		}

		if cfg.TokenHashSalt == "" {
			t.Fatalf("LoadConfig returned empty TokenHashSalt")
		}
		if cfg.CheckWorkspaceURLs == nil || cfg.CheckDriveIDs == nil {
			t.Fatalf("LoadConfig returned nil boolean toggle pointer")
		}
		if cfg.BlockedTokenDigests == nil {
			t.Fatalf("LoadConfig returned nil BlockedTokenDigests map")
		}

		sc, err := NewScanner(cfg)
		if err != nil {
			return
		}
		violations := sc.ScanContent("sample.txt", []byte("owner = 'user@example.com'\n"))
		sarifBytes, sarifErr := ToSARIF(violations)
		if sarifErr != nil {
			t.Fatalf("ToSARIF failed: %v", sarifErr)
		}
		assertValidSARIF(t, violations, sarifBytes)
	})
}

func FuzzParseBlockedDigestsEnv(f *testing.F) {
	validHex := strings.Repeat("a", 64)
	f.Add("")
	f.Add("   \n\t  ")
	f.Add("{}")
	f.Add("null")
	f.Add("{malformed")
	f.Add(`{"` + validHex + `":"synthetic label"}`)
	f.Add(validHex + "=synthetic label\n# comment\n" + strings.Repeat("B", 64) + "=upper label")
	f.Add(validHex + "=label1," + strings.Repeat("c", 64) + "=")
	f.Add("short=bad, =emptykey")
	f.Add("\x00\xff\xfe=binary")

	f.Fuzz(func(t *testing.T, raw string) {
		parsed, err := ParseBlockedDigestsEnv(raw)
		if strings.TrimSpace(raw) == "" {
			if err != nil || parsed != nil {
				t.Fatalf("expected (nil, nil) for blank input, got (%v, %v)", parsed, err)
			}
			return
		}
		if err != nil {
			return
		}

		cfg := DefaultConfig()
		cfg.BlockedTokenDigests = parsed
		sc, scErr := NewScanner(cfg)
		if scErr != nil {
			return
		}
		if len(sc.blockedDigests) > len(parsed) {
			t.Fatalf("decoded digest count %d exceeds parsed map size %d", len(sc.blockedDigests), len(parsed))
		}
		for rawKey := range parsed {
			clean := strings.ToLower(strings.TrimSpace(rawKey))
			if !isLowerHex64(clean) {
				t.Fatalf("NewScanner accepted non-64-hex digest key %q", rawKey)
			}
		}
	})
}

func FuzzHashTokenRoundTrip(f *testing.F) {
	f.Add("", "zephyrustoken")
	f.Add(DefaultTokenHashSalt, "SyntheticToken42")
	f.Add("custom-salt:v1:", "  MixedCase99  ")
	f.Add("   ", "abcd")
	f.Add("salt\x00with\xffbytes", "exampletoken")
	f.Add("custom:", "")
	f.Add("custom:", "abc")
	f.Add("custom:", "user@example.com")

	f.Fuzz(func(t *testing.T, salt, token string) {
		d1 := HashTokenWithSalt(salt, token)
		d2 := HashTokenWithSalt(salt, token)
		if d1 != d2 {
			t.Fatalf("HashTokenWithSalt not deterministic for salt=%q token=%q", salt, token)
		}

		hexDigest := hex.EncodeToString(d1[:])
		if !isLowerHex64(hexDigest) {
			t.Fatalf("digest hex %q is not 64 lowercase hex chars", hexDigest)
		}

		// Leading/trailing whitespace invariance.
		dPadded := HashTokenWithSalt(salt, " \t"+token+"\r\n")
		if dPadded != d1 {
			t.Fatalf("HashTokenWithSalt not trim-invariant for token=%q", token)
		}

		// Empty salt defaults to DefaultTokenHashSalt.
		if salt == "" {
			if dDefault := HashTokenWithSalt(DefaultTokenHashSalt, token); dDefault != d1 {
				t.Fatalf("empty salt did not match DefaultTokenHashSalt")
			}
		}

		// Round-trip scanner digest detection for valid word tokens (len >= 4, ASCII alnum).
		normalized := strings.ToLower(strings.TrimSpace(token))
		if len(normalized) < 4 || !isASCIIAlphaNum(normalized) {
			return
		}
		// Keep single-line fuzz payloads bounded to avoid quadratic test time on huge tokens.
		if len(normalized) > 4096 {
			return
		}

		// ASCII case invariance.
		if dUpper := HashTokenWithSalt(salt, strings.ToUpper(normalized)); dUpper != d1 {
			t.Fatalf("HashTokenWithSalt not ASCII case-invariant for %q", normalized)
		}

		cfg := DefaultConfig()
		cfg.TokenHashSalt = salt
		cfg.BlockedTokenDigests = map[string]string{
			hexDigest: "synthetic_id",
		}
		sc, err := NewScanner(cfg)
		if err != nil {
			t.Fatalf("NewScanner rejected valid hex digest %q: %v", hexDigest, err)
		}

		for _, variant := range []string{normalized, strings.ToUpper(normalized)} {
			payload := []byte("prefix " + variant + " suffix\n")
			violations := sc.ScanContent("notes/sample.txt", payload)
			foundBlocked := false
			for _, v := range violations {
				if v.Kind == ViolationBlockedPersonalToken {
					foundBlocked = true
					if v.Line != 1 {
						t.Fatalf("expected violation on line 1, got %d", v.Line)
					}
					const template = "detected forbidden synthetic_id token"
					if !strings.Contains(template, normalized) && strings.Contains(strings.ToLower(v.Detail), normalized) {
						t.Fatalf("violation detail %q leaked raw blocked token %q", v.Detail, normalized)
					}
				}
			}
			if !foundBlocked {
				t.Fatalf("scanner failed to detect hashed token variant %q (salt=%q, digest=%s)", variant, salt, hexDigest)
			}
		}
	})
}

func FuzzToSARIF(f *testing.F) {
	f.Add("src/app.go", 12, string(ViolationDisallowedEmail), `email "a***b@example.com" outside allowlist`)
	f.Add("docs/readme.md", 0, string(ViolationBlockedPersonalToken), "detected forbidden synthetic token")
	f.Add("bad/line.txt", -42, "custom_kind", "detail with \"quotes\"\nand\ttabs")
	f.Add("", 1, "", "")
	f.Add("utf8/\xff\xfe.txt", 999999, string(ViolationForbiddenPattern), "invalid\xff\xfeutf8\x00nul")

	f.Fuzz(func(t *testing.T, relPath string, line int, kind, detail string) {
		violations := []Violation{
			{
				Path:   relPath,
				Line:   line,
				Kind:   ViolationKind(kind),
				Detail: detail,
			},
		}
		sarifBytes, err := ToSARIF(violations)
		if err != nil {
			t.Fatalf("ToSARIF returned error: %v", err)
		}
		assertValidSARIF(t, violations, sarifBytes)
	})
}

func TestMaskEmailNeverLeaksMatchedLocalPart(t *testing.T) {
	cases := []struct {
		name  string
		email string
		want  string
	}{
		{name: "single char local", email: "a@example.com", want: "***@example.com"},
		{name: "two char local", email: "ab@example.com", want: "***@example.com"},
		{name: "three char local", email: "abc@example.org", want: "a***c@example.org"},
		{name: "long local", email: "alex.runner@example.org", want: "a***r@example.org"},
		{name: "missing at sign", email: "not-an-email", want: "<redacted>"},
		{name: "leading at sign", email: "@example.com", want: "<redacted>"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := maskEmail(tc.email)
			if got != tc.want {
				t.Fatalf("maskEmail(%q) = %q, want %q", tc.email, got, tc.want)
			}
			if got == tc.email {
				t.Fatalf("maskEmail(%q) leaked raw input unchanged", tc.email)
			}
		})
	}
}

func TestToSARIFDeduplicatesInvalidUTF8Kinds(t *testing.T) {
	violations := []Violation{
		{Path: "a.txt", Line: 1, Kind: ViolationKind("\x98"), Detail: "first"},
		{Path: "b.txt", Line: 2, Kind: ViolationKind("\x99"), Detail: "second"},
		{Path: "c.txt", Line: 3, Kind: ViolationKind("\x98\x99"), Detail: "third"},
	}
	sarifBytes, err := ToSARIF(violations)
	if err != nil {
		t.Fatalf("ToSARIF failed: %v", err)
	}
	assertValidSARIF(t, violations, sarifBytes)
}

func TestScanContentLongLineDoesNotTruncate(t *testing.T) {
	sc, syntheticBlockedToken := newFuzzScanner(t)

	// Construct a line exceeding bufio.Scanner's former 2 MiB limit (2*1024*1024 bytes)
	// with a blocked token at the end of line 1 and a disallowed email on line 2.
	longPrefix := strings.Repeat(" ", 2*1024*1024+128)
	disallowedEmail := "person.alpha" + "@" + "disallowed.invalid"
	content := []byte(longPrefix + " " + syntheticBlockedToken + "\nowner = '" + disallowedEmail + "'\n")

	violations := sc.ScanContent("dist/minified.js", content)

	var foundLine1Token, foundLine2Email bool
	for _, v := range violations {
		if v.Line == 1 && v.Kind == ViolationBlockedPersonalToken {
			foundLine1Token = true
		}
		if v.Line == 2 && v.Kind == ViolationDisallowedEmail {
			foundLine2Email = true
			if strings.Contains(v.Detail, disallowedEmail) {
				t.Fatalf("email violation leaked unmasked address: %q", v.Detail)
			}
		}
	}
	if !foundLine1Token {
		t.Fatalf("expected blocked token violation on >2 MiB line 1, got: %v", violations)
	}
	if !foundLine2Email {
		t.Fatalf("expected disallowed email violation on line 2 after >2 MiB line 1, got: %v", violations)
	}
}

func TestScanContentBlockedTokenInDisallowedEmailDomain(t *testing.T) {
	sc, syntheticBlockedToken := newFuzzScanner(t)

	// Disallowed email whose domain contains the blocked token triggers both
	// ViolationDisallowedEmail (which intentionally preserves the domain) and
	// ViolationBlockedPersonalToken (which must not leak the raw token).
	content := []byte("contact = 'a" + "@" + syntheticBlockedToken + ".com'\n")
	violations := sc.ScanContent("src/config.txt", content)

	var foundEmail, foundBlocked bool
	for _, v := range violations {
		if v.Kind == ViolationDisallowedEmail {
			foundEmail = true
		}
		if v.Kind == ViolationBlockedPersonalToken {
			foundBlocked = true
		}
	}
	if !foundEmail || !foundBlocked {
		t.Fatalf("expected both disallowed_email and blocked_personal_token violations, got: %v", violations)
	}

	sarifBytes, err := ToSARIF(violations)
	if err != nil {
		t.Fatalf("ToSARIF failed: %v", err)
	}
	assertValidSARIF(t, violations, sarifBytes)
	assertBlockedTokenSARIFNoLeak(t, "src/config.txt", violations, syntheticBlockedToken)
}
