package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bkbrandon/agent-ci/tools/zero-pii/scanner"
)

func TestRunHashTokenDeterminismAndRoundTripWithScan(t *testing.T) {
	const (
		customSalt     = "cli-test-salt:v1:"
		syntheticToken = "ZephyrusCliToken99"
	)

	hashCases := []struct {
		name  string
		args  []string
		stdin string
	}{
		{
			name: "flag token mixed case",
			args: []string{"hash-token", "--salt", customSalt, "--token", syntheticToken},
		},
		{
			name:  "stdin token with whitespace and lowercase",
			args:  []string{"hash-token", "--salt", customSalt},
			stdin: "  " + strings.ToLower(syntheticToken) + "\n",
		},
	}

	var digests []string
	for _, tc := range hashCases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, strings.NewReader(tc.stdin), &stdout, &stderr)
			if code != 0 {
				t.Fatalf("expected exit 0, got %d (stderr=%q)", code, stderr.String())
			}
			got := strings.TrimSpace(stdout.String())
			if len(got) != 64 {
				t.Fatalf("expected 64-char hex digest, got len=%d (%q)", len(got), got)
			}
			for i := 0; i < len(got); i++ {
				c := got[i]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					t.Fatalf("digest %q contains non-lowercase-hex char %q", got, c)
				}
			}
			digests = append(digests, got)
		})
	}
	if digests[0] != digests[1] {
		t.Fatalf("hash-token flag digest %q != stdin digest %q", digests[0], digests[1])
	}

	// Verify round-trip: CLI scan detects the hashed token via env vars without leaking it.
	tmp := t.TempDir()
	samplePath := filepath.Join(tmp, "notes.txt")
	if err := os.WriteFile(samplePath, []byte("synthetic entry: "+syntheticToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TEST_ZERO_PII_SALT", customSalt)
	t.Setenv("TEST_ZERO_PII_BLOCKED", digests[0]+"=synthetic_cli_label")

	for _, format := range []string{"text", "json", "sarif"} {
		t.Run("scan round-trip format="+format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run([]string{
				"scan",
				"--root", tmp,
				"--format", format,
				"--salt-env", "TEST_ZERO_PII_SALT",
				"--blocked-digests-env", "TEST_ZERO_PII_BLOCKED",
			}, strings.NewReader(""), &stdout, &stderr)
			if code != 1 {
				t.Fatalf("expected exit 1 on finding, got %d (stderr=%q)", code, stderr.String())
			}
			out := stdout.String()
			if strings.Contains(strings.ToLower(out), strings.ToLower(syntheticToken)) {
				t.Fatalf("%s output leaked raw blocked token: %q", format, out)
			}
			switch format {
			case "text":
				if !strings.Contains(out, "synthetic_cli_label") {
					t.Fatalf("text output missing label: %q", out)
				}
			case "json":
				var parsed struct {
					Count      int                 `json:"count"`
					Violations []scanner.Violation `json:"violations"`
				}
				if err := json.Unmarshal([]byte(out), &parsed); err != nil {
					t.Fatalf("invalid json output: %v", err)
				}
				if parsed.Count != 1 || len(parsed.Violations) != 1 || parsed.Violations[0].Kind != scanner.ViolationBlockedPersonalToken {
					t.Fatalf("unexpected json payload: %+v", parsed)
				}
			case "sarif":
				var parsed map[string]any
				if err := json.Unmarshal([]byte(out), &parsed); err != nil {
					t.Fatalf("invalid sarif output: %v", err)
				}
				if parsed["version"] != "2.1.0" {
					t.Fatalf("expected SARIF 2.1.0, got %v", parsed["version"])
				}
			}
		})
	}
}

func TestRunErrorAndCleanPaths(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "clean.txt"), []byte("contact = 'user@example.com'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badConfig := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badConfig, []byte("{malformed"), 0o600); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(tmp, "report.sarif")

	cases := []struct {
		name           string
		args           []string
		stdin          string
		wantCode       int
		wantStdoutPart string
	}{
		{name: "no args shows usage", args: nil, wantCode: 0},
		{name: "help flag", args: []string{"--help"}, wantCode: 0},
		{name: "unknown subcommand", args: []string{"bogus"}, wantCode: 2},
		{name: "hash-token empty stdin", args: []string{"hash-token"}, stdin: "   \n", wantCode: 2},
		{name: "scan clean repo text", args: []string{"scan", "--root", tmp, "--format", "text"}, wantCode: 0, wantStdoutPart: "Zero-PII scan clean: 0 violation(s)."},
		{name: "scan malformed config", args: []string{"scan", "--root", tmp, "--config", badConfig}, wantCode: 2},
		{name: "scan unsupported format", args: []string{"scan", "--root", tmp, "--format", "xml"}, wantCode: 2},
		{name: "scan clean repo sarif out file", args: []string{"scan", "--root", tmp, "--format", "sarif", "--out", outFile}, wantCode: 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, strings.NewReader(tc.stdin), &stdout, &stderr)
			if code != tc.wantCode {
				t.Fatalf("run(%v) = %d, want %d (stdout=%q stderr=%q)", tc.args, code, tc.wantCode, stdout.String(), stderr.String())
			}
			if tc.wantStdoutPart != "" && !strings.Contains(stdout.String(), tc.wantStdoutPart) {
				t.Fatalf("run(%v) stdout = %q, want substring %q", tc.args, stdout.String(), tc.wantStdoutPart)
			}
		})
	}

	rawReport, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("expected SARIF output file %q: %v", outFile, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(rawReport, &doc); err != nil {
		t.Fatalf("invalid SARIF written to --out: %v", err)
	}
}
