package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bkbrandon/agent-ci/tools/zero-pii/scanner"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stderr, "Usage: zero-pii <scan|hash-token> [flags]")
		return 0
	}

	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "hash-token":
		return runHashToken(args[1:], stdin, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q (expected scan or hash-token)\n", args[0])
		return 2
	}
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	root := fs.String("root", ".", "Repository root directory to scan")
	configPath := fs.String("config", "", "Path to .zero-pii.json config file")
	format := fs.String("format", "text", "Output format: text, json, or sarif")
	outPath := fs.String("out", "", "Optional output file path (stdout if empty)")
	blockedEnv := fs.String("blocked-digests-env", "ZERO_PII_BLOCKED_DIGESTS", "Env var containing JSON or key=label blocked SHA-256 digests")
	saltEnv := fs.String("salt-env", "ZERO_PII_SALT", "Env var overriding token_hash_salt")
	failOnFindings := fs.Bool("fail-on-findings", true, "Exit non-zero when violations are detected")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := scanner.LoadConfig(*root, *configPath)
	if err != nil {
		fmt.Fprintf(stderr, "zero-pii config error: %v\n", err)
		return 2
	}

	if *saltEnv != "" {
		if envSalt := strings.TrimSpace(os.Getenv(*saltEnv)); envSalt != "" {
			cfg.TokenHashSalt = envSalt
		}
	}
	if *blockedEnv != "" {
		if rawDigests := os.Getenv(*blockedEnv); strings.TrimSpace(rawDigests) != "" {
			parsed, parseErr := scanner.ParseBlockedDigestsEnv(rawDigests)
			if parseErr != nil {
				fmt.Fprintf(stderr, "zero-pii %s error: %v\n", *blockedEnv, parseErr)
				return 2
			}
			for k, v := range parsed {
				cfg.BlockedTokenDigests[strings.ToLower(strings.TrimSpace(k))] = v
			}
		}
	}

	sc, err := scanner.NewScanner(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "zero-pii init error: %v\n", err)
		return 2
	}

	violations, err := sc.ScanRepository(*root)
	if err != nil {
		fmt.Fprintf(stderr, "zero-pii scan error: %v\n", err)
		return 2
	}

	var rendered []byte
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "text":
		if len(violations) == 0 {
			rendered = []byte("Zero-PII scan clean: 0 violation(s).\n")
		} else {
			var lines []string
			lines = append(lines, fmt.Sprintf("Zero-PII scan detected %d violation(s):", len(violations)))
			for _, v := range violations {
				lines = append(lines, "  - "+v.String())
			}
			rendered = []byte(strings.Join(lines, "\n") + "\n")
		}
	case "json":
		if violations == nil {
			violations = []scanner.Violation{}
		}
		payload := map[string]any{
			"count":      len(violations),
			"violations": violations,
		}
		rendered, err = json.MarshalIndent(payload, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "zero-pii json error: %v\n", err)
			return 2
		}
		rendered = append(rendered, '\n')
	case "sarif":
		rendered, err = scanner.ToSARIF(violations)
		if err != nil {
			fmt.Fprintf(stderr, "zero-pii sarif error: %v\n", err)
			return 2
		}
		rendered = append(rendered, '\n')
	default:
		fmt.Fprintf(stderr, "unsupported --format %q (expected text, json, or sarif)\n", *format)
		return 2
	}

	if *outPath != "" {
		if writeErr := os.WriteFile(*outPath, rendered, 0o600); writeErr != nil {
			fmt.Fprintf(stderr, "write output %q failed: %v\n", *outPath, writeErr)
			return 2
		}
	} else {
		if _, writeErr := stdout.Write(rendered); writeErr != nil {
			fmt.Fprintf(stderr, "write stdout failed: %v\n", writeErr)
			return 2
		}
	}

	if *failOnFindings && len(violations) > 0 {
		return 1
	}
	return 0
}

func runHashToken(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hash-token", flag.ContinueOnError)
	fs.SetOutput(stderr)

	salt := fs.String("salt", scanner.DefaultTokenHashSalt, "Domain-separation salt for SHA-256")
	token := fs.String("token", "", "Token to hash (reads stdin when omitted)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	rawToken := *token
	if rawToken == "" {
		b, err := io.ReadAll(io.LimitReader(stdin, 4096))
		if err != nil {
			fmt.Fprintf(stderr, "read stdin failed: %v\n", err)
			return 2
		}
		rawToken = string(b)
	}
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		fmt.Fprintln(stderr, "hash-token requires --token or non-empty stdin")
		return 2
	}

	digest := scanner.HashTokenWithSalt(*salt, rawToken)
	fmt.Fprintln(stdout, hex.EncodeToString(digest[:]))
	return 0
}
