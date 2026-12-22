package scanner

import (
	"encoding/json"
	"strings"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string                   `json:"id"`
	ShortDescription     sarifText                `json:"shortDescription"`
	DefaultConfiguration sarifDefaultConfig       `json:"defaultConfiguration"`
}

type sarifDefaultConfig struct {
	Level string `json:"level"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// ToSARIF serializes violations into a valid SARIF 2.1.0 document.
func ToSARIF(violations []Violation) ([]byte, error) {
	ruleDescriptions := map[ViolationKind]string{
		ViolationDisallowedEmail:      "Email address outside configured synthetic/system allowlist",
		ViolationWorkspaceResourceURL: "Hardcoded Google Drive/Docs/Sheets resource URL",
		ViolationHardcodedDriveID:     "Hardcoded Google Drive resource ID assignment",
		ViolationBlockedPersonalToken: "Salted SHA-256 blocked personal identifier token detected",
		ViolationForbiddenPattern:     "Configured forbidden repository pattern detected",
	}

	seenRules := make(map[string]sarifRule)
	var rules []sarifRule
	results := make([]sarifResult, 0, len(violations))

	for _, v := range violations {
		ruleID := strings.ToValidUTF8("zero-pii/"+string(v.Kind), "\uFFFD")
		if _, exists := seenRules[ruleID]; !exists {
			desc := ruleDescriptions[v.Kind]
			if desc == "" {
				desc = "Zero-PII policy violation"
			}
			r := sarifRule{
				ID:               ruleID,
				ShortDescription: sarifText{Text: desc},
				DefaultConfiguration: sarifDefaultConfig{
					Level: "error",
				},
			}
			seenRules[ruleID] = r
			rules = append(rules, r)
		}

		startLine := v.Line
		if startLine < 1 {
			startLine = 1
		}
		results = append(results, sarifResult{
			RuleID:  ruleID,
			Level:   "error",
			Message: sarifText{Text: v.Detail},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: v.Path},
						Region:           sarifRegion{StartLine: startLine},
					},
				},
			},
		})
	}

	if rules == nil {
		rules = []sarifRule{}
	}

	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "zero-pii",
						InformationURI: "https://github.com/bkbrandon/agent-ci",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}
