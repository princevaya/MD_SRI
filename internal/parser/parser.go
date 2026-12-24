package parser

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"os"
	"strings"

	"mdsri-engine/internal/models"
)

// MapSeverityAndScore resolves the numeric severity, severity band, and multiplier for a finding.
func MapSeverityAndScore(rawSeverity string, parsedScore *float64, cfg *models.Config) (models.Severity, float64, float64, error) {
	if cfg == nil {
		return "", 0, 0, fmt.Errorf("configuration cannot be nil")
	}
	var score float64
	var band models.Severity

	if parsedScore != nil {
		val := *parsedScore
		// Numeric Score Validation: Allowed 0.0 <= score <= 10.0. No silent clamping.
		if val < 0.0 || val > 10.0 || math.IsNaN(val) || math.IsInf(val, 0) {
			return "", 0, 0, fmt.Errorf("invalid numeric score: %f", val)
		}
		score = val
		// Classify band from numeric score based on configured boundaries
		if score >= cfg.SeverityBoundaries.Critical {
			band = models.SeverityCritical
		} else if score >= cfg.SeverityBoundaries.High {
			band = models.SeverityHigh
		} else if score >= cfg.SeverityBoundaries.Medium {
			band = models.SeverityMedium
		} else {
			band = models.SeverityLow
		}
	} else {
		// Use severity string to map to default score and band
		switch strings.ToUpper(rawSeverity) {
		case "CRITICAL":
			band = models.SeverityCritical
			score = cfg.DefaultNumericSeverities.Critical
		case "HIGH":
			band = models.SeverityHigh
			score = cfg.DefaultNumericSeverities.High
		case "MEDIUM", "MED":
			band = models.SeverityMedium
			score = cfg.DefaultNumericSeverities.Medium
		case "LOW":
			band = models.SeverityLow
			score = cfg.DefaultNumericSeverities.Low
		default:
			// Unknown severity -> EVALUATION_ERROR
			return "", 0, 0, fmt.Errorf("unknown severity level: %s", rawSeverity)
		}
	}

	// Resolve multiplier based on weights configuration
	var mult float64
	switch band {
	case models.SeverityCritical:
		mult = cfg.SeverityWeights.Critical
	case models.SeverityHigh:
		mult = cfg.SeverityWeights.High
	case models.SeverityMedium:
		mult = cfg.SeverityWeights.Medium
	case models.SeverityLow:
		mult = cfg.SeverityWeights.Low
	}

	return band, score, mult, nil
}

// SonarQube JSON schema mapping
type sonarIssue struct {
	Key       string `json:"key"`
	Rule      string `json:"rule"`
	Severity  string `json:"severity"`
	Component string `json:"component"`
	Message   string `json:"message"`
	Type      string `json:"type"`
	Line      int    `json:"line"`
}

type sonarResponse struct {
	Issues []sonarIssue `json:"issues"`
}

// ParseSonarQubeBytes parses SonarQube JSON issues from raw bytes.
func ParseSonarQubeBytes(data []byte, cfg *models.Config) (*models.ToolReport, error) {
	var resp sonarResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal SonarQube JSON: %w", err)
	}

	report := &models.ToolReport{
		ToolName:   "SonarQube",
		Category:   "SAST",
		Findings:   make([]models.Finding, 0),
		ScanStatus: models.ScanStatusSuccess,
	}

	for _, issue := range resp.Issues {
		// Filtering Rule: Only include issues explicitly classified as security vulnerabilities (type: VULNERABILITY). Exclude BUG and CODE_SMELL.
		if strings.ToUpper(issue.Type) != "VULNERABILITY" {
			continue
		}

		// Translate SonarQube labels to standard severity bands
		var stdSev string
		switch strings.ToUpper(issue.Severity) {
		case "BLOCKER":
			stdSev = "CRITICAL"
		case "CRITICAL":
			stdSev = "HIGH"
		case "MAJOR":
			stdSev = "MEDIUM"
		case "MINOR", "INFO":
			stdSev = "LOW"
		default:
			return nil, fmt.Errorf("unknown SonarQube severity: %s", issue.Severity)
		}

		band, score, mult, err := MapSeverityAndScore(stdSev, nil, cfg)
		if err != nil {
			return nil, fmt.Errorf("failed to map SonarQube severity for issue %s: %w", issue.Key, err)
		}

		switch band {
		case models.SeverityCritical:
			report.Counts.Critical++
		case models.SeverityHigh:
			report.Counts.High++
		case models.SeverityMedium:
			report.Counts.Medium++
		case models.SeverityLow:
			report.Counts.Low++
		}

		loc := "line 0"
		if issue.Line > 0 {
			loc = fmt.Sprintf("line %d", issue.Line)
		}
		report.Findings = append(report.Findings, models.Finding{
			ID:                   issue.Key,
			Title:                issue.Rule,
			Description:          issue.Message,
			Severity:             band,
			NumericSeverity:      score,
			SeverityMultiplier:   mult,
			Component:            issue.Component,
			Source:               issue.Type,
			Scanner:              "SonarQube",
			ComponentPath:        issue.Component,
			Location:             loc,
			Fingerprint:          issue.Key,
			ContributingScanners: []string{"SonarQube"},
		})
	}

	if len(resp.Issues) == 0 {
		report.ScanStatus = models.ScanStatusEmptyValidReport
	}

	return report, nil
}

// ParseSonarQube parses SonarQube JSON issues file.
func ParseSonarQube(path string, cfg *models.Config) (*models.ToolReport, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open SonarQube report: %w", err)
	}
	defer file.Close()

	data, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("failed to read SonarQube report: %w", err)
	}

	return ParseSonarQubeBytes(data, cfg)
}

// OWASP Dependency Check JSON schema mapping
type depCvssV3 struct {
	BaseScore float64 `json:"baseScore"`
}
type depCvssV2 struct {
	Score float64 `json:"score"`
}
type depVulnerability struct {
	Name        string     `json:"name"`
	Severity    string     `json:"severity"`
	Description string     `json:"description"`
	CvssV3      *depCvssV3 `json:"cvssv3"`
	CvssV2      *depCvssV2 `json:"cvssv2"`
}

type depPackage struct {
	ID string `json:"id"`
}

type depDependency struct {
	FileName        string             `json:"fileName"`
	Packages        []depPackage       `json:"packages"`
	Vulnerabilities []depVulnerability `json:"vulnerabilities"`
}

type depResponse struct {
	Dependencies []depDependency `json:"dependencies"`
}

// OWASP Dependency Check XML schema mapping
type xmlVulnerability struct {
	Name        string  `xml:"name"`
	Severity    string  `xml:"severity"`
	Description string  `xml:"description"`
	CvssV3Score float64 `xml:"cvssV3>baseScore"`
	CvssV2Score float64 `xml:"cvssV2>score"`
}

type xmlDependency struct {
	FileName        string             `xml:"fileName"`
	FilePath        string             `xml:"filePath"`
	PackagePath     string             `xml:"packagePath"`
	Vulnerabilities []xmlVulnerability `xml:"vulnerabilities>vulnerability"`
}

type xmlAnalysis struct {
	XMLName      xml.Name        `xml:"analysis"`
	Dependencies []xmlDependency `xml:"dependencies>dependency"`
}

// getFirstNonWhitespace returns the first non-whitespace character in the byte slice.
func getFirstNonWhitespace(data []byte) byte {
	for _, b := range data {
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		return b
	}
	return 0
}

// ParseDependencyCheckJSONBytes parses OWASP Dependency Check JSON from raw bytes.
func ParseDependencyCheckJSONBytes(data []byte, cfg *models.Config) (*models.ToolReport, error) {
	var resp depResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal Dependency Check JSON: %w", err)
	}

	report := &models.ToolReport{
		ToolName:   "OWASP Dependency Check",
		Category:   "SCA",
		Findings:   make([]models.Finding, 0),
		ScanStatus: models.ScanStatusSuccess,
	}

	totalVulns := 0
	for _, dep := range resp.Dependencies {
		for _, vuln := range dep.Vulnerabilities {
			totalVulns++
			var cvssScore *float64
			if vuln.CvssV3 != nil && vuln.CvssV3.BaseScore > 0 {
				v := vuln.CvssV3.BaseScore
				cvssScore = &v
			} else if vuln.CvssV2 != nil && vuln.CvssV2.Score > 0 {
				v := vuln.CvssV2.Score
				cvssScore = &v
			}

			band, score, mult, err := MapSeverityAndScore(vuln.Severity, cvssScore, cfg)
			if err != nil {
				return nil, fmt.Errorf("failed to map dependency check severity: %w", err)
			}

			switch band {
			case models.SeverityCritical:
				report.Counts.Critical++
			case models.SeverityHigh:
				report.Counts.High++
			case models.SeverityMedium:
				report.Counts.Medium++
			case models.SeverityLow:
				report.Counts.Low++
			}

			pkgName, pkgVer := ParsePackageAndVersion(dep.FileName, "")
			if len(dep.Packages) > 0 {
				pkgName, pkgVer = ParsePackageAndVersion(dep.FileName, dep.Packages[0].ID)
			}
			report.Findings = append(report.Findings, models.Finding{
				ID:                   vuln.Name,
				Title:                vuln.Name,
				Description:          vuln.Description,
				Severity:             band,
				NumericSeverity:      score,
				SeverityMultiplier:   mult,
				Component:            dep.FileName,
				Source:               "Dependency",
				Scanner:              "OWASP Dependency Check",
				Package:              pkgName,
				Version:              pkgVer,
				ComponentPath:        dep.FileName,
				Fingerprint:          vuln.Name,
				ContributingScanners: []string{"OWASP Dependency Check"},
			})
		}
	}

	if totalVulns == 0 {
		report.ScanStatus = models.ScanStatusEmptyValidReport
	}

	return report, nil
}

// ParseDependencyCheckXMLBytes parses OWASP Dependency Check XML from raw bytes.
func ParseDependencyCheckXMLBytes(data []byte, cfg *models.Config) (*models.ToolReport, error) {
	var analysis xmlAnalysis
	if err := xml.Unmarshal(data, &analysis); err != nil {
		return nil, fmt.Errorf("failed to unmarshal Dependency Check XML: %w", err)
	}

	report := &models.ToolReport{
		ToolName:   "OWASP Dependency Check",
		Category:   "SCA",
		Findings:   make([]models.Finding, 0),
		ScanStatus: models.ScanStatusSuccess,
	}

	totalVulns := 0
	for _, dep := range analysis.Dependencies {
		component := dep.PackagePath
		if component == "" {
			component = dep.FileName
		}

		for _, vuln := range dep.Vulnerabilities {
			totalVulns++
			var cvssScore *float64
			if vuln.CvssV3Score > 0 {
				v := vuln.CvssV3Score
				cvssScore = &v
			} else if vuln.CvssV2Score > 0 {
				v := vuln.CvssV2Score
				cvssScore = &v
			}

			// Map low and unknown xml severities standardly
			var rawSev string
			switch strings.ToUpper(vuln.Severity) {
			case "LOW", "UNKNOWN":
				rawSev = "LOW"
			default:
				rawSev = vuln.Severity
			}

			band, score, mult, err := MapSeverityAndScore(rawSev, cvssScore, cfg)
			if err != nil {
				return nil, fmt.Errorf("failed to map dependency check XML severity: %w", err)
			}

			switch band {
			case models.SeverityCritical:
				report.Counts.Critical++
			case models.SeverityHigh:
				report.Counts.High++
			case models.SeverityMedium:
				report.Counts.Medium++
			case models.SeverityLow:
				report.Counts.Low++
			}

			pkgName, pkgVer := ParsePackageAndVersion(dep.FileName, dep.PackagePath)
			report.Findings = append(report.Findings, models.Finding{
				ID:                   vuln.Name,
				Title:                vuln.Name,
				Description:          vuln.Description,
				Severity:             band,
				NumericSeverity:      score,
				SeverityMultiplier:   mult,
				Component:            component,
				Source:               "Dependency",
				Scanner:              "OWASP Dependency Check",
				Package:              pkgName,
				Version:              pkgVer,
				ComponentPath:        component,
				Fingerprint:          vuln.Name,
				ContributingScanners: []string{"OWASP Dependency Check"},
			})
		}
	}

	if totalVulns == 0 {
		report.ScanStatus = models.ScanStatusEmptyValidReport
	}

	return report, nil
}

// ParseDependencyCheckBytes auto-detects and parses OWASP Dependency Check JSON or XML from raw bytes.
func ParseDependencyCheckBytes(data []byte, cfg *models.Config) (*models.ToolReport, error) {
	first := getFirstNonWhitespace(data)
	if first == '{' || first == '[' {
		return ParseDependencyCheckJSONBytes(data, cfg)
	} else if first == '<' {
		return ParseDependencyCheckXMLBytes(data, cfg)
	}
	return nil, fmt.Errorf("unknown dependency check report format: starting byte '%c'", first)
}

// ParseDependencyCheck parses OWASP Dependency Check JSON file.
func ParseDependencyCheck(path string, cfg *models.Config) (*models.ToolReport, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open Dependency Check report: %w", err)
	}
	defer file.Close()

	data, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("failed to read Dependency Check report: %w", err)
	}

	return ParseDependencyCheckBytes(data, cfg)
}

// Trivy JSON schema mapping
type trivyCvssData struct {
	V3Score float64 `json:"V3Score"`
	V2Score float64 `json:"V2Score"`
}
type trivyVulnerability struct {
	VulnerabilityID  string                   `json:"VulnerabilityID"`
	PkgName          string                   `json:"PkgName"`
	InstalledVersion string                   `json:"InstalledVersion"`
	Severity         string                   `json:"Severity"`
	Title            string                   `json:"Title"`
	Description      string                   `json:"Description"`
	CVSS             map[string]trivyCvssData `json:"CVSS"`
}

type trivyResult struct {
	Target          string               `json:"Target"`
	Vulnerabilities []trivyVulnerability `json:"Vulnerabilities"`
}

type trivyResponse struct {
	Results []trivyResult `json:"Results"`
}

// Extract Trivy CVSS score prioritizing NVD, then GHSA, then RedHat.
func extractTrivyCVSS(cvss map[string]trivyCvssData) *float64 {
	if cvss == nil {
		return nil
	}
	sources := []string{"nvd", "ghsa", "redhat"}
	for _, src := range sources {
		if data, ok := cvss[src]; ok {
			if data.V3Score > 0 {
				v := data.V3Score
				return &v
			}
			if data.V2Score > 0 {
				v := data.V2Score
				return &v
			}
		}
	}
	for _, data := range cvss {
		if data.V3Score > 0 {
			v := data.V3Score
			return &v
		}
		if data.V2Score > 0 {
			v := data.V2Score
			return &v
		}
	}
	return nil
}

// ParseTrivyBytes parses Trivy JSON from raw bytes.
func ParseTrivyBytes(data []byte, cfg *models.Config) (*models.ToolReport, error) {
	var resp trivyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal Trivy JSON: %w", err)
	}

	report := &models.ToolReport{
		ToolName:   "Trivy",
		Category:   "Container",
		Findings:   make([]models.Finding, 0),
		ScanStatus: models.ScanStatusSuccess,
	}

	totalVulns := 0
	for _, result := range resp.Results {
		for _, vuln := range result.Vulnerabilities {
			totalVulns++
			cvssScore := extractTrivyCVSS(vuln.CVSS)
			band, score, mult, err := MapSeverityAndScore(vuln.Severity, cvssScore, cfg)
			if err != nil {
				return nil, fmt.Errorf("failed to map trivy severity: %w", err)
			}

			switch band {
			case models.SeverityCritical:
				report.Counts.Critical++
			case models.SeverityHigh:
				report.Counts.High++
			case models.SeverityMedium:
				report.Counts.Medium++
			case models.SeverityLow:
				report.Counts.Low++
			}

			title := vuln.Title
			if title == "" {
				title = vuln.VulnerabilityID
			}

			report.Findings = append(report.Findings, models.Finding{
				ID:                   vuln.VulnerabilityID,
				Title:                title,
				Description:          vuln.Description,
				Severity:             band,
				NumericSeverity:      score,
				SeverityMultiplier:   mult,
				Component:            result.Target,
				Source:               vuln.PkgName,
				Scanner:              "Trivy",
				Package:              vuln.PkgName,
				Version:              vuln.InstalledVersion,
				ArtifactIdentity:     result.Target,
				ComponentPath:        result.Target,
				Fingerprint:          vuln.VulnerabilityID,
				ContributingScanners: []string{"Trivy"},
			})
		}
	}

	if totalVulns == 0 {
		report.ScanStatus = models.ScanStatusEmptyValidReport
	}

	return report, nil
}

// ParseTrivy parses Trivy JSON file.
func ParseTrivy(path string, cfg *models.Config) (*models.ToolReport, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open Trivy report: %w", err)
	}
	defer file.Close()

	data, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("failed to read Trivy report: %w", err)
	}

	return ParseTrivyBytes(data, cfg)
}

// ParsePackageAndVersion extracts package name and version from package url or file name.
func ParsePackageAndVersion(fileName, packagePath string) (string, string) {
	if strings.Contains(packagePath, "pkg:") {
		parts := strings.Split(packagePath, "@")
		if len(parts) >= 2 {
			version := parts[len(parts)-1]
			pkgPart := strings.Join(parts[:len(parts)-1], "@")
			if idx := strings.Index(pkgPart, "/"); idx != -1 {
				pkg := pkgPart[idx+1:]
				return pkg, version
			}
		}
	}

	parts := strings.Split(fileName, "-")
	if len(parts) >= 2 {
		last := parts[len(parts)-1]
		if idx := strings.Index(last, "."); idx != -1 {
			last = last[:idx]
		}
		if len(last) > 0 && last[0] >= '0' && last[0] <= '9' {
			return strings.Join(parts[:len(parts)-1], "-"), last
		}
	}
	return fileName, ""
}
