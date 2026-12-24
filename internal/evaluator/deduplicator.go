package evaluator

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"mdsri-engine/internal/models"
	"strings"
	"sync/atomic"
)

var uniqueCounter uint64

// GenerateCanonicalKey computes a unique SHA-256 hash based on finding attributes and fallback rules.
func GenerateCanonicalKey(f models.Finding) string {
	vulnID := strings.TrimSpace(f.ID)
	pkg := strings.TrimSpace(f.Package)
	version := strings.TrimSpace(f.Version)
	artifact := strings.TrimSpace(f.ArtifactIdentity)
	path := strings.TrimSpace(f.ComponentPath)
	loc := strings.TrimSpace(f.Location)
	scanner := strings.TrimSpace(f.Scanner)

	isCVE := strings.HasPrefix(strings.ToUpper(vulnID), "CVE-") || strings.HasPrefix(strings.ToUpper(vulnID), "GHSA-")

	// Case 1: CVE/vulnerability_id + package + version + artifact + path available
	if isCVE && pkg != "" && version != "" && artifact != "" && path != "" {
		data := fmt.Sprintf("case1:%s:%s:%s:%s:%s", vulnID, pkg, version, artifact, path)
		return hashString(data)
	}

	// Case 2: CVE/vulnerability_id + package + version available
	if isCVE && pkg != "" && version != "" {
		data := fmt.Sprintf("case2:%s:%s:%s", vulnID, pkg, version)
		return hashString(data)
	}

	// Case 3: Scanner-specific vulnerability ID (not a global CVE/GHSA, but unique per package/component)
	if vulnID != "" && scanner != "" && (pkg != "" || path != "") {
		data := fmt.Sprintf("case3:%s:%s:%s:%s", scanner, vulnID, pkg, path)
		return hashString(data)
	}

	// Case 4: SAST rule + file + line/function (SAST-specific)
	if f.Title != "" && path != "" && loc != "" {
		data := fmt.Sprintf("case4:%s:%s:%s", f.Title, path, loc)
		return hashString(data)
	}

	// Case 5: No reliable identity -> DO NOT deduplicate automatically (return a unique key)
	count := atomic.AddUint64(&uniqueCounter, 1)
	return fmt.Sprintf("case5-unique-%d", count)
}

func hashString(s string) string {
	h := sha256.New()
	h.Write([]byte(s))
	return hex.EncodeToString(h.Sum(nil))
}

// DeduplicateAndAttribute merges duplicate findings and attributes them to the correct dimension.
func DeduplicateAndAttribute(sonar, dependency, trivy *models.ToolReport) (*models.ToolReport, *models.ToolReport, *models.ToolReport) {
	// 1. Group all findings by their Canonical Identity Key
	canonicalMap := make(map[string]*models.Finding)

	// Combine all findings, defaulting empty Scanners for backward compatibility
	allFindings := []models.Finding{}

	for _, f := range sonar.Findings {
		if f.Scanner == "" {
			f.Scanner = "SonarQube"
		}
		allFindings = append(allFindings, f)
	}
	for _, f := range dependency.Findings {
		if f.Scanner == "" {
			f.Scanner = "OWASP Dependency Check"
		}
		allFindings = append(allFindings, f)
	}
	for _, f := range trivy.Findings {
		if f.Scanner == "" {
			f.Scanner = "Trivy"
		}
		allFindings = append(allFindings, f)
	}

	for _, f := range allFindings {
		key := GenerateCanonicalKey(f)

		existing, ok := canonicalMap[key]
		if !ok {
			copyFinding := f
			if copyFinding.ContributingScanners == nil {
				copyFinding.ContributingScanners = []string{f.Scanner}
			}
			canonicalMap[key] = &copyFinding
		} else {
			// Resolve CVSS differences deterministically by using the maximum CVSS score (Fail-Closed)
			if f.NumericSeverity > existing.NumericSeverity {
				existing.NumericSeverity = f.NumericSeverity
				existing.Severity = f.Severity
				existing.SeverityMultiplier = f.SeverityMultiplier
			}
			// Preserve scanner provenance evidence
			scannerExists := false
			for _, s := range existing.ContributingScanners {
				if s == f.Scanner {
					scannerExists = true
					break
				}
			}
			if !scannerExists {
				existing.ContributingScanners = append(existing.ContributingScanners, f.Scanner)
			}
		}
	}

	// 2. Re-distribute the deduplicated findings into the tool reports based on Option A (Primary-Source Attribution)
	newSonar := &models.ToolReport{
		ToolName:   sonar.ToolName,
		Category:   sonar.Category,
		Findings:   make([]models.Finding, 0),
		ScanStatus: sonar.ScanStatus,
	}
	newDependency := &models.ToolReport{
		ToolName:   dependency.ToolName,
		Category:   dependency.Category,
		Findings:   make([]models.Finding, 0),
		ScanStatus: dependency.ScanStatus,
	}
	newTrivy := &models.ToolReport{
		ToolName:   trivy.ToolName,
		Category:   trivy.Category,
		Findings:   make([]models.Finding, 0),
		ScanStatus: trivy.ScanStatus,
	}

	for _, f := range canonicalMap {
		var targetCat string

		hasSAST := false
		hasSCA := false
		hasContainer := false
		for _, s := range f.ContributingScanners {
			if s == "SonarQube" {
				hasSAST = true
			}
			if s == "OWASP Dependency Check" {
				hasSCA = true
			}
			if s == "Trivy" {
				hasContainer = true
			}
		}

		if hasSAST {
			targetCat = "SAST"
		} else if hasSCA {
			// Attributed to SCA (even if also found by Trivy, per Option A)
			targetCat = "SCA"
		} else if hasContainer {
			targetCat = "Container"
		} else {
			if f.Scanner == "SonarQube" {
				targetCat = "SAST"
			} else if f.Scanner == "OWASP Dependency Check" {
				targetCat = "SCA"
			} else {
				targetCat = "Container"
			}
		}

		switch targetCat {
		case "SAST":
			newSonar.Findings = append(newSonar.Findings, *f)
		case "SCA":
			newDependency.Findings = append(newDependency.Findings, *f)
		case "Container":
			newTrivy.Findings = append(newTrivy.Findings, *f)
		}
	}

	// 3. Recalculate the report severity counts
	recalculateCounts(newSonar)
	recalculateCounts(newDependency)
	recalculateCounts(newTrivy)

	return newSonar, newDependency, newTrivy
}

func recalculateCounts(report *models.ToolReport) {
	report.Counts = models.SeverityCounts{}
	for _, f := range report.Findings {
		switch f.Severity {
		case models.SeverityCritical:
			report.Counts.Critical++
		case models.SeverityHigh:
			report.Counts.High++
		case models.SeverityMedium:
			report.Counts.Medium++
		case models.SeverityLow:
			report.Counts.Low++
		}
	}
	if len(report.Findings) == 0 && report.ScanStatus == models.ScanStatusSuccess {
		report.ScanStatus = models.ScanStatusEmptyValidReport
	}
}
