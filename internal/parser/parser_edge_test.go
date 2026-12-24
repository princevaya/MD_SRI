package parser

import (
	"math"
	"testing"

	"mdsri-engine/internal/models"
)

func testParserConfig() *models.Config {
	return &models.Config{
		SeverityWeights: models.SeverityWeights{
			Critical: 4.0,
			High:     2.0,
			Medium:   1.0,
			Low:      0.25,
		},
		SeverityBoundaries: models.SeverityBoundaries{
			Critical: 9.0,
			High:     7.0,
			Medium:   4.0,
			Low:      0.1,
		},
		DefaultNumericSeverities: models.DefaultNumericSeverities{
			Critical: 9.5,
			High:     8.0,
			Medium:   5.5,
			Low:      2.0,
		},
	}
}

func TestMapSeverityAndScore_BoundariesAndErrors(t *testing.T) {
	cfg := testParserConfig()

	if _, _, _, err := MapSeverityAndScore("HIGH", nil, nil); err == nil {
		t.Fatal("expected error for nil config")
	}

	// Boundary numeric scores
	zero := 0.0
	band, score, _, err := MapSeverityAndScore("", &zero, cfg)
	if err != nil || band != models.SeverityLow || score != 0.0 {
		t.Errorf("score 0.0: got (%s, %v, %v)", band, score, err)
	}

	ten := 10.0
	band, score, _, err = MapSeverityAndScore("", &ten, cfg)
	if err != nil || band != models.SeverityCritical || score != 10.0 {
		t.Errorf("score 10.0: got (%s, %v, %v)", band, score, err)
	}

	for _, invalid := range []float64{-0.1, 10.1, math.NaN(), math.Inf(1)} {
		v := invalid
		if _, _, _, err := MapSeverityAndScore("", &v, cfg); err == nil {
			t.Errorf("expected error for invalid numeric score %v", invalid)
		}
	}

	if _, _, _, err := MapSeverityAndScore("WEIRD_LEVEL", nil, cfg); err == nil {
		t.Error("expected error for unknown severity string")
	}
}

func TestParsers_MalformedAndMissingFiles(t *testing.T) {
	cfg := testParserConfig()

	if _, err := ParseSonarQube("does-not-exist.json", cfg); err == nil {
		t.Error("expected error for missing SonarQube file")
	}
	if _, err := ParseDependencyCheck("does-not-exist.json", cfg); err == nil {
		t.Error("expected error for missing DependencyCheck file")
	}
	if _, err := ParseTrivy("does-not-exist.json", cfg); err == nil {
		t.Error("expected error for missing Trivy file")
	}

	if _, err := ParseSonarQubeBytes([]byte("{bad json"), cfg); err == nil {
		t.Error("expected error for malformed SonarQube JSON")
	}
	if _, err := ParseDependencyCheckJSONBytes([]byte("{bad json"), cfg); err == nil {
		t.Error("expected error for malformed DependencyCheck JSON")
	}
	if _, err := ParseDependencyCheckXMLBytes([]byte("<analysis><unclosed>"), cfg); err == nil {
		t.Error("expected error for malformed DependencyCheck XML")
	}
	if _, err := ParseDependencyCheckBytes([]byte("   plain text"), cfg); err == nil {
		t.Error("expected error for unknown DependencyCheck format")
	}
	if _, err := ParseTrivyBytes([]byte("{bad json"), cfg); err == nil {
		t.Error("expected error for malformed Trivy JSON")
	}
}

func TestParsers_EmptyValidReports(t *testing.T) {
	cfg := testParserConfig()

	sonarRep, err := ParseSonarQubeBytes([]byte(`{"issues": []}`), cfg)
	if err != nil || sonarRep.ScanStatus != models.ScanStatusEmptyValidReport {
		t.Errorf("expected EMPTY_VALID_REPORT for SonarQube, got (%v, %v)", sonarRep, err)
	}

	depJSONRep, err := ParseDependencyCheckBytes([]byte(`{"dependencies": []}`), cfg)
	if err != nil || depJSONRep.ScanStatus != models.ScanStatusEmptyValidReport {
		t.Errorf("expected EMPTY_VALID_REPORT for DepCheck JSON, got (%v, %v)", depJSONRep, err)
	}

	depXMLRep, err := ParseDependencyCheckBytes([]byte(`<analysis><dependencies></dependencies></analysis>`), cfg)
	if err != nil || depXMLRep.ScanStatus != models.ScanStatusEmptyValidReport {
		t.Errorf("expected EMPTY_VALID_REPORT for DepCheck XML, got (%v, %v)", depXMLRep, err)
	}

	trivyRep, err := ParseTrivyBytes([]byte(`{"Results": []}`), cfg)
	if err != nil || trivyRep.ScanStatus != models.ScanStatusEmptyValidReport {
		t.Errorf("expected EMPTY_VALID_REPORT for Trivy, got (%v, %v)", trivyRep, err)
	}
}

func TestParseDependencyCheckXML_CVSSAndSeverities(t *testing.T) {
	cfg := testParserConfig()
	xmlData := []byte(`
	<analysis>
		<dependencies>
			<dependency>
				<fileName>lib-1.2.3.jar</fileName>
				<packagePath>pkg:maven/org.example/lib@1.2.3</packagePath>
				<vulnerabilities>
					<vulnerability>
						<name>CVE-2024-0001</name>
						<severity>UNKNOWN</severity>
						<cvssV2><score>5.0</score></cvssV2>
					</vulnerability>
				</vulnerabilities>
			</dependency>
		</dependencies>
	</analysis>`)

	rep, err := ParseDependencyCheckBytes(xmlData, cfg)
	if err != nil {
		t.Fatalf("unexpected XML parse error: %v", err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(rep.Findings))
	}
	if rep.Findings[0].Severity != models.SeverityMedium {
		t.Errorf("expected MEDIUM from cvssV2=5.0, got %s", rep.Findings[0].Severity)
	}
	if rep.Findings[0].Package != "org.example/lib" || rep.Findings[0].Version != "1.2.3" {
		t.Errorf("unexpected package/version: %s / %s", rep.Findings[0].Package, rep.Findings[0].Version)
	}
}

func TestExtractTrivyCVSS_Priority(t *testing.T) {
	cvss := map[string]trivyCvssData{
		"redhat": {V3Score: 6.5},
		"ghsa":   {V3Score: 7.5},
		"nvd":    {V3Score: 9.8},
	}
	score := extractTrivyCVSS(cvss)
	if score == nil || *score != 9.8 {
		t.Errorf("expected NVD priority 9.8, got %v", score)
	}

	other := map[string]trivyCvssData{
		"ubuntu": {V2Score: 4.3},
	}
	score2 := extractTrivyCVSS(other)
	if score2 == nil || *score2 != 4.3 {
		t.Errorf("expected fallback V2Score 4.3, got %v", score2)
	}
}

func TestParsePackageAndVersion(t *testing.T) {
	pkg, ver := ParsePackageAndVersion("lodash-4.17.20.tgz", "pkg:npm/lodash@4.17.20")
	if pkg != "lodash" || ver != "4.17.20" {
		t.Errorf("purl parse failed: got %s @ %s", pkg, ver)
	}

	pkg2, ver2 := ParsePackageAndVersion("jackson-databind-2.13.4.jar", "")
	if pkg2 != "jackson-databind" || ver2 != "2" {
		t.Errorf("filename parse failed: got %s @ %s", pkg2, ver2)
	}

	pkg3, ver3 := ParsePackageAndVersion("plainlib", "")
	if pkg3 != "plainlib" || ver3 != "" {
		t.Errorf("plain parse failed: got %s @ %s", pkg3, ver3)
	}
}
