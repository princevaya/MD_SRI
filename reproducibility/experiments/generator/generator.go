package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
)

type SonarIssue struct {
	Key       string `json:"key"`
	Rule      string `json:"rule"`
	Severity  string `json:"severity"`
	Component string `json:"component"`
	Message   string `json:"message"`
	Type      string `json:"type"`
	Line      int    `json:"line"`
}

type SonarResponse struct {
	Issues []SonarIssue `json:"issues"`
}

type DepCvssV3 struct {
	BaseScore float64 `json:"baseScore"`
}

type DepVulnerability struct {
	Name        string     `json:"name"`
	Severity    string     `json:"severity"`
	Description string     `json:"description"`
	CvssV3      *DepCvssV3 `json:"cvssv3"`
}

type DepPackage struct {
	ID string `json:"id"`
}

type DepDependency struct {
	FileName        string             `json:"fileName"`
	Packages        []DepPackage       `json:"packages"`
	Vulnerabilities []DepVulnerability `json:"vulnerabilities"`
}

type DepResponse struct {
	Dependencies []DepDependency `json:"dependencies"`
}

type TrivyCvssData struct {
	V3Score float64 `json:"V3Score"`
}

type TrivyVulnerability struct {
	VulnerabilityID  string                   `json:"VulnerabilityID"`
	PkgName          string                   `json:"PkgName"`
	InstalledVersion string                   `json:"InstalledVersion"`
	Severity         string                   `json:"Severity"`
	Title            string                   `json:"Title"`
	Description      string                   `json:"Description"`
	CVSS             map[string]TrivyCvssData `json:"CVSS"`
}

type TrivyResult struct {
	Target          string               `json:"Target"`
	Vulnerabilities []TrivyVulnerability `json:"Vulnerabilities"`
}

type TrivyResponse struct {
	Results []TrivyResult `json:"Results"`
}

type BuildMetadata struct {
	BuildID      string  `json:"build_id"`
	Seed         int     `json:"seed"`
	Category     string  `json:"category"`
	LOC          float64 `json:"loc"`
	Dependencies float64 `json:"dependencies"`
	Containers   float64 `json:"containers"`
	SonarPath    string  `json:"sonar_path"`
	DepPath      string  `json:"dep_path"`
	TrivyPath    string  `json:"trivy_path"`
}

func main() {
	fmt.Println("Generating 500 deterministic, balanced builds...")

	seeds := []int{42, 123, 456, 789, 2026}
	buildsDir := filepath.Join("reproducibility", "data", "builds")
	_ = os.MkdirAll(buildsDir, 0755)

	var allBuilds []BuildMetadata

	for _, seed := range seeds {
		r := rand.New(rand.NewSource(int64(seed)))

		for i := 1; i <= 100; i++ {
			buildID := fmt.Sprintf("build_%d_%d", seed, i)

			// Determine Category to prevent extreme class imbalance
			var category string
			var critSonar, highSonar, medSonar, lowSonar int
			var critDep, highDep, medDep, lowDep int
			var critTrivy, highTrivy, medTrivy, lowTrivy int
			var forceExploitable bool

			switch {
			case i <= 20:
				category = "Secure"
				// Low/no findings, none exploitable
				lowSonar = r.Intn(2)
				lowDep = r.Intn(2)
				lowTrivy = r.Intn(2)
			case i <= 40:
				category = "Low-Risk"
				// A few medium/low, none exploitable
				medSonar = r.Intn(2)
				medDep = r.Intn(2)
				medTrivy = r.Intn(2)
				lowSonar = r.Intn(3)
				lowDep = r.Intn(3)
				lowTrivy = r.Intn(3)
			case i <= 60:
				category = "Boundary-Risk"
				// Right around the thresholds, randomly exploitable
				if r.Float64() > 0.5 {
					highSonar = 1
					forceExploitable = r.Float64() > 0.5
				} else {
					medSonar = 2
					medDep = 2
				}
			case i <= 80:
				category = "Moderate-Risk"
				// 1-2 high findings, none exploitable
				highSonar = 1 + r.Intn(2)
				highDep = r.Intn(2)
				highTrivy = r.Intn(2)
			default:
				category = "High-Risk"
				// Multiple severe findings, at least 1 exploitable
				critSonar = r.Intn(2)
				critDep = r.Intn(2)
				critTrivy = 1 + r.Intn(2)
				highSonar = 1 + r.Intn(3)
				highDep = 1 + r.Intn(3)
				forceExploitable = true
			}

			// Generate scale metrics deterministically using the seed-based PRNG
			loc := 1000.0 + r.Float64()*499000.0
			deps := 10.0 + r.Float64()*490.0
			containers := 1.0 + float64(r.Intn(5))

			// Helper to assign exploitability
			getDesc := func(base string) string {
				isExpl := false
				if forceExploitable {
					isExpl = true
					// Turn off forceExploitable so only one or a few findings are marked exploitable
					forceExploitable = false
				} else {
					// Random chance of exploitability (independent of severity class)
					isExpl = r.Float64() < 0.15
				}
				if isExpl {
					return fmt.Sprintf("%s [EXPLOITABLE: true]", base)
				}
				return fmt.Sprintf("%s [EXPLOITABLE: false]", base)
			}

			// 1. Generate SonarQube Report
			sonarResp := SonarResponse{Issues: []SonarIssue{}}
			for j := 0; j < critSonar; j++ {
				sonarResp.Issues = append(sonarResp.Issues, SonarIssue{
					Key:  fmt.Sprintf("sonar-%s-crit-%d", buildID, j),
					Rule: "squid:S3001", Severity: "BLOCKER", Type: "VULNERABILITY",
					Component: "src/main/App.java", Message: getDesc("Critical SAST issue"), Line: 10 + j,
				})
			}
			for j := 0; j < highSonar; j++ {
				sonarResp.Issues = append(sonarResp.Issues, SonarIssue{
					Key:  fmt.Sprintf("sonar-%s-high-%d", buildID, j),
					Rule: "squid:S3002", Severity: "CRITICAL", Type: "VULNERABILITY",
					Component: "src/main/App.go", Message: getDesc("High SAST issue"), Line: 100 + j,
				})
			}
			for j := 0; j < medSonar; j++ {
				sonarResp.Issues = append(sonarResp.Issues, SonarIssue{
					Key:  fmt.Sprintf("sonar-%s-med-%d", buildID, j),
					Rule: "squid:S3003", Severity: "MAJOR", Type: "VULNERABILITY",
					Component: "src/main/App.py", Message: getDesc("Medium SAST issue"), Line: 200 + j,
				})
			}
			for j := 0; j < lowSonar; j++ {
				sonarResp.Issues = append(sonarResp.Issues, SonarIssue{
					Key:  fmt.Sprintf("sonar-%s-low-%d", buildID, j),
					Rule: "squid:S3004", Severity: "MINOR", Type: "VULNERABILITY",
					Component: "src/main/App.ts", Message: getDesc("Low SAST issue"), Line: 300 + j,
				})
			}

			// 2. Generate Dependency Check Report
			depResp := DepResponse{Dependencies: []DepDependency{}}
			totDep := critDep + highDep + medDep + lowDep
			if totDep > 0 {
				dependencyMap := make(map[string]*DepDependency)
				for j := 0; j < critDep; j++ {
					fileName := fmt.Sprintf("lib-%d.jar", j%5)
					d, ok := dependencyMap[fileName]
					if !ok {
						d = &DepDependency{
							FileName: fileName,
							Packages: []DepPackage{{ID: fmt.Sprintf("pkg:maven/lib-%d@1.0.0", j%5)}},
						}
						dependencyMap[fileName] = d
					}
					d.Vulnerabilities = append(d.Vulnerabilities, DepVulnerability{
						Name:     fmt.Sprintf("CVE-2026-%s-dep-crit-%d", buildID, j),
						Severity: "CRITICAL", Description: getDesc("Critical library issue"),
						CvssV3: &DepCvssV3{BaseScore: 9.5},
					})
				}
				for j := 0; j < highDep; j++ {
					fileName := fmt.Sprintf("lib-%d.jar", (j+2)%5)
					d, ok := dependencyMap[fileName]
					if !ok {
						d = &DepDependency{
							FileName: fileName,
							Packages: []DepPackage{{ID: fmt.Sprintf("pkg:maven/lib-%d@1.0.0", (j+2)%5)}},
						}
						dependencyMap[fileName] = d
					}
					d.Vulnerabilities = append(d.Vulnerabilities, DepVulnerability{
						Name:     fmt.Sprintf("CVE-2026-%s-dep-high-%d", buildID, j),
						Severity: "HIGH", Description: getDesc("High library issue"),
						CvssV3: &DepCvssV3{BaseScore: 8.0},
					})
				}
				for j := 0; j < medDep; j++ {
					fileName := fmt.Sprintf("lib-%d.jar", (j+4)%5)
					d, ok := dependencyMap[fileName]
					if !ok {
						d = &DepDependency{
							FileName: fileName,
							Packages: []DepPackage{{ID: fmt.Sprintf("pkg:maven/lib-%d@1.0.0", (j+4)%5)}},
						}
						dependencyMap[fileName] = d
					}
					d.Vulnerabilities = append(d.Vulnerabilities, DepVulnerability{
						Name:     fmt.Sprintf("CVE-2026-%s-dep-med-%d", buildID, j),
						Severity: "MEDIUM", Description: getDesc("Medium library issue"),
						CvssV3: &DepCvssV3{BaseScore: 5.5},
					})
				}
				for j := 0; j < lowDep; j++ {
					fileName := fmt.Sprintf("lib-%d.jar", j%5)
					d, ok := dependencyMap[fileName]
					if !ok {
						d = &DepDependency{
							FileName: fileName,
							Packages: []DepPackage{{ID: fmt.Sprintf("pkg:maven/lib-%d@1.0.0", j%5)}},
						}
						dependencyMap[fileName] = d
					}
					d.Vulnerabilities = append(d.Vulnerabilities, DepVulnerability{
						Name:     fmt.Sprintf("CVE-2026-%s-dep-low-%d", buildID, j),
						Severity: "LOW", Description: getDesc("Low library issue"),
						CvssV3: &DepCvssV3{BaseScore: 2.0},
					})
				}
				for _, d := range dependencyMap {
					depResp.Dependencies = append(depResp.Dependencies, *d)
				}
			}

			// 3. Generate Trivy Report
			trivyResp := TrivyResponse{Results: []TrivyResult{}}
			totTrivy := critTrivy + highTrivy + medTrivy + lowTrivy
			if totTrivy > 0 {
				resultMap := make(map[string]*TrivyResult)
				for j := 0; j < critTrivy; j++ {
					target := fmt.Sprintf("container-image-%d", j%2)
					res, ok := resultMap[target]
					if !ok {
						res = &TrivyResult{Target: target, Vulnerabilities: []TrivyVulnerability{}}
						resultMap[target] = res
					}
					res.Vulnerabilities = append(res.Vulnerabilities, TrivyVulnerability{
						VulnerabilityID: fmt.Sprintf("CVE-2026-%s-trivy-crit-%d", buildID, j),
						PkgName:         fmt.Sprintf("pkg-%d", j), InstalledVersion: "1.0.0",
						Severity: "CRITICAL", Title: "Crit container issue", Description: getDesc("Crit"),
						CVSS: map[string]TrivyCvssData{"nvd": {V3Score: 9.5}},
					})
				}
				for j := 0; j < highTrivy; j++ {
					target := fmt.Sprintf("container-image-%d", (j+1)%2)
					res, ok := resultMap[target]
					if !ok {
						res = &TrivyResult{Target: target, Vulnerabilities: []TrivyVulnerability{}}
						resultMap[target] = res
					}
					res.Vulnerabilities = append(res.Vulnerabilities, TrivyVulnerability{
						VulnerabilityID: fmt.Sprintf("CVE-2026-%s-trivy-high-%d", buildID, j),
						PkgName:         fmt.Sprintf("pkg-%d", j+10), InstalledVersion: "1.0.0",
						Severity: "HIGH", Title: "High container issue", Description: getDesc("High"),
						CVSS: map[string]TrivyCvssData{"nvd": {V3Score: 8.0}},
					})
				}
				for j := 0; j < medTrivy; j++ {
					target := fmt.Sprintf("container-image-%d", j%2)
					res, ok := resultMap[target]
					if !ok {
						res = &TrivyResult{Target: target, Vulnerabilities: []TrivyVulnerability{}}
						resultMap[target] = res
					}
					res.Vulnerabilities = append(res.Vulnerabilities, TrivyVulnerability{
						VulnerabilityID: fmt.Sprintf("CVE-2026-%s-trivy-med-%d", buildID, j),
						PkgName:         fmt.Sprintf("pkg-%d", j+20), InstalledVersion: "1.0.0",
						Severity: "MEDIUM", Title: "Med container issue", Description: getDesc("Med"),
						CVSS: map[string]TrivyCvssData{"nvd": {V3Score: 5.5}},
					})
				}
				for j := 0; j < lowTrivy; j++ {
					target := fmt.Sprintf("container-image-%d", (j+1)%2)
					res, ok := resultMap[target]
					if !ok {
						res = &TrivyResult{Target: target, Vulnerabilities: []TrivyVulnerability{}}
						resultMap[target] = res
					}
					res.Vulnerabilities = append(res.Vulnerabilities, TrivyVulnerability{
						VulnerabilityID: fmt.Sprintf("CVE-2026-%s-trivy-low-%d", buildID, j),
						PkgName:         fmt.Sprintf("pkg-%d", j+30), InstalledVersion: "1.0.0",
						Severity: "LOW", Title: "Low container issue", Description: getDesc("Low"),
						CVSS: map[string]TrivyCvssData{"nvd": {V3Score: 2.0}},
					})
				}
				for _, res := range resultMap {
					trivyResp.Results = append(trivyResp.Results, *res)
				}
			}

			// Write reports to disk
			sonarPath := filepath.Join(buildsDir, fmt.Sprintf("%s_sast.json", buildID))
			depPath := filepath.Join(buildsDir, fmt.Sprintf("%s_sca.json", buildID))
			trivyPath := filepath.Join(buildsDir, fmt.Sprintf("%s_container.json", buildID))

			writeJSON(sonarPath, sonarResp)
			writeJSON(depPath, depResp)
			writeJSON(trivyPath, trivyResp)

			allBuilds = append(allBuilds, BuildMetadata{
				BuildID:      buildID,
				Seed:         seed,
				Category:     category,
				LOC:          loc,
				Dependencies: deps,
				Containers:   containers,
				SonarPath:    sonarPath,
				DepPath:      depPath,
				TrivyPath:    trivyPath,
			})
		}
	}

	// Write master metadata index file
	metadataPath := filepath.Join("reproducibility", "data", "builds_metadata.json")
	writeJSON(metadataPath, allBuilds)

	fmt.Printf("Successfully generated %d balanced builds. Metadata saved to %s\n", len(allBuilds), metadataPath)
}

func writeJSON(path string, val interface{}) {
	data, _ := json.MarshalIndent(val, "", "  ")
	_ = os.WriteFile(path, data, 0644)
}
