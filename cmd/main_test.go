package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_VersionHelpAndUnknown(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"version"}, &out); code != 0 {
		t.Errorf("expected exit 0 for version, got %d", code)
	}
	if !strings.Contains(out.String(), "mdsri-engine version") {
		t.Errorf("unexpected version output: %s", out.String())
	}

	out.Reset()
	if code := run([]string{"help"}, &out); code != 0 {
		t.Errorf("expected exit 0 for help, got %d", code)
	}

	out.Reset()
	if code := run([]string{}, &out); code != 1 {
		t.Errorf("expected exit 1 for missing args, got %d", code)
	}

	out.Reset()
	if code := run([]string{"unknown-cmd"}, &out); code != 1 {
		t.Errorf("expected exit 1 for unknown command, got %d", code)
	}
}

func TestCLI_EvaluateAndExport(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test.db")
	outJSON := filepath.Join(tmpDir, "report.json")

	// Clean up archive created by history.Service in CWD
	t.Cleanup(func() {
		_ = os.RemoveAll("reports/CLI-Test-Project")
	})

	sonarPath := filepath.Join(tmpDir, "sonar.json")
	depPath := filepath.Join(tmpDir, "dep.json")
	trivyPath := filepath.Join(tmpDir, "trivy.json")

	_ = os.WriteFile(sonarPath, []byte(`{"issues": []}`), 0644)
	_ = os.WriteFile(depPath, []byte(`{"dependencies": []}`), 0644)
	_ = os.WriteFile(trivyPath, []byte(`{"Results": []}`), 0644)

	var out bytes.Buffer

	// 1. PASS -> exit 0
	code := run([]string{
		"evaluate",
		"--env", "production",
		"--project", "CLI-Test-Project",
		"--config", "../configs/config.yaml",
		"--db", dbPath,
		"--out", outJSON,
		"--sonar", sonarPath,
		"--dependency", depPath,
		"--trivy", trivyPath,
	}, &out)
	if code != 0 {
		t.Fatalf("expected exit 0 (PASS), got %d", code)
	}

	// 2. Missing required scan -> EVALUATION_ERROR -> exit 2
	codeErr := run([]string{
		"evaluate",
		"--env", "production",
		"--project", "CLI-Test-Project",
		"--config", "../configs/config.yaml",
		"--db", dbPath,
		"--out", outJSON,
		"--sonar", sonarPath,
	}, &out)
	if codeErr != 2 {
		t.Fatalf("expected exit 2 (EVALUATION_ERROR), got %d", codeErr)
	}

	// 3. Critical finding -> BLOCK -> exit 1
	critTrivy := filepath.Join(tmpDir, "trivy-crit.json")
	_ = os.WriteFile(critTrivy, []byte(`{
		"Results": [{
			"Target": "app:1.0",
			"Vulnerabilities": [{
				"VulnerabilityID": "CVE-2024-9999",
				"PkgName": "openssl",
				"InstalledVersion": "1.0.0",
				"Severity": "CRITICAL"
			}]
		}]
	}`), 0644)

	codeBlock := run([]string{
		"evaluate",
		"--env", "production",
		"--project", "CLI-Test-Project",
		"--config", "../configs/config.yaml",
		"--db", dbPath,
		"--out", outJSON,
		"--sonar", sonarPath,
		"--dependency", depPath,
		"--trivy", critTrivy,
	}, &out)
	if codeBlock != 1 {
		t.Fatalf("expected exit 1 (BLOCK), got %d", codeBlock)
	}

	// 4. Invalid config -> exit 2
	codeCfg := run([]string{
		"evaluate",
		"--config", "nonexistent.yaml",
	}, &out)
	if codeCfg != 2 {
		t.Fatalf("expected exit 2 for missing config, got %d", codeCfg)
	}

	// 5. Export CSV & Statistics
	csvOut := filepath.Join(tmpDir, "runs.csv")
	statsOut := filepath.Join(tmpDir, "stats.json")
	if code := run([]string{"export", "csv", "--db", dbPath, "--out", csvOut}, &out); code != 0 {
		t.Errorf("expected exit 0 for export csv, got %d", code)
	}
	if code := run([]string{"export", "statistics", "--db", dbPath, "--out", statsOut}, &out); code != 0 {
		t.Errorf("expected exit 0 for export statistics, got %d", code)
	}
	if code := run([]string{"export", "invalid", "--db", dbPath}, &out); code != 1 {
		t.Errorf("expected exit 1 for invalid export subcommand, got %d", code)
	}
}
