package utils

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"mdsri-engine/internal/models"
)

func validBaseConfig() *models.Config {
	return &models.Config{
		SeverityWeights: models.SeverityWeights{
			Critical: 4.0,
			High:     2.0,
			Medium:   1.0,
			Low:      0.25,
		},
		CategoryWeights: models.CategoryWeights{
			SAST:      0.30,
			SCA:       0.30,
			Container: 0.40,
		},
		Environments: map[string]models.EnvPolicy{
			"development": {Threshold: 20.0},
			"testing":     {Threshold: 15.0},
			"staging":     {Threshold: 12.0},
			"production":  {Threshold: 8.0},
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
		RequiredScanDimensions: []string{"sast", "sca", "container"},
	}
}

func TestLoadConfig_ValidRepoConfig(t *testing.T) {
	cfg, err := LoadConfig("../../configs/config.yaml")
	if err != nil {
		t.Fatalf("expected valid config.yaml, got error: %v", err)
	}
	if cfg.CategoryWeights.SAST != 0.30 {
		t.Errorf("expected SAST weight 0.30, got %v", cfg.CategoryWeights.SAST)
	}
}

func TestLoadConfig_Errors(t *testing.T) {
	if _, err := LoadConfig("nonexistent-config.yaml"); err == nil {
		t.Fatal("expected error for missing config file")
	}

	tmpDir := t.TempDir()
	badYAML := filepath.Join(tmpDir, "bad.yaml")
	if err := os.WriteFile(badYAML, []byte(":::not_yaml::: ["), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(badYAML); err == nil {
		t.Fatal("expected error for malformed YAML")
	}

	invalidWeights := filepath.Join(tmpDir, "invalid.yaml")
	if err := os.WriteFile(invalidWeights, []byte("category_weights:\n  sast: 0.5\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(invalidWeights); err == nil {
		t.Fatal("expected error for invalid config semantics")
	}
}

func TestValidateConfig_Cases(t *testing.T) {
	if err := ValidateConfig(nil); err == nil {
		t.Error("expected error for nil config")
	}

	cases := []struct {
		name   string
		mutate func(*models.Config)
	}{
		{
			name:   "empty environments",
			mutate: func(c *models.Config) { c.Environments = nil },
		},
		{
			name:   "negative threshold",
			mutate: func(c *models.Config) { c.Environments["production"] = models.EnvPolicy{Threshold: -1} },
		},
		{
			name:   "NaN threshold",
			mutate: func(c *models.Config) { c.Environments["production"] = models.EnvPolicy{Threshold: math.NaN()} },
		},
		{
			name:   "category weights do not sum to 1",
			mutate: func(c *models.Config) { c.CategoryWeights.SAST = 0.9 },
		},
		{
			name:   "negative severity weight",
			mutate: func(c *models.Config) { c.SeverityWeights.Low = -0.1 },
		},
		{
			name:   "boundaries out of range",
			mutate: func(c *models.Config) { c.SeverityBoundaries.Critical = 11.0 },
		},
		{
			name:   "boundaries misordered",
			mutate: func(c *models.Config) { c.SeverityBoundaries.High = 9.5 },
		},
		{
			name:   "default critical out of range",
			mutate: func(c *models.Config) { c.DefaultNumericSeverities.Critical = 8.5 },
		},
		{
			name:   "default high out of range",
			mutate: func(c *models.Config) { c.DefaultNumericSeverities.High = 9.0 },
		},
		{
			name:   "default medium out of range",
			mutate: func(c *models.Config) { c.DefaultNumericSeverities.Medium = 7.0 },
		},
		{
			name:   "default low out of range",
			mutate: func(c *models.Config) { c.DefaultNumericSeverities.Low = 4.0 },
		},
		{
			name:   "invalid required scan dimension",
			mutate: func(c *models.Config) { c.RequiredScanDimensions = []string{"dast"} },
		},
		{
			name: "empty required scan dimensions without opt-in",
			mutate: func(c *models.Config) {
				c.RequiredScanDimensions = nil
				c.AllowEmptyRequiredDimensions = false
			},
		},
		{
			name: "invalid environment hierarchy",
			mutate: func(c *models.Config) {
				c.Environments["development"] = models.EnvPolicy{Threshold: 5.0}
				c.Environments["production"] = models.EnvPolicy{Threshold: 10.0}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBaseConfig()
			tc.mutate(cfg)
			if err := ValidateConfig(cfg); err == nil {
				t.Errorf("expected validation error for %s", tc.name)
			}
		})
	}

	t.Run("valid config with custom env and empty dims opt-in", func(t *testing.T) {
		cfg := validBaseConfig()
		cfg.Environments["qa"] = models.EnvPolicy{Threshold: 14.0}
		cfg.RequiredScanDimensions = nil
		cfg.AllowEmptyRequiredDimensions = true
		if err := ValidateConfig(cfg); err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})
}

func TestLoadEnv(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origDir) }()

	tmpDir := t.TempDir()
	envContent := "# comment\nMDSRI_TEST_KEY_1=value1\nMDSRI_TEST_KEY_2=\"quoted value\"\nINVALID_LINE\n"
	if err := os.WriteFile(filepath.Join(tmpDir, ".env"), []byte(envContent), 0644); err != nil {
		t.Fatal(err)
	}

	if err := os.Chdir(tmpDir); err != nil {
		t.Fatal(err)
	}

	t.Setenv("MDSRI_TEST_KEY_1", "")
	t.Setenv("MDSRI_TEST_KEY_2", "")
	LoadEnv()

	if got := os.Getenv("MDSRI_TEST_KEY_1"); got != "value1" {
		t.Errorf("expected value1, got %q", got)
	}
	if got := os.Getenv("MDSRI_TEST_KEY_2"); got != "quoted value" {
		t.Errorf("expected quoted value, got %q", got)
	}
}
