package history

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateCSVDataset_And_Statistics(t *testing.T) {
	// Validate the repo's existing exports/ files
	rows, err := ValidateCSVDataset("../../exports/pipeline_runs.csv")
	if err != nil {
		t.Fatalf("expected valid exports/pipeline_runs.csv, got: %v", err)
	}
	if rows != 1 {
		t.Errorf("expected 1 row in exports/pipeline_runs.csv, got %d", rows)
	}

	stats, err := ValidateStatisticsJSON("../../exports/statistics.json")
	if err != nil {
		t.Fatalf("expected valid exports/statistics.json, got: %v", err)
	}
	if stats.TotalEvaluations != 1 {
		t.Errorf("expected total_evaluations=1, got %d", stats.TotalEvaluations)
	}

	// Test invalid CSV and JSON cases
	tmpDir := t.TempDir()
	badCSV := filepath.Join(tmpDir, "bad.csv")
	_ = os.WriteFile(badCSV, []byte("id,decision\n1,PASS\n"), 0644)
	if _, err := ValidateCSVDataset(badCSV); err == nil {
		t.Error("expected error for missing required CSV columns")
	}

	badSourceCSV := filepath.Join(tmpDir, "bad_source.csv")
	_ = os.WriteFile(badSourceCSV, []byte(
		"id,environment,sonar_score,dependency_score,trivy_score,overall_score,threshold,decision,critical_count,high_count,medium_count,low_count,data_source\n"+
			"1,production,0,0,0,0,8,PASS,0,0,0,0,fabricated\n"), 0644)
	if _, err := ValidateCSVDataset(badSourceCSV); err == nil {
		t.Error("expected error for invalid data_source")
	}

	badStats := filepath.Join(tmpDir, "bad_stats.json")
	_ = os.WriteFile(badStats, []byte(`{"total_evaluations": 5, "pass_count": 1, "block_count": 1}`), 0644)
	if _, err := ValidateStatisticsJSON(badStats); err == nil {
		t.Error("expected error for inconsistent pass/block/total counts")
	}
}
