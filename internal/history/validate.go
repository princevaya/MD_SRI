package history

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"

	"mdsri-engine/internal/models"
)

var validDecisions = map[string]bool{
	"PASS":             true,
	"BLOCK":            true,
	"EVALUATION_ERROR": true,
}

var validDataSources = map[string]bool{
	"real":      true,
	"synthetic": true,
	"demo":      true,
	"test":      true,
	"unknown":   true,
	"":          true,
}

// ValidateCSVDataset validates an exported pipeline_runs CSV file for schema and value integrity.
func ValidateCSVDataset(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("failed to open CSV dataset: %w", err)
	}
	defer f.Close()

	reader := csv.NewReader(f)
	header, err := reader.Read()
	if err != nil {
		return 0, fmt.Errorf("failed to read CSV header: %w", err)
	}

	colIndex := make(map[string]int, len(header))
	for i, col := range header {
		colIndex[col] = i
	}

	requiredCols := []string{
		"id", "environment", "sonar_score", "dependency_score", "trivy_score",
		"overall_score", "threshold", "decision", "critical_count", "high_count",
		"medium_count", "low_count",
	}
	for _, req := range requiredCols {
		if _, ok := colIndex[req]; !ok {
			return 0, fmt.Errorf("missing required CSV column: %s", req)
		}
	}

	rows := 0
	for {
		rec, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return rows, fmt.Errorf("CSV parse error on row %d: %w", rows+1, err)
		}
		rows++

		decision := rec[colIndex["decision"]]
		if !validDecisions[decision] {
			return rows, fmt.Errorf("row %d: invalid decision %q", rows, decision)
		}

		if idx, ok := colIndex["data_source"]; ok {
			if !validDataSources[rec[idx]] {
				return rows, fmt.Errorf("row %d: invalid data_source %q", rows, rec[idx])
			}
		}

		for _, numCol := range []string{"sonar_score", "dependency_score", "trivy_score", "overall_score", "threshold"} {
			val, err := strconv.ParseFloat(rec[colIndex[numCol]], 64)
			if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val < 0 {
				return rows, fmt.Errorf("row %d: invalid numeric value for %s: %q", rows, numCol, rec[colIndex[numCol]])
			}
		}

		for _, intCol := range []string{"critical_count", "high_count", "medium_count", "low_count"} {
			val, err := strconv.Atoi(rec[colIndex[intCol]])
			if err != nil || val < 0 {
				return rows, fmt.Errorf("row %d: invalid non-negative integer for %s: %q", rows, intCol, rec[colIndex[intCol]])
			}
		}
	}

	return rows, nil
}

// ValidateStatisticsJSON validates an exported statistics.json file for schema and invariant consistency.
func ValidateStatisticsJSON(path string) (*models.Statistics, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read statistics JSON: %w", err)
	}

	var stats models.Statistics
	if err := json.Unmarshal(data, &stats); err != nil {
		return nil, fmt.Errorf("failed to unmarshal statistics JSON: %w", err)
	}

	if stats.TotalEvaluations < 0 || stats.PassCount < 0 || stats.BlockCount < 0 {
		return nil, fmt.Errorf("evaluation counts cannot be negative")
	}
	if stats.PassCount+stats.BlockCount != stats.TotalEvaluations {
		return nil, fmt.Errorf("pass_count (%d) + block_count (%d) != total_evaluations (%d)",
			stats.PassCount, stats.BlockCount, stats.TotalEvaluations)
	}
	return &stats, nil
}
