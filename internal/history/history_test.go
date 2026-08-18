package history

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mdsri-engine/internal/models"
)

func TestHistory_SaveEvaluation(t *testing.T) {
	// Clean up reports dir generated during test
	defer os.RemoveAll("reports")

	// Init in-memory DB
	db, err := InitDB("file:mem_save_eval?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	repo := NewGORMRepository(db)
	service := NewService(repo)

	// Create test result
	result := &models.EvaluationResult{
		Project:      "Test-Project-History",
		Environment:  "testing",
		Timestamp:    time.Now(),
		OverallScore: 4.5,
		Threshold:    10.0,
		Decision:     "PASS",
		Reason:       "Testing overall score is fine",
		SonarReport: models.ToolReport{
			ToolName: "SonarQube",
			Category: "SAST",
			Counts: models.SeverityCounts{
				High: 2,
			},
		},
		Metrics: models.MetricsSummary{
			SASTScore:      2.0,
			SCAScore:       1.0,
			ContainerScore: 1.5,
			Counts: models.Counts{
				High: 2,
			},
		},
		ExecutionTimeMs: 12,
	}

	repoMeta := models.RepoMetadata{
		Repository: stringPtr("git@github.com:test/repo.git"),
		CommitHash: stringPtr("abcdef0123456789"),
		Branch:     stringPtr("main"),
		CommitDate: stringPtr("2026-08-02"),
	}

	weights := models.CategoryWeights{
		SAST:      0.3,
		SCA:       0.3,
		Container: 0.4,
	}

	sonarRaw := []byte(`{"issues": [{"key": "123", "rule": "r1", "severity": "CRITICAL"}]}`)
	depRaw := []byte(`{"dependencies": []}`)
	trivyRaw := []byte(`{"Results": []}`)

	// Save evaluation asynchronously
	service.SaveEvaluation(result, repoMeta, weights, sonarRaw, depRaw, trivyRaw)

	// Wait for async write to finish
	service.Wait()

	// Verify database record
	runs, err := repo.GetAll()
	if err != nil {
		t.Fatalf("GetAll failed: %v", err)
	}

	if len(runs) != 1 {
		t.Fatalf("Expected 1 run, got %d", len(runs))
	}

	run := runs[0]
	if *run.Repository != "git@github.com:test/repo.git" {
		t.Errorf("Expected repository 'git@github.com:test/repo.git', got '%s'", *run.Repository)
	}
	if *run.CommitHash != "abcdef0123456789" {
		t.Errorf("Expected commit_hash 'abcdef0123456789', got '%s'", *run.CommitHash)
	}
	if run.OverallScore != 4.5 {
		t.Errorf("Expected overall_score 4.5, got %f", run.OverallScore)
	}
	if run.Decision != "PASS" {
		t.Errorf("Expected decision 'PASS', got '%s'", run.Decision)
	}

	// Verify reports archiving
	archivePath := filepath.Join("reports", "Test-Project-History", "abcdef0123456789")
	if _, err := os.Stat(archivePath); os.IsNotExist(err) {
		t.Fatalf("Expected archive directory to exist at '%s'", archivePath)
	}

	// Read archived files
	sonarBytes, err := os.ReadFile(filepath.Join(archivePath, "sonar.json"))
	if err != nil {
		t.Fatalf("Failed to read archived sonar.json: %v", err)
	}
	if string(sonarBytes) != string(sonarRaw) {
		t.Errorf("Archived sonar.json does not match input")
	}

	evalBytes, err := os.ReadFile(filepath.Join(archivePath, "evaluation.json"))
	if err != nil {
		t.Fatalf("Failed to read archived evaluation.json: %v", err)
	}

	var archivedResult models.EvaluationResult
	if err := json.Unmarshal(evalBytes, &archivedResult); err != nil {
		t.Fatalf("Failed to unmarshal archived evaluation.json: %v", err)
	}
	if archivedResult.Project != result.Project {
		t.Errorf("Archived evaluation result project name mismatch: expected '%s', got '%s'", result.Project, archivedResult.Project)
	}
}

func TestHistory_CollisionHandling(t *testing.T) {
	defer os.RemoveAll("reports")

	db, _ := InitDB("file:mem_collision?mode=memory&cache=shared")
	repo := NewGORMRepository(db)
	service := NewService(repo)

	result := &models.EvaluationResult{
		Project:     "Collision-Project",
		Environment: "testing",
		Timestamp:   time.Now(),
	}

	repoMeta := models.RepoMetadata{
		CommitHash: stringPtr("hash123"),
	}
	weights := models.CategoryWeights{}

	// Save twice
	service.SaveEvaluation(result, repoMeta, weights, nil, nil, nil)
	service.Wait()

	service.SaveEvaluation(result, repoMeta, weights, nil, nil, nil)
	service.Wait()

	// Verify both directories exist: Collision-Project/hash123 and Collision-Project/hash123-1
	dir1 := filepath.Join("reports", "Collision-Project", "hash123")
	dir2 := filepath.Join("reports", "Collision-Project", "hash123-1")

	if _, err := os.Stat(dir1); os.IsNotExist(err) {
		t.Errorf("Expected '%s' to exist", dir1)
	}
	if _, err := os.Stat(dir2); os.IsNotExist(err) {
		t.Errorf("Expected collision directory '%s' to exist", dir2)
	}
}

func TestHistory_Exports(t *testing.T) {
	defer os.RemoveAll("reports")
	defer os.RemoveAll("exports")

	db, _ := InitDB("file:mem_exports?mode=memory&cache=shared")
	repo := NewGORMRepository(db)
	service := NewService(repo)

	// Save two runs
	r1 := &models.EvaluationResult{Project: "Proj", Decision: "PASS", OverallScore: 5.0}
	r2 := &models.EvaluationResult{Project: "Proj", Decision: "BLOCK", OverallScore: 15.0}
	weights := models.CategoryWeights{}

	service.SaveEvaluation(r1, models.RepoMetadata{CommitHash: stringPtr("h1")}, weights, nil, nil, nil)
	service.SaveEvaluation(r2, models.RepoMetadata{CommitHash: stringPtr("h2")}, weights, nil, nil, nil)
	service.Wait()

	// Export CSV
	csvPath := filepath.Join("exports", "pipeline_runs.csv")
	if err := service.ExportCSV(csvPath); err != nil {
		t.Fatalf("ExportCSV failed: %v", err)
	}

	if _, err := os.Stat(csvPath); os.IsNotExist(err) {
		t.Fatalf("CSV file not created")
	}

	// Export Stats
	statsPath := filepath.Join("exports", "statistics.json")
	if err := service.GenerateStatistics(statsPath); err != nil {
		t.Fatalf("GenerateStatistics failed: %v", err)
	}

	if _, err := os.Stat(statsPath); os.IsNotExist(err) {
		t.Fatalf("Stats file not created")
	}

	statsBytes, _ := os.ReadFile(statsPath)
	var stats models.Statistics
	if err := json.Unmarshal(statsBytes, &stats); err != nil {
		t.Fatalf("Failed to parse statistics JSON: %v", err)
	}

	if stats.TotalEvaluations != 2 {
		t.Errorf("Expected 2 total evaluations, got %d", stats.TotalEvaluations)
	}
	if stats.PassCount != 1 {
		t.Errorf("Expected 1 pass, got %d", stats.PassCount)
	}
	if stats.BlockCount != 1 {
		t.Errorf("Expected 1 block, got %d", stats.BlockCount)
	}
	if stats.AverageMDSRI != 10.0 {
		t.Errorf("Expected average MDSRI of 10.0, got %f", stats.AverageMDSRI)
	}
}

func stringPtr(s string) *string {
	return &s
}
