package history

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"

	"mdsri-engine/internal/models"
)

// Repository defines data store operations.
type Repository interface {
	Create(run *models.PipelineRun) error
	GetAll() ([]models.PipelineRun, error)
}

// GORMRepository implements Repository using GORM.
type GORMRepository struct {
	db *gorm.DB
}

// NewGORMRepository creates a new GORM-backed repository.
func NewGORMRepository(db *gorm.DB) *GORMRepository {
	return &GORMRepository{db: db}
}

// Create inserts a pipeline run into SQLite.
func (r *GORMRepository) Create(run *models.PipelineRun) error {
	return r.db.Create(run).Error
}

// GetAll retrieves all pipeline runs sorted by creation date.
func (r *GORMRepository) GetAll() ([]models.PipelineRun, error) {
	var runs []models.PipelineRun
	err := r.db.Order("created_at DESC").Find(&runs).Error
	return runs, err
}

// InitDB initializes the SQLite database at dbPath and runs migrations.
func InitDB(dbPath string) (*gorm.DB, error) {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create database directory: %w", err)
	}

	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// AutoMigrate the PipelineRun schema
	if err := db.AutoMigrate(&models.PipelineRun{}); err != nil {
		return nil, fmt.Errorf("failed to run migrations: %w", err)
	}

	return db, nil
}

// CloseDB closes the underlying SQLite connection pool cleanly.
func CloseDB(db *gorm.DB) {
	if db == nil {
		return
	}
	if sqlDB, err := db.DB(); err == nil && sqlDB != nil {
		_ = sqlDB.Close()
	}
}

// Service provides high-level telemetry and history operations.
type Service struct {
	repo Repository
	wg   sync.WaitGroup
}

// NewService instantiates the history service.
func NewService(repo Repository) *Service {
	return &Service{repo: repo}
}

// SaveEvaluation triggers database logging and report archiving asynchronously.
func (s *Service) SaveEvaluation(
	result *models.EvaluationResult,
	metadata models.RepoMetadata,
	weights models.CategoryWeights,
	sonarRaw []byte,
	dependencyRaw []byte,
	trivyRaw []byte,
) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()

		// 1. Archive Reports (Feature 2)
		if err := s.archiveReports(result, metadata, sonarRaw, dependencyRaw, trivyRaw); err != nil {
			log.Error().Err(err).Msg("Failed to archive evaluation reports")
		}

		// 2. Insert to Database (Feature 3)
		dataSource := os.Getenv("MDSRI_DATA_SOURCE")
		if dataSource == "" {
			dataSource = "real"
		}
		run := &models.PipelineRun{
			Repository:        metadata.Repository,
			CommitHash:        metadata.CommitHash,
			CommitDate:        metadata.CommitDate,
			Branch:            metadata.Branch,
			Environment:       result.Environment,
			SonarScore:        result.Metrics.SASTScore,
			DependencyScore:   result.Metrics.SCAScore,
			TrivyScore:        result.Metrics.ContainerScore,
			OverallScore:      result.OverallScore,
			Threshold:         result.Threshold,
			Decision:          result.Decision,
			Reason:            result.Reason,
			VetoTriggered:     result.VetoTriggered,
			CriticalCount:     result.Metrics.Counts.Critical,
			HighCount:         result.Metrics.Counts.High,
			MediumCount:       result.Metrics.Counts.Medium,
			LowCount:          result.Metrics.Counts.Low,
			ExecutionTimeMs:   result.ExecutionTimeMs,
			WeightSAST:        weights.SAST,
			WeightSCA:         weights.SCA,
			WeightContainer:   weights.Container,
			PolicyVersion:     result.PolicyVersion,
			LOC:               result.LOC,
			DependenciesCount: result.DependenciesCount,
			ContainersCount:   result.ContainersCount,
			DataSource:        dataSource,
			CreatedAt:         time.Now(),
		}

		if err := s.repo.Create(run); err != nil {
			log.Error().Err(err).Msg("Failed to log pipeline run to database")
		} else {
			log.Info().Msg("Successfully logged pipeline run telemetry")
		}
	}()
}

// Wait blocks until all pending async telemetry writes complete.
func (s *Service) Wait() {
	s.wg.Wait()
}

// archiveReports saves input reports and the final evaluation JSON.
func (s *Service) archiveReports(
	result *models.EvaluationResult,
	metadata models.RepoMetadata,
	sonarRaw []byte,
	dependencyRaw []byte,
	trivyRaw []byte,
) error {
	projectDir := sanitizePathSegment(result.Project)
	commitDir := "unknown"
	if metadata.CommitHash != nil && *metadata.CommitHash != "" {
		commitDir = sanitizePathSegment(*metadata.CommitHash)
	}

	baseDir := filepath.Join("reports", projectDir)
	targetDir := filepath.Join(baseDir, commitDir)

	// Avoid overwriting previous runs (Feature 2)
	if _, err := os.Stat(targetDir); err == nil {
		i := 1
		for {
			candidateDir := fmt.Sprintf("%s-%d", targetDir, i)
			if _, err := os.Stat(candidateDir); os.IsNotExist(err) {
				targetDir = candidateDir
				break
			}
			i++
		}
	}

	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return fmt.Errorf("failed to create target archive directory: %w", err)
	}

	// Prepare reports content: serialize if raw content is not provided
	if len(sonarRaw) == 0 {
		sonarRaw, _ = json.MarshalIndent(result.SonarReport, "", "  ")
	}
	if len(dependencyRaw) == 0 || getFirstNonWhitespace(dependencyRaw) == '<' {
		dependencyRaw, _ = json.MarshalIndent(result.DependencyReport, "", "  ")
	}
	if len(trivyRaw) == 0 {
		trivyRaw, _ = json.MarshalIndent(result.TrivyReport, "", "  ")
	}

	evalRaw, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal evaluation result: %w", err)
	}

	// Save all JSON files
	if err := os.WriteFile(filepath.Join(targetDir, "sonar.json"), sonarRaw, 0644); err != nil {
		return fmt.Errorf("failed to save sonar.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "dependency.json"), dependencyRaw, 0644); err != nil {
		return fmt.Errorf("failed to save dependency.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "trivy.json"), trivyRaw, 0644); err != nil {
		return fmt.Errorf("failed to save trivy.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "evaluation.json"), evalRaw, 0644); err != nil {
		return fmt.Errorf("failed to save evaluation.json: %w", err)
	}

	return nil
}

// LoadDataset loads all logged evaluations for research.
func (s *Service) LoadDataset() ([]models.PipelineRun, error) {
	return s.repo.GetAll()
}

// ExportCSV exports all logs to exports/pipeline_runs.csv (Feature 4).
func (s *Service) ExportCSV(outputPath string) error {
	runs, err := s.repo.GetAll()
	if err != nil {
		return fmt.Errorf("failed to retrieve evaluations: %w", err)
	}

	dir := filepath.Dir(outputPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create export directory: %w", err)
	}

	file, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("failed to create CSV file: %w", err)
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	header := []string{
		"id", "repository", "commit_hash", "commit_date", "branch", "environment",
		"sonar_score", "dependency_score", "trivy_score", "overall_score", "threshold",
		"decision", "reason", "veto_triggered", "critical_count", "high_count", "medium_count", "low_count",
		"execution_time_ms", "weight_sast", "weight_sca", "weight_container", "data_source", "created_at",
	}
	if err := writer.Write(header); err != nil {
		return fmt.Errorf("failed to write CSV header: %w", err)
	}

	for _, r := range runs {
		row := []string{
			strconv.Itoa(int(r.ID)),
			stringVal(r.Repository),
			stringVal(r.CommitHash),
			stringVal(r.CommitDate),
			stringVal(r.Branch),
			r.Environment,
			strconv.FormatFloat(r.SonarScore, 'f', -1, 64),
			strconv.FormatFloat(r.DependencyScore, 'f', -1, 64),
			strconv.FormatFloat(r.TrivyScore, 'f', -1, 64),
			strconv.FormatFloat(r.OverallScore, 'f', -1, 64),
			strconv.FormatFloat(r.Threshold, 'f', -1, 64),
			r.Decision,
			r.Reason,
			strconv.FormatBool(r.VetoTriggered),
			strconv.Itoa(r.CriticalCount),
			strconv.Itoa(r.HighCount),
			strconv.Itoa(r.MediumCount),
			strconv.Itoa(r.LowCount),
			strconv.FormatInt(r.ExecutionTimeMs, 10),
			strconv.FormatFloat(r.WeightSAST, 'f', -1, 64),
			strconv.FormatFloat(r.WeightSCA, 'f', -1, 64),
			strconv.FormatFloat(r.WeightContainer, 'f', -1, 64),
			r.DataSource,
			r.CreatedAt.Format(time.RFC3339),
		}
		if err := writer.Write(row); err != nil {
			return fmt.Errorf("failed to write CSV row: %w", err)
		}
	}

	return nil
}

// GenerateStatistics calculates metrics and exports to exports/statistics.json (Feature 4).
func (s *Service) GenerateStatistics(outputPath string) error {
	runs, err := s.repo.GetAll()
	if err != nil {
		return fmt.Errorf("failed to retrieve evaluations for stats: %w", err)
	}

	total := len(runs)
	var passes, blocks int
	var sumMdsri, sumSonar, sumDep, sumTrivy, sumExecTime float64
	var totalCritical, totalHigh, totalMedium, totalLow int

	for _, r := range runs {
		if r.Decision == "PASS" {
			passes++
		} else {
			blocks++
		}
		sumMdsri += r.OverallScore
		sumSonar += r.SonarScore
		sumDep += r.DependencyScore
		sumTrivy += r.TrivyScore
		sumExecTime += float64(r.ExecutionTimeMs)

		totalCritical += r.CriticalCount
		totalHigh += r.HighCount
		totalMedium += r.MediumCount
		totalLow += r.LowCount
	}

	var avgMdsri, avgSonar, avgDep, avgTrivy, avgExecTime float64
	if total > 0 {
		avgMdsri = sumMdsri / float64(total)
		avgSonar = sumSonar / float64(total)
		avgDep = sumDep / float64(total)
		avgTrivy = sumTrivy / float64(total)
		avgExecTime = sumExecTime / float64(total)
	}

	stats := models.Statistics{
		TotalEvaluations:       total,
		PassCount:              passes,
		BlockCount:             blocks,
		AverageMDSRI:           avgMdsri,
		AverageSonarScore:      avgSonar,
		AverageDependencyScore: avgDep,
		AverageTrivyScore:      avgTrivy,
		SeverityDistributions: models.SeverityCounts{
			Critical: totalCritical,
			High:     totalHigh,
			Medium:   totalMedium,
			Low:      totalLow,
		},
		AverageExecutionTime: avgExecTime,
	}

	dir := filepath.Dir(outputPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create statistics directory: %w", err)
	}

	data, err := json.MarshalIndent(stats, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal statistics: %w", err)
	}

	if err := os.WriteFile(outputPath, data, 0644); err != nil {
		return fmt.Errorf("failed to write statistics JSON: %w", err)
	}

	return nil
}

// Helpers

func sanitizePathSegment(s string) string {
	s = strings.ReplaceAll(s, "/", "-")
	s = strings.ReplaceAll(s, "\\", "-")
	s = strings.ReplaceAll(s, ":", "-")
	s = strings.ReplaceAll(s, "*", "-")
	s = strings.ReplaceAll(s, "?", "-")
	s = strings.ReplaceAll(s, "\"", "-")
	s = strings.ReplaceAll(s, "<", "-")
	s = strings.ReplaceAll(s, ">", "-")
	s = strings.ReplaceAll(s, "|", "-")
	s = strings.TrimSpace(s)
	if s == "" {
		return "default"
	}
	return s
}

func getFirstNonWhitespace(data []byte) byte {
	for _, b := range data {
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		return b
	}
	return 0
}

func stringVal(ptr *string) string {
	if ptr == nil {
		return ""
	}
	return *ptr
}
