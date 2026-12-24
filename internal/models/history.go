package models

import "time"

// RepoMetadata holds optional git repository metadata.
type RepoMetadata struct {
	Repository *string
	CommitHash *string
	Branch     *string
	CommitDate *string
}

// PipelineRun represents a single MD-SRI engine execution logged in the database.
type PipelineRun struct {
	ID                uint      `gorm:"primaryKey;autoIncrement" json:"id"`
	Repository        *string   `gorm:"column:repository" json:"repository"`
	CommitHash        *string   `gorm:"column:commit_hash" json:"commit_hash"`
	CommitDate        *string   `gorm:"column:commit_date" json:"commit_date"`
	Branch            *string   `gorm:"column:branch" json:"branch"`
	Environment       string    `gorm:"column:environment" json:"environment"`
	SonarScore        float64   `gorm:"column:sonar_score" json:"sonar_score"`
	DependencyScore   float64   `gorm:"column:dependency_score" json:"dependency_score"`
	TrivyScore        float64   `gorm:"column:trivy_score" json:"trivy_score"`
	OverallScore      float64   `gorm:"column:overall_score" json:"overall_score"`
	Threshold         float64   `gorm:"column:threshold" json:"threshold"`
	Decision          string    `gorm:"column:decision" json:"decision"`
	Reason            string    `gorm:"column:reason" json:"reason"`
	VetoTriggered     bool      `gorm:"column:veto_triggered" json:"veto_triggered"`
	CriticalCount     int       `gorm:"column:critical_count" json:"critical_count"`
	HighCount         int       `gorm:"column:high_count" json:"high_count"`
	MediumCount       int       `gorm:"column:medium_count" json:"medium_count"`
	LowCount          int       `gorm:"column:low_count" json:"low_count"`
	ExecutionTimeMs   int64     `gorm:"column:execution_time_ms" json:"execution_time_ms"`
	WeightSAST        float64   `gorm:"column:weight_sast" json:"weight_sast"`
	WeightSCA         float64   `gorm:"column:weight_sca" json:"weight_sca"`
	WeightContainer   float64   `gorm:"column:weight_container" json:"weight_container"`
	PolicyVersion     string    `gorm:"column:policy_version" json:"policy_version"`
	LOC               float64   `gorm:"column:loc" json:"loc"`
	DependenciesCount float64   `gorm:"column:dependencies_count" json:"dependencies_count"`
	ContainersCount   float64   `gorm:"column:containers_count" json:"containers_count"`
	DataSource        string    `gorm:"column:data_source" json:"data_source"`
	CreatedAt         time.Time `gorm:"column:created_at" json:"created_at"`
}

// TableName overrides the default table name mapping to enforce "pipeline_runs".
func (PipelineRun) TableName() string {
	return "pipeline_runs"
}

// Statistics holds analytical telemetry summary stats for exporting.
type Statistics struct {
	TotalEvaluations       int            `json:"total_evaluations"`
	PassCount              int            `json:"pass_count"`
	BlockCount             int            `json:"block_count"`
	AverageMDSRI           float64        `json:"average_mdsri"`
	AverageSonarScore      float64        `json:"average_sonar_score"`
	AverageDependencyScore float64        `json:"average_dependency_score"`
	AverageTrivyScore      float64        `json:"average_trivy_score"`
	SeverityDistributions  SeverityCounts `json:"severity_distributions"`
	AverageExecutionTime   float64        `json:"average_execution_time"`
}
