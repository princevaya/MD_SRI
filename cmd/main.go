package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"

	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"mdsri-engine/internal/models"
	"mdsri-engine/internal/parser"
	"mdsri-engine/internal/evaluator"
	"mdsri-engine/internal/server"
	"mdsri-engine/internal/utils"
	"mdsri-engine/internal/history"
)

func main() {
	// Configure zerolog for pretty console layout on standard error
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr})

	// Load variables from .env file if it exists
	utils.LoadEnv()

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	subcommand := os.Args[1]
	switch subcommand {
	case "server":
		serverCmd := flag.NewFlagSet("server", flag.ExitOnError)
		defaultPort := 9091
		if envPort := os.Getenv("PORT"); envPort != "" {
			if p, err := strconv.Atoi(envPort); err == nil {
				defaultPort = p
			}
		}
		port := serverCmd.Int("port", defaultPort, "Port for the REST API server")
		configPath := serverCmd.String("config", "configs/config.yaml", "Path to config file")
		_ = serverCmd.Parse(os.Args[2:])

		// Initialize SQLite database on startup
		db, err := history.InitDB("database/mdsri.db")
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to initialize database")
		}
		repo := history.NewGORMRepository(db)
		historyService := history.NewService(repo)

		log.Info().Msgf("Starting MD-SRI Engine REST API Server on port %d...", *port)
		if err := server.StartServer(*port, *configPath, historyService); err != nil {
			log.Fatal().Err(err).Msg("Server exited with error")
		}

	case "evaluate":
		evalCmd := flag.NewFlagSet("evaluate", flag.ExitOnError)
		env := evalCmd.String("env", "production", "Target environment (development, testing, staging, production)")
		sonar := evalCmd.String("sonar", "", "Path to SonarQube JSON report")
		dependency := evalCmd.String("dependency", "", "Path to OWASP Dependency Check JSON report")
		trivy := evalCmd.String("trivy", "", "Path to Trivy JSON report")
		configPath := evalCmd.String("config", "configs/config.yaml", "Path to config file")
		project := evalCmd.String("project", "IEEE Research MD-SRI Analysis", "Project name")

		// Repo Metadata Flags (Feature 5)
		repository := evalCmd.String("repository", "", "Repository name or URL (optional)")
		commit := evalCmd.String("commit", "", "Commit hash (optional)")
		branch := evalCmd.String("branch", "", "Branch name (optional)")
		commitDate := evalCmd.String("commit-date", "", "Commit date (optional)")

		_ = evalCmd.Parse(os.Args[2:])

		log.Info().Msg("Starting CLI policy evaluation...")

		// Initialize SQLite database on startup
		db, err := history.InitDB("database/mdsri.db")
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to initialize database")
		}
		repo := history.NewGORMRepository(db)
		historyService := history.NewService(repo)

		// Load config
		cfg, err := utils.LoadConfig(*configPath)
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to load configuration")
		}

		// Parse reports
		var sonarRep, depRep, trivyRep *models.ToolReport

		if *sonar != "" {
			sonarRep, err = parser.ParseSonarQube(*sonar, cfg)
			if err != nil {
				log.Fatal().Err(err).Msg("Failed to parse SonarQube report")
			}
		} else {
			sonarRep = &models.ToolReport{
				ToolName:   "SonarQube",
				Category:   "SAST",
				ScanStatus: models.ScanStatusMissing,
			}
		}

		if *dependency != "" {
			depRep, err = parser.ParseDependencyCheck(*dependency, cfg)
			if err != nil {
				log.Fatal().Err(err).Msg("Failed to parse Dependency Check report")
			}
		} else {
			depRep = &models.ToolReport{
				ToolName:   "OWASP Dependency Check",
				Category:   "SCA",
				ScanStatus: models.ScanStatusMissing,
			}
		}

		if *trivy != "" {
			trivyRep, err = parser.ParseTrivy(*trivy, cfg)
			if err != nil {
				log.Fatal().Err(err).Msg("Failed to parse Trivy report")
			}
		} else {
			trivyRep = &models.ToolReport{
				ToolName:   "Trivy",
				Category:   "Container",
				ScanStatus: models.ScanStatusMissing,
			}
		}

		// Evaluate policy
		start := time.Now()
		result, err := evaluator.EvaluatePolicy(*project, *env, sonarRep, depRep, trivyRep, cfg)
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to evaluate policy")
		}
		result.ExecutionTimeMs = time.Since(start).Milliseconds()

		// Update server latest result in case server is run programmatically
		server.SetLatestResult(result)

		// Write to output/mdsri-report.json
		if err := os.MkdirAll("output", 0755); err != nil {
			log.Error().Err(err).Msg("Failed to create output directory")
		} else {
			data, _ := json.MarshalIndent(result, "", "  ")
			if err := os.WriteFile("output/mdsri-report.json", data, 0644); err != nil {
				log.Error().Err(err).Msg("Failed to save JSON report")
			} else {
				log.Info().Msg("Saved JSON report to output/mdsri-report.json")
			}
		}

		// Gather raw bytes for archiving (Feature 2)
		var sonarBytes, depBytes, trivyBytes []byte
		if *sonar != "" {
			sonarBytes, _ = os.ReadFile(*sonar)
		}
		if *dependency != "" {
			depBytes, _ = os.ReadFile(*dependency)
		}
		if *trivy != "" {
			trivyBytes, _ = os.ReadFile(*trivy)
		}

		repoMeta := models.RepoMetadata{
			Repository: stringPtr(*repository),
			CommitHash: stringPtr(*commit),
			Branch:     stringPtr(*branch),
			CommitDate: stringPtr(*commitDate),
		}

		// Save evaluation telemetry asynchronously (Feature 3 & 7)
		historyService.SaveEvaluation(result, repoMeta, cfg.CategoryWeights, sonarBytes, depBytes, trivyBytes)

		// Print summary to console
		log.Info().
			Str("Project", result.Project).
			Str("Environment", result.Environment).
			Float64("Overall Score", result.OverallScore).
			Float64("Threshold", result.Threshold).
			Str("Decision", result.Decision).
			Str("Reason", result.Reason).
			Msg("Policy Evaluation Complete")

		// Wait for async database writes to finish before CLI process exits (Feature 7)
		historyService.Wait()

		// Jenkins Integration: exit 0 on PASS, 1 on BLOCK
		if result.Decision == "PASS" {
			os.Exit(0)
		} else {
			os.Exit(1)
		}

	case "export":
		if len(os.Args) < 3 {
			printExportUsage()
			os.Exit(1)
		}

		// Initialize Database and Service
		db, err := history.InitDB("database/mdsri.db")
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to initialize database")
		}
		repo := history.NewGORMRepository(db)
		historyService := history.NewService(repo)

		exportType := os.Args[2]
		switch exportType {
		case "csv":
			log.Info().Msg("Exporting pipeline runs to exports/pipeline_runs.csv...")
			if err := historyService.ExportCSV("exports/pipeline_runs.csv"); err != nil {
				log.Fatal().Err(err).Msg("Failed to export CSV")
			}
			log.Info().Msg("CSV export complete.")
		case "statistics":
			log.Info().Msg("Generating statistics to exports/statistics.json...")
			if err := historyService.GenerateStatistics("exports/statistics.json"); err != nil {
				log.Fatal().Err(err).Msg("Failed to generate statistics")
			}
			log.Info().Msg("Statistics generation complete.")
		default:
			printExportUsage()
			os.Exit(1)
		}

	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("MD-SRI Security Risk Index Engine")
	fmt.Println("Usage:")
	fmt.Println("  go run cmd/main.go [server|evaluate|export] [options]")
	fmt.Println()
	fmt.Println("Subcommands:")
	fmt.Println("  server")
	fmt.Println("    Start REST API server and HTML Dashboard")
	fmt.Println("    Options:")
	fmt.Println("      --port <int>         (default: 9091)")
	fmt.Println("      --config <path>      (default: configs/config.yaml)")
	fmt.Println()
	fmt.Println("  evaluate")
	fmt.Println("    Evaluate security reports and output a decision")
	fmt.Println("    Options:")
	fmt.Println("      --env <env>          (default: production)")
	fmt.Println("      --sonar <path>       SonarQube report (JSON)")
	fmt.Println("      --dependency <path>  OWASP Dependency Check report (JSON)")
	fmt.Println("      --trivy <path>       Trivy report (JSON)")
	fmt.Println("      --config <path>      (default: configs/config.yaml)")
	fmt.Println("      --project <name>     (default: IEEE Research MD-SRI Analysis)")
	fmt.Println("      --repository <url>   Git Repository URL/Name (optional)")
	fmt.Println("      --commit <hash>      Git Commit Hash (optional)")
	fmt.Println("      --branch <name>      Git Branch Name (optional)")
	fmt.Println("      --commit-date <date> Git Commit Date (optional)")
	fmt.Println()
	fmt.Println("  export")
	fmt.Println("    Export telemetry data for researchers")
	fmt.Println("    Arguments:")
	fmt.Println("      csv                  Export pipeline runs to exports/pipeline_runs.csv")
	fmt.Println("      statistics           Export statistical summaries to exports/statistics.json")
}

func printExportUsage() {
	fmt.Println("Usage:")
	fmt.Println("  go run cmd/main.go export csv")
	fmt.Println("  go run cmd/main.go export statistics")
}

func stringPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
