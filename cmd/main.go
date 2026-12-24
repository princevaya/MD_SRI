package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"mdsri-engine/internal/evaluator"
	"mdsri-engine/internal/history"
	"mdsri-engine/internal/models"
	"mdsri-engine/internal/parser"
	"mdsri-engine/internal/server"
	"mdsri-engine/internal/utils"
)

// Version is the application version, overridable at build time via -ldflags.
var Version = "0.9.0-dev"

func main() {
	configureLogger()
	utils.LoadEnv()
	os.Exit(run(os.Args[1:], os.Stdout))
}

func configureLogger() {
	if strings.EqualFold(os.Getenv("LOG_FORMAT"), "json") {
		log.Logger = zerolog.New(os.Stderr).With().Timestamp().Logger()
	} else {
		log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr})
	}
}

func run(args []string, out io.Writer) int {
	if len(args) < 1 {
		printUsage(out)
		return 1
	}

	subcommand := args[0]
	switch subcommand {
	case "version", "--version", "-v":
		fmt.Fprintf(out, "mdsri-engine version %s\n", Version)
		return 0

	case "help", "--help", "-h":
		printUsage(out)
		return 0

	case "server":
		serverCmd := flag.NewFlagSet("server", flag.ContinueOnError)
		serverCmd.SetOutput(out)
		defaultPort := 9091
		if envPort := os.Getenv("PORT"); envPort != "" {
			if p, err := strconv.Atoi(envPort); err == nil {
				defaultPort = p
			}
		}
		port := serverCmd.Int("port", defaultPort, "Port for the REST API server")
		configPath := serverCmd.String("config", "configs/config.yaml", "Path to config file")
		dbPath := serverCmd.String("db", "database/mdsri.db", "Path to SQLite telemetry database")
		if err := serverCmd.Parse(args[1:]); err != nil {
			return 1
		}

		if *port < 1 || *port > 65535 {
			log.Error().Int("port", *port).Msg("Invalid port number (must be 1-65535)")
			return 1
		}

		db, err := history.InitDB(*dbPath)
		if err != nil {
			log.Error().Err(err).Msg("Failed to initialize database")
			return 1
		}
		defer history.CloseDB(db)
		repo := history.NewGORMRepository(db)
		historyService := history.NewService(repo)
		defer historyService.Wait()

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		log.Info().Msgf("Starting MD-SRI Engine REST API Server on port %d...", *port)
		if err := server.StartServerWithContext(ctx, *port, *configPath, historyService); err != nil {
			log.Error().Err(err).Msg("Server exited with error")
			return 1
		}
		historyService.Wait()
		return 0

	case "evaluate":
		evalCmd := flag.NewFlagSet("evaluate", flag.ContinueOnError)
		evalCmd.SetOutput(out)
		env := evalCmd.String("env", "production", "Target environment (development, testing, staging, production)")
		sonar := evalCmd.String("sonar", "", "Path to SonarQube JSON report")
		dependency := evalCmd.String("dependency", "", "Path to OWASP Dependency Check JSON/XML report")
		trivy := evalCmd.String("trivy", "", "Path to Trivy JSON report")
		configPath := evalCmd.String("config", "configs/config.yaml", "Path to config file")
		project := evalCmd.String("project", "IEEE Research MD-SRI Analysis", "Project name")
		dbPath := evalCmd.String("db", "database/mdsri.db", "Path to SQLite telemetry database")
		outPath := evalCmd.String("out", "output/mdsri-report.json", "Path to write JSON evaluation report")

		// Repo Metadata Flags (Feature 5)
		repository := evalCmd.String("repository", "", "Repository name or URL (optional)")
		commit := evalCmd.String("commit", "", "Commit hash (optional)")
		branch := evalCmd.String("branch", "", "Branch name (optional)")
		commitDate := evalCmd.String("commit-date", "", "Commit date (optional)")

		// Scale Metrics Flags (Phase 4)
		loc := evalCmd.Float64("loc", 0, "Lines of Code (LOC) of the project (optional)")
		dependencies := evalCmd.Float64("dependencies", 0, "Number of project dependencies (optional)")
		containers := evalCmd.Float64("containers", 0, "Number of container images scanned (optional)")

		if err := evalCmd.Parse(args[1:]); err != nil {
			return 1
		}

		log.Info().Msg("Starting CLI policy evaluation...")

		// Load config first (fail fast on invalid config)
		cfg, err := utils.LoadConfig(*configPath)
		if err != nil {
			log.Error().Err(err).Msg("Failed to load configuration")
			return 2
		}

		// Initialize SQLite database on startup
		db, err := history.InitDB(*dbPath)
		if err != nil {
			log.Error().Err(err).Msg("Failed to initialize database")
			return 2
		}
		defer history.CloseDB(db)
		repo := history.NewGORMRepository(db)
		historyService := history.NewService(repo)
		defer historyService.Wait()

		// Parse reports
		sonarRep := parseToolOrStatus(*sonar, "SonarQube", "SAST", func(p string) (*models.ToolReport, error) {
			return parser.ParseSonarQube(p, cfg)
		})
		depRep := parseToolOrStatus(*dependency, "OWASP Dependency Check", "SCA", func(p string) (*models.ToolReport, error) {
			return parser.ParseDependencyCheck(p, cfg)
		})
		trivyRep := parseToolOrStatus(*trivy, "Trivy", "Container", func(p string) (*models.ToolReport, error) {
			return parser.ParseTrivy(p, cfg)
		})

		// Evaluate policy
		start := time.Now()
		result, err := evaluator.EvaluatePolicy(*project, *env, sonarRep, depRep, trivyRep, cfg, *loc, *dependencies, *containers)
		if err != nil {
			log.Error().Err(err).Msg("Failed to evaluate policy")
			return 2
		}
		result.ExecutionTimeMs = time.Since(start).Milliseconds()

		// Update server latest result in case server is run programmatically
		server.SetLatestResult(result)

		// Write JSON report
		if *outPath != "" {
			if err := writeEvalJSON(*outPath, result); err != nil {
				log.Error().Err(err).Msg("Failed to save JSON report")
			} else {
				log.Info().Msgf("Saved JSON report to %s", *outPath)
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

		// CI/CD Integration: exit 0 on PASS, 1 on BLOCK, 2 on EVALUATION_ERROR
		switch result.Decision {
		case "PASS":
			return 0
		case "EVALUATION_ERROR":
			return 2
		default:
			return 1
		}

	case "export":
		if len(args) < 2 {
			printExportUsage(out)
			return 1
		}

		exportCmd := flag.NewFlagSet("export", flag.ContinueOnError)
		exportCmd.SetOutput(out)
		dbPath := exportCmd.String("db", "database/mdsri.db", "Path to SQLite telemetry database")
		outPath := exportCmd.String("out", "", "Optional output file path")
		exportType := args[1]
		if len(args) > 2 {
			if err := exportCmd.Parse(args[2:]); err != nil {
				return 1
			}
		}

		db, err := history.InitDB(*dbPath)
		if err != nil {
			log.Error().Err(err).Msg("Failed to initialize database")
			return 1
		}
		defer history.CloseDB(db)
		repo := history.NewGORMRepository(db)
		historyService := history.NewService(repo)
		defer historyService.Wait()

		switch exportType {
		case "csv":
			target := *outPath
			if target == "" {
				target = "exports/pipeline_runs.csv"
			}
			log.Info().Msgf("Exporting pipeline runs to %s...", target)
			if err := historyService.ExportCSV(target); err != nil {
				log.Error().Err(err).Msg("Failed to export CSV")
				return 1
			}
			log.Info().Msg("CSV export complete.")
			return 0
		case "statistics":
			target := *outPath
			if target == "" {
				target = "exports/statistics.json"
			}
			log.Info().Msgf("Generating statistics to %s...", target)
			if err := historyService.GenerateStatistics(target); err != nil {
				log.Error().Err(err).Msg("Failed to generate statistics")
				return 1
			}
			log.Info().Msg("Statistics generation complete.")
			return 0
		default:
			printExportUsage(out)
			return 1
		}

	default:
		printUsage(out)
		return 1
	}
}

func parseToolOrStatus(path, toolName, category string, parseFn func(string) (*models.ToolReport, error)) *models.ToolReport {
	if path == "" {
		return &models.ToolReport{
			ToolName:   toolName,
			Category:   category,
			ScanStatus: models.ScanStatusMissing,
		}
	}
	rep, err := parseFn(path)
	if err != nil {
		log.Error().Err(err).Str("tool", toolName).Msg("Failed to parse scanner report")
		return &models.ToolReport{
			ToolName:   toolName,
			Category:   category,
			ScanStatus: models.ScanStatusInvalid,
		}
	}
	return rep
}

func writeEvalJSON(outPath string, result *models.EvaluationResult) error {
	dir := "output"
	if idx := strings.LastIndexAny(outPath, "/\\"); idx != -1 {
		dir = outPath[:idx]
	}
	if dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, data, 0644)
}

func printUsage(out io.Writer) {
	fmt.Fprintln(out, "MD-SRI Security Risk Index Engine")
	fmt.Fprintln(out, "Usage:")
	fmt.Fprintln(out, "  mdsri [server|evaluate|export|version] [options]")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Subcommands:")
	fmt.Fprintln(out, "  server")
	fmt.Fprintln(out, "    Start REST API server and HTML Dashboard")
	fmt.Fprintln(out, "    Options:")
	fmt.Fprintln(out, "      --port <int>         (default: 9091)")
	fmt.Fprintln(out, "      --config <path>      (default: configs/config.yaml)")
	fmt.Fprintln(out, "      --db <path>          (default: database/mdsri.db)")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "  evaluate")
	fmt.Fprintln(out, "    Evaluate security reports and output a decision")
	fmt.Fprintln(out, "    Options:")
	fmt.Fprintln(out, "      --env <env>          (default: production)")
	fmt.Fprintln(out, "      --sonar <path>       SonarQube report (JSON)")
	fmt.Fprintln(out, "      --dependency <path>  OWASP Dependency Check report (JSON/XML)")
	fmt.Fprintln(out, "      --trivy <path>       Trivy report (JSON)")
	fmt.Fprintln(out, "      --config <path>      (default: configs/config.yaml)")
	fmt.Fprintln(out, "      --project <name>     (default: IEEE Research MD-SRI Analysis)")
	fmt.Fprintln(out, "      --out <path>         (default: output/mdsri-report.json)")
	fmt.Fprintln(out, "      --db <path>          (default: database/mdsri.db)")
	fmt.Fprintln(out, "      --repository <url>   Git Repository URL/Name (optional)")
	fmt.Fprintln(out, "      --commit <hash>      Git Commit Hash (optional)")
	fmt.Fprintln(out, "      --branch <name>      Git Branch Name (optional)")
	fmt.Fprintln(out, "      --commit-date <date> Git Commit Date (optional)")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "  export")
	fmt.Fprintln(out, "    Export telemetry data for researchers")
	fmt.Fprintln(out, "    Arguments:")
	fmt.Fprintln(out, "      csv                  Export pipeline runs to exports/pipeline_runs.csv")
	fmt.Fprintln(out, "      statistics           Export statistical summaries to exports/statistics.json")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "  version")
	fmt.Fprintln(out, "    Print version information")
}

func printExportUsage(out io.Writer) {
	fmt.Fprintln(out, "Usage:")
	fmt.Fprintln(out, "  mdsri export csv [--db <path>]")
	fmt.Fprintln(out, "  mdsri export statistics [--db <path>]")
}

func stringPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
