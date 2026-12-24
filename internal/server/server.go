package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/template/html/v2"
	"github.com/rs/zerolog/log"

	"mdsri-engine/internal/evaluator"
	"mdsri-engine/internal/history"
	"mdsri-engine/internal/models"
	"mdsri-engine/internal/parser"
	"mdsri-engine/internal/utils"
)

var (
	latestResult *models.EvaluationResult
	resultMutex  sync.RWMutex
)

// EvaluateRequest represents the POST JSON payload fallback
type EvaluateRequest struct {
	Project      string  `json:"project"`
	Build        string  `json:"build"`
	Environment  string  `json:"environment"`
	Sonar        string  `json:"sonar"`
	Dependency   string  `json:"dependency"`
	Trivy        string  `json:"trivy"`
	Repository   string  `json:"repository"`
	Commit       string  `json:"commit"`
	Branch       string  `json:"branch"`
	CommitDate   string  `json:"commit_date"`
	LOC          float64 `json:"loc"`
	Dependencies float64 `json:"dependencies"`
	Containers   float64 `json:"containers"`
}

// init sets up defaults for latest result
func init() {
	// Initialize default result so dashboard displays clean message initially
	latestResult = &models.EvaluationResult{
		Project:     "IEEE Research MD-SRI Analysis",
		Environment: "production",
		Timestamp:   time.Now(),
		Decision:    "BLOCK",
		Reason:      "No evaluations executed yet. Run an evaluation via CLI or REST API first.",
	}
}

// StartServer starts the Fiber v2 REST API server.
func StartServer(port int, configPath string, historyService *history.Service) error {
	return StartServerWithContext(context.Background(), port, configPath, historyService)
}

// StartServerWithContext starts the Fiber v2 REST API server and gracefully shuts it down when ctx is canceled.
func StartServerWithContext(ctx context.Context, port int, configPath string, historyService *history.Service) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %d: must be between 1 and 65535", port)
	}
	if ctx.Err() != nil {
		return nil
	}

	app, err := NewApp(configPath, historyService)
	if err != nil {
		return err
	}

	errCh := make(chan error, 1)
	addr := fmt.Sprintf(":%d", port)
	log.Info().Msgf("Starting REST server on %s", addr)

	go func() {
		if err := app.Listen(addr); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		log.Info().Msg("Shutting down REST server gracefully...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := app.ShutdownWithContext(shutdownCtx); err != nil {
			return fmt.Errorf("server shutdown error: %w", err)
		}
		return <-errCh
	case err := <-errCh:
		return err
	}
}

// NewApp creates and configures a Fiber v2 application for MD-SRI without binding a port.
func NewApp(configPath string, historyService *history.Service) (*fiber.App, error) {
	// Verify config loads before launching
	cfg, err := utils.LoadConfig(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load config: %w", err)
	}

	templateDir := "./templates"
	if _, statErr := os.Stat(templateDir); os.IsNotExist(statErr) {
		if _, fallbackErr := os.Stat("../../templates"); fallbackErr == nil {
			templateDir = "../../templates"
		}
	}

	// Setup template engine from local folder templates/
	engine := html.New(templateDir, ".html")

	// Custom template functions for HTML rendering calculations
	engine.AddFunc("mathMul", func(a, b float64) float64 { return a * b })
	engine.AddFunc("mathSub", func(a, b float64) float64 { return a - b })
	engine.AddFunc("mathDiv", func(a, b float64) float64 {
		if b == 0 {
			return 0
		}
		return a / b
	})
	engine.AddFunc("mathMin", func(a, b float64) float64 {
		if a < b {
			return a
		}
		return b
	})
	engine.AddFunc("mathAdd3", func(a, b, c int) int { return a + b + c })
	engine.AddFunc("mathAdd", func(a, b float64) float64 { return a + b })

	app := fiber.New(fiber.Config{
		Views:       engine,
		ViewsLayout: "",
		BodyLimit:   10 * 1024 * 1024, // Enforce 10MB request payload limit (Phase 11 DoS prevention)
	})

	// Health Check endpoint
	app.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "healthy"})
	})

	// HTML Dashboard page serving dynamic report results
	app.Get("/dashboard", func(c *fiber.Ctx) error {
		resultMutex.RLock()
		res := latestResult
		resultMutex.RUnlock()

		return c.Render("dashboard", res)
	})

	// Evaluation endpoint supporting both JSON and multipart form-data
	app.Post("/evaluate", func(c *fiber.Ctx) error {
		// Security Hardening: API Token Authentication (Phase 11)
		token := os.Getenv("API_TOKEN")
		if token != "" {
			authHeader := c.Get(fiber.HeaderAuthorization)
			if !strings.HasPrefix(authHeader, "Bearer ") {
				log.Warn().Msg("Unauthorized attempt to access /evaluate REST endpoint")
				return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "Unauthorized: Invalid or missing API token"})
			}
			provided := strings.TrimPrefix(authHeader, "Bearer ")
			if subtle.ConstantTimeCompare([]byte(provided), []byte(token)) != 1 {
				log.Warn().Msg("Unauthorized attempt to access /evaluate REST endpoint")
				return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "Unauthorized: Invalid or missing API token"})
			}
		}

		var project, envName, buildID string
		var sonarRep, depRep, trivyRep *models.ToolReport
		var sonarBytes, depBytes, trivyBytes []byte
		var repoMetadata models.RepoMetadata
		var loc, deps, containers float64

		contentType := c.Get(fiber.HeaderContentType)

		if strings.HasPrefix(contentType, fiber.MIMEApplicationJSON) {
			// Local file path loading is disabled in JSON requests for security (Fix Path Traversal).
			var req EvaluateRequest
			if err := c.BodyParser(&req); err != nil {
				log.Error().Err(err).Msg("Failed to parse request body")
				return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Invalid JSON request body"})
			}
			project = req.Project
			envName = req.Environment
			buildID = req.Build
			loc = req.LOC
			deps = req.Dependencies
			containers = req.Containers

			if req.Sonar != "" || req.Dependency != "" || req.Trivy != "" {
				log.Error().Msg("Blocked attempt to parse local files via JSON API request")
				return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
					"error": "Parsing local file paths via JSON request is disabled for security. Please upload reports using multipart/form-data.",
				})
			}

			repoMetadata = models.RepoMetadata{
				Repository: stringPtr(req.Repository),
				CommitHash: stringPtr(req.Commit),
				Branch:     stringPtr(req.Branch),
				CommitDate: stringPtr(req.CommitDate),
			}
		} else {
			// Production pipeline: Parse multipart form uploads (curl -F)
			project = c.FormValue("project")
			envName = c.FormValue("environment")
			buildID = c.FormValue("build")

			// Parse SonarQube form upload
			sonarHeader, err := c.FormFile("sonar")
			if err == nil {
				if sonarHeader.Size > 10*1024*1024 {
					log.Error().Msg("SonarQube upload size exceeds 10MB limit")
					return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "SonarQube report file size exceeds 10MB limit"})
				}
				file, err := sonarHeader.Open()
				if err != nil {
					log.Error().Err(err).Msg("Failed to open uploaded sonar report")
					sonarRep = &models.ToolReport{
						ToolName:   "SonarQube",
						Category:   "SAST",
						ScanStatus: models.ScanStatusInvalid,
					}
				} else {
					defer file.Close()
					data, err := io.ReadAll(file)
					if err != nil {
						log.Error().Err(err).Msg("Failed to read uploaded sonar report")
						sonarRep = &models.ToolReport{
							ToolName:   "SonarQube",
							Category:   "SAST",
							ScanStatus: models.ScanStatusInvalid,
						}
					} else {
						sonarBytes = data
						sonarRep, err = parser.ParseSonarQubeBytes(data, cfg)
						if err != nil {
							log.Error().Err(err).Msg("SonarQube upload parse error")
							sonarRep = &models.ToolReport{
								ToolName:   "SonarQube",
								Category:   "SAST",
								ScanStatus: models.ScanStatusInvalid,
							}
						}
					}
				}
			}

			// Parse Dependency Check form upload
			depHeader, err := c.FormFile("dependency")
			if err == nil {
				if depHeader.Size > 10*1024*1024 {
					log.Error().Msg("Dependency Check upload size exceeds 10MB limit")
					return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Dependency Check report file size exceeds 10MB limit"})
				}
				file, err := depHeader.Open()
				if err != nil {
					log.Error().Err(err).Msg("Failed to open uploaded dependency report")
					depRep = &models.ToolReport{
						ToolName:   "OWASP Dependency Check",
						Category:   "SCA",
						ScanStatus: models.ScanStatusInvalid,
					}
				} else {
					defer file.Close()
					data, err := io.ReadAll(file)
					if err != nil {
						log.Error().Err(err).Msg("Failed to read uploaded dependency report")
						depRep = &models.ToolReport{
							ToolName:   "OWASP Dependency Check",
							Category:   "SCA",
							ScanStatus: models.ScanStatusInvalid,
						}
					} else {
						depBytes = data
						depRep, err = parser.ParseDependencyCheckBytes(data, cfg)
						if err != nil {
							log.Error().Err(err).Msg("Dependency Check upload parse error")
							depRep = &models.ToolReport{
								ToolName:   "OWASP Dependency Check",
								Category:   "SCA",
								ScanStatus: models.ScanStatusInvalid,
							}
						}
					}
				}
			}

			// Parse Trivy form upload
			trivyHeader, err := c.FormFile("trivy")
			if err == nil {
				if trivyHeader.Size > 10*1024*1024 {
					log.Error().Msg("Trivy upload size exceeds 10MB limit")
					return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Trivy report file size exceeds 10MB limit"})
				}
				file, err := trivyHeader.Open()
				if err != nil {
					log.Error().Err(err).Msg("Failed to open uploaded trivy report")
					trivyRep = &models.ToolReport{
						ToolName:   "Trivy",
						Category:   "Container",
						ScanStatus: models.ScanStatusInvalid,
					}
				} else {
					defer file.Close()
					data, err := io.ReadAll(file)
					if err != nil {
						log.Error().Err(err).Msg("Failed to read uploaded trivy report")
						trivyRep = &models.ToolReport{
							ToolName:   "Trivy",
							Category:   "Container",
							ScanStatus: models.ScanStatusInvalid,
						}
					} else {
						trivyBytes = data
						trivyRep, err = parser.ParseTrivyBytes(data, cfg)
						if err != nil {
							log.Error().Err(err).Msg("Trivy upload parse error")
							trivyRep = &models.ToolReport{
								ToolName:   "Trivy",
								Category:   "Container",
								ScanStatus: models.ScanStatusInvalid,
							}
						}
					}
				}
			}

			loc = parseFloatDefault(c.FormValue("loc"), 0)
			deps = parseFloatDefault(c.FormValue("dependencies"), 0)
			containers = parseFloatDefault(c.FormValue("containers"), 0)

			repoMetadata = models.RepoMetadata{
				Repository: stringPtr(c.FormValue("repository")),
				CommitHash: stringPtr(c.FormValue("commit")),
				Branch:     stringPtr(c.FormValue("branch")),
				CommitDate: stringPtr(c.FormValue("commit-date")),
			}
		}

		// Defaults for optional fields
		if envName == "" {
			envName = "production"
		}
		if project == "" {
			project = "IEEE Research MD-SRI Analysis"
		}

		// Setup default reports if files were not provided
		if sonarRep == nil {
			sonarRep = &models.ToolReport{
				ToolName:   "SonarQube",
				Category:   "SAST",
				ScanStatus: models.ScanStatusMissing,
			}
		}
		if depRep == nil {
			depRep = &models.ToolReport{
				ToolName:   "OWASP Dependency Check",
				Category:   "SCA",
				ScanStatus: models.ScanStatusMissing,
			}
		}
		if trivyRep == nil {
			trivyRep = &models.ToolReport{
				ToolName:   "Trivy",
				Category:   "Container",
				ScanStatus: models.ScanStatusMissing,
			}
		}

		log.Info().
			Str("project", project).
			Str("build", buildID).
			Str("env", envName).
			Msg("Starting policy evaluation")

		// Evaluate policy
		start := time.Now()
		result, err := evaluator.EvaluatePolicy(project, envName, sonarRep, depRep, trivyRep, cfg, loc, deps, containers)
		if err != nil {
			log.Error().Err(err).Msg("Failed to evaluate policy")
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		result.ExecutionTimeMs = time.Since(start).Milliseconds()

		// Save the build ID in result
		result.Build = buildID

		// Update latestResult store thread-safely
		resultMutex.Lock()
		latestResult = result
		resultMutex.Unlock()

		// Write output/mdsri-report.json
		if err := writeJSONReport(result); err != nil {
			log.Error().Err(err).Msg("Failed to save JSON report to output/")
		}

		// Save evaluation telemetry (Feature 3 & 7)
		if historyService != nil {
			historyService.SaveEvaluation(result, repoMetadata, cfg.CategoryWeights, sonarBytes, depBytes, trivyBytes)
		}

		log.Info().
			Str("decision", result.Decision).
			Float64("overall_score", result.OverallScore).
			Msg("Evaluation completed successfully")

		// Return REST API Response payload matching request specification
		resp := models.EvaluationResponse{
			Project:           result.Project,
			Build:             result.Build,
			Environment:       result.Environment,
			Decision:          result.Decision,
			OverallScore:      result.OverallScore,
			Threshold:         result.Threshold,
			Reason:            result.Reason,
			Metrics:           result.Metrics,
			ScanStatus:        result.ScanStatus,
			DeploymentAllowed: result.Decision == "PASS",
			PolicyVersion:     result.PolicyVersion,
		}

		slackEnabled := cfg.SlackEnabled
		if envSlackEnabled := os.Getenv("SLACK_ENABLED"); envSlackEnabled != "" {
			slackEnabled = (envSlackEnabled == "true" || envSlackEnabled == "1")
		}

		if slackEnabled {
			go utils.SendSlackNotification(cfg.SlackWebhookURL, resp)
		}

		return c.JSON(resp)
	})

	return app, nil
}

func writeJSONReport(result *models.EvaluationResult) error {
	if err := os.MkdirAll("output", 0755); err != nil {
		return err
	}

	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile("output/mdsri-report.json", data, 0644)
}

// SetLatestResult sets the latest result (useful for populating from CLI runs)
func SetLatestResult(result *models.EvaluationResult) {
	resultMutex.Lock()
	latestResult = result
	resultMutex.Unlock()
}

func stringPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func parseFloatDefault(val string, def float64) float64 {
	if val == "" {
		return def
	}
	var res float64
	if _, err := fmt.Sscanf(val, "%f", &res); err != nil {
		return def
	}
	return res
}
