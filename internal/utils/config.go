package utils

import (
	"fmt"
	"io"
	"math"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
	"mdsri-engine/internal/models"
)

// LoadConfig reads the configuration file at the given path and decodes it.
func LoadConfig(path string) (*models.Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open config file: %w", err)
	}
	defer file.Close()

	data, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var config models.Config
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("failed to parse yaml config: %w", err)
	}

	if err := ValidateConfig(&config); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	return &config, nil
}

// ValidateConfig validates that configuration parameters are mathematically logical.
func ValidateConfig(config *models.Config) error {
	if config == nil {
		return fmt.Errorf("configuration cannot be nil")
	}
	if len(config.Environments) == 0 {
		return fmt.Errorf("at least one environment policy must be defined")
	}
	for envName, pol := range config.Environments {
		if pol.Threshold < 0 || math.IsNaN(pol.Threshold) || math.IsInf(pol.Threshold, 0) {
			return fmt.Errorf("environment '%s' threshold must be a finite non-negative number (got %v)", envName, pol.Threshold)
		}
	}
	// Category weights must sum to 1.0 (with a tiny float epsilon margin)
	totalCategoryWeight := config.CategoryWeights.SAST + config.CategoryWeights.SCA + config.CategoryWeights.Container
	if totalCategoryWeight < 0.99 || totalCategoryWeight > 1.01 {
		return fmt.Errorf("category weights must sum up to exactly 1.0 (found %f)", totalCategoryWeight)
	}

	if config.SeverityWeights.Critical < 0 || config.SeverityWeights.High < 0 ||
		config.SeverityWeights.Medium < 0 || config.SeverityWeights.Low < 0 {
		return fmt.Errorf("severity weights cannot be negative")
	}

	// Validate boundaries order
	if config.SeverityBoundaries.Critical > 10.0 || config.SeverityBoundaries.Low < 0.0 {
		return fmt.Errorf("severity boundaries must be within [0.0, 10.0]")
	}
	if config.SeverityBoundaries.Critical < config.SeverityBoundaries.High ||
		config.SeverityBoundaries.High < config.SeverityBoundaries.Medium ||
		config.SeverityBoundaries.Medium < config.SeverityBoundaries.Low {
		return fmt.Errorf("severity boundaries must be ordered: critical >= high >= medium >= low")
	}

	// Validate default severities match boundaries
	if config.DefaultNumericSeverities.Critical < config.SeverityBoundaries.Critical || config.DefaultNumericSeverities.Critical > 10.0 {
		return fmt.Errorf("default critical numeric severity must be in [%.2f, 10.0]", config.SeverityBoundaries.Critical)
	}
	if config.DefaultNumericSeverities.High < config.SeverityBoundaries.High || config.DefaultNumericSeverities.High >= config.SeverityBoundaries.Critical {
		return fmt.Errorf("default high numeric severity must be in [%.2f, %.2f)", config.SeverityBoundaries.High, config.SeverityBoundaries.Critical)
	}
	if config.DefaultNumericSeverities.Medium < config.SeverityBoundaries.Medium || config.DefaultNumericSeverities.Medium >= config.SeverityBoundaries.High {
		return fmt.Errorf("default medium numeric severity must be in [%.2f, %.2f)", config.SeverityBoundaries.Medium, config.SeverityBoundaries.High)
	}
	if config.DefaultNumericSeverities.Low < config.SeverityBoundaries.Low || config.DefaultNumericSeverities.Low >= config.SeverityBoundaries.Medium {
		return fmt.Errorf("default low numeric severity must be in [%.2f, %.2f)", config.SeverityBoundaries.Low, config.SeverityBoundaries.Medium)
	}

	// Validate required scan dimensions
	for _, dim := range config.RequiredScanDimensions {
		if dim != "sast" && dim != "sca" && dim != "container" {
			return fmt.Errorf("invalid required scan dimension: %s (must be sast, sca, or container)", dim)
		}
	}

	// Policy validation for accidentally empty required dimensions list
	if len(config.RequiredScanDimensions) == 0 && !config.AllowEmptyRequiredDimensions {
		return fmt.Errorf("required_scan_dimensions is empty, but allow_empty_required_dimensions is not explicitly set to true")
	}

	// Standard environment priority order dictionary for hierarchy validation
	var envPriority = map[string]int{
		"development": 1,
		"dev":         1,
		"testing":     2,
		"test":        2,
		"staging":     3,
		"stage":       3,
		"production":  4,
		"prod":        4,
	}

	// Validate policy ordering for standard environment sequences: dev >= testing >= staging >= production
	for name1, policy1 := range config.Environments {
		p1, ok1 := envPriority[strings.ToLower(name1)]
		if !ok1 {
			continue
		}
		for name2, policy2 := range config.Environments {
			p2, ok2 := envPriority[strings.ToLower(name2)]
			if !ok2 {
				continue
			}
			if p1 < p2 && policy1.Threshold < policy2.Threshold {
				return fmt.Errorf("invalid policy hierarchy: environment '%s' (threshold %f) must be >= '%s' (threshold %f)", name1, policy1.Threshold, name2, policy2.Threshold)
			}
		}
	}

	return nil
}
