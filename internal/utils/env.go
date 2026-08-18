package utils

import (
	"bufio"
	"os"
	"strings"

	"github.com/rs/zerolog/log"
)

// LoadEnv reads a .env file if it exists in the current directory or parent directories and sets env variables.
func LoadEnv() {
	var file *os.File
	var err error
	path := ".env"

	// Try searching up to 3 parent directories
	for i := 0; i < 4; i++ {
		file, err = os.Open(path)
		if err == nil {
			break
		}
		path = "../" + path
	}

	if err != nil {
		log.Info().Msg(".env file not found in current or parent directories. Skipping .env loading.")
		return
	}
	defer file.Close()

	log.Info().Msgf("Loading environment variables from %s...", path)
	scanner := bufio.NewScanner(file)
	loadedCount := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])

		// Strip quotes if present
		if (strings.HasPrefix(value, "\"") && strings.HasSuffix(value, "\"")) ||
			(strings.HasPrefix(value, "'") && strings.HasSuffix(value, "'")) {
			value = value[1 : len(value)-1]
		}

		if err := os.Setenv(key, value); err != nil {
			log.Error().Err(err).Msgf("Failed to set env variable %s", key)
		} else {
			loadedCount++
		}
	}
	log.Info().Msgf("Successfully loaded %d environment variables from %s", loadedCount, path)
}
