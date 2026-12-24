package server

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"mdsri-engine/internal/history"
	"mdsri-engine/internal/models"
)

var (
	testServerOnce sync.Once
	testServerErr  error
)

func startTestServer() {
	testServerOnce.Do(func() {
		port := 9876
		configPath := "../../configs/config_test.yaml" // path relative to internal/server/

		db, err := history.InitDB("file::memory:?cache=shared")
		if err != nil {
			testServerErr = err
			return
		}
		repo := history.NewGORMRepository(db)
		historyService := history.NewService(repo)

		go func() {
			_ = StartServer(port, configPath, historyService)
		}()

		// Wait a moment for server to start
		time.Sleep(500 * time.Millisecond)
	})
}

func TestEvaluate_HandlesSlackGracefully(t *testing.T) {
	startTestServer()
	if testServerErr != nil {
		t.Fatalf("Failed to start test server: %v", testServerErr)
	}

	// We will send a request with JSON payload
	url := "http://localhost:9876/evaluate"
	reqBody, _ := json.Marshal(map[string]string{
		"project":     "Test Graceful Slack",
		"environment": "production",
		"build":       "test-build-1",
	})

	// Make request
	resp, err := http.Post(url, "application/json", bytes.NewBuffer(reqBody))
	if err != nil {
		t.Fatalf("Failed to send POST request: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status 200 OK, got %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("Failed to read response body: %v", err)
	}

	var evalResp models.EvaluationResponse
	if err := json.Unmarshal(body, &evalResp); err != nil {
		t.Fatalf("Failed to unmarshal response: %v", err)
	}

	if evalResp.Project != "Test Graceful Slack" {
		t.Errorf("Expected project 'Test Graceful Slack', got '%s'", evalResp.Project)
	}
	if evalResp.Decision != "PASS" {
		t.Errorf("Expected decision 'PASS', got '%s'", evalResp.Decision)
	}
}

func TestEvaluate_REST_EvaluationError(t *testing.T) {
	startTestServer()
	if testServerErr != nil {
		t.Fatalf("Failed to start test server: %v", testServerErr)
	}

	url := "http://localhost:9876/evaluate"

	// Create multipart form body
	bodyBuf := &bytes.Buffer{}
	bodyWriter := multipart.NewWriter(bodyBuf)

	// Add fields
	_ = bodyWriter.WriteField("project", "Test Error REST")
	_ = bodyWriter.WriteField("environment", "production")
	_ = bodyWriter.WriteField("build", "test-build-error")

	// Add a malformed sonar report file
	fileWriter, _ := bodyWriter.CreateFormFile("sonar", "sonar.json")
	_, _ = fileWriter.Write([]byte(`{invalid-json`)) // Malformed JSON!
	_ = bodyWriter.Close()

	// Make request
	req, _ := http.NewRequest("POST", url, bodyBuf)
	req.Header.Set("Content-Type", bodyWriter.FormDataContentType())

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Failed to send POST request: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status 200 OK, got %d", resp.StatusCode)
	}

	body, _ := io.ReadAll(resp.Body)
	var evalResp models.EvaluationResponse
	if err := json.Unmarshal(body, &evalResp); err != nil {
		t.Fatalf("Failed to unmarshal response: %v", err)
	}

	if evalResp.Decision != "EVALUATION_ERROR" {
		t.Errorf("Expected decision 'EVALUATION_ERROR', got '%s'", evalResp.Decision)
	}
	if evalResp.DeploymentAllowed {
		t.Errorf("Expected deployment_allowed to be false, got true")
	}
}

func TestEvaluate_APITokenAuth(t *testing.T) {
	startTestServer()
	if testServerErr != nil {
		t.Fatalf("Failed to start test server: %v", testServerErr)
	}

	// Set API_TOKEN env
	os.Setenv("API_TOKEN", "testsecrettoken")
	defer os.Unsetenv("API_TOKEN")

	url := "http://localhost:9876/evaluate"
	reqBody, _ := json.Marshal(map[string]string{
		"project":     "Test Auth",
		"environment": "production",
		"build":       "test-build-auth",
	})

	// 1. Request without token -> should fail with 401 Unauthorized
	resp, err := http.Post(url, "application/json", bytes.NewBuffer(reqBody))
	if err != nil {
		t.Fatalf("Failed to send POST request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("Expected status 401 Unauthorized, got %d", resp.StatusCode)
	}

	// 2. Request with correct token -> should pass with 200 OK
	client := &http.Client{}
	req, _ := http.NewRequest("POST", url, bytes.NewBuffer(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer testsecrettoken")

	resp2, err := client.Do(req)
	if err != nil {
		t.Fatalf("Failed to send POST request: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200 OK with valid API token, got %d", resp2.StatusCode)
	}
}
