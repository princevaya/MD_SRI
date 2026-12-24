package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"mdsri-engine/internal/history"
	"mdsri-engine/internal/models"
)

func newTestServerApp(t *testing.T) *http.Client {
	t.Helper()
	t.Cleanup(func() {
		_ = os.RemoveAll("reports")
		_ = os.RemoveAll("output")
	})
	return &http.Client{}
}

func TestServer_HealthAndDashboard(t *testing.T) {
	_ = newTestServerApp(t)

	app, err := NewApp("../../configs/config_test.yaml", nil)
	if err != nil {
		t.Fatalf("NewApp failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("GET /health failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 for /health, got %d", resp.StatusCode)
	}

	dashReq := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	dashResp, err := app.Test(dashReq, -1)
	if err != nil {
		t.Fatalf("GET /dashboard failed: %v", err)
	}
	defer dashResp.Body.Close()
	if dashResp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 for /dashboard, got %d", dashResp.StatusCode)
	}
	bodyBytes, _ := io.ReadAll(dashResp.Body)
	if !strings.Contains(string(bodyBytes), "MD-SRI") {
		t.Errorf("expected dashboard HTML to contain MD-SRI")
	}
}

func TestServer_EvaluateValidationAndAuth(t *testing.T) {
	_ = newTestServerApp(t)

	db, err := history.InitDB("file:mem_server_api?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	svc := history.NewService(history.NewGORMRepository(db))
	app, err := NewApp("../../configs/config.yaml", svc)
	if err != nil {
		t.Fatalf("NewApp failed: %v", err)
	}

	// 1. Auth enforcement
	t.Setenv("API_TOKEN", "super-secret-token")
	unauthReq := httptest.NewRequest(http.MethodPost, "/evaluate", strings.NewReader(`{}`))
	unauthReq.Header.Set("Content-Type", "application/json")
	unauthResp, err := app.Test(unauthReq, -1)
	if err != nil {
		t.Fatal(err)
	}
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 without token, got %d", unauthResp.StatusCode)
	}

	wrongReq := httptest.NewRequest(http.MethodPost, "/evaluate", strings.NewReader(`{}`))
	wrongReq.Header.Set("Content-Type", "application/json")
	wrongReq.Header.Set("Authorization", "Bearer wrong-token")
	wrongResp, err := app.Test(wrongReq, -1)
	if err != nil {
		t.Fatal(err)
	}
	if wrongResp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 with wrong token, got %d", wrongResp.StatusCode)
	}

	// Clear token for remaining tests
	t.Setenv("API_TOKEN", "")

	// 2. Malformed JSON
	badJSONReq := httptest.NewRequest(http.MethodPost, "/evaluate", strings.NewReader(`{bad`))
	badJSONReq.Header.Set("Content-Type", "application/json")
	badJSONResp, err := app.Test(badJSONReq, -1)
	if err != nil {
		t.Fatal(err)
	}
	if badJSONResp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for malformed JSON, got %d", badJSONResp.StatusCode)
	}

	// 3. Path traversal / local file path rejection in JSON
	pathReq := httptest.NewRequest(http.MethodPost, "/evaluate", strings.NewReader(`{"sonar":"/etc/passwd"}`))
	pathReq.Header.Set("Content-Type", "application/json")
	pathResp, err := app.Test(pathReq, -1)
	if err != nil {
		t.Fatal(err)
	}
	if pathResp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for local file path in JSON, got %d", pathResp.StatusCode)
	}

	// 4. Unknown environment
	envReq := httptest.NewRequest(http.MethodPost, "/evaluate", strings.NewReader(`{"environment":"unknown-env"}`))
	envReq.Header.Set("Content-Type", "application/json")
	envResp, err := app.Test(envReq, -1)
	if err != nil {
		t.Fatal(err)
	}
	if envResp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for unknown environment, got %d", envResp.StatusCode)
	}

	// 5. Valid multipart upload across all 3 dimensions
	bodyBuf := &bytes.Buffer{}
	writer := multipart.NewWriter(bodyBuf)
	_ = writer.WriteField("project", "API-Multipart-Test")
	_ = writer.WriteField("environment", "production")
	_ = writer.WriteField("build", "42")

	addFile := func(field, filename, content string) {
		part, err := writer.CreateFormFile(field, filename)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write([]byte(content))
	}
	addFile("sonar", "sonar.json", `{"issues": []}`)
	addFile("dependency", "dependency.json", `{"dependencies": []}`)
	addFile("trivy", "trivy.json", `{"Results": []}`)
	_ = writer.Close()

	multiReq := httptest.NewRequest(http.MethodPost, "/evaluate", bodyBuf)
	multiReq.Header.Set("Content-Type", writer.FormDataContentType())
	multiResp, err := app.Test(multiReq, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer multiResp.Body.Close()
	if multiResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid multipart upload, got %d", multiResp.StatusCode)
	}

	var evalResp models.EvaluationResponse
	if err := json.NewDecoder(multiResp.Body).Decode(&evalResp); err != nil {
		t.Fatal(err)
	}
	if evalResp.Decision != "PASS" || !evalResp.DeploymentAllowed {
		t.Errorf("expected PASS/true for empty valid reports, got (%s, %v)", evalResp.Decision, evalResp.DeploymentAllowed)
	}

	svc.Wait()
}

func TestStartServerWithContext_ValidationAndShutdown(t *testing.T) {
	if err := StartServerWithContext(context.Background(), 0, "../../configs/config_test.yaml", nil); err == nil {
		t.Error("expected error for invalid port 0")
	}
	if err := StartServerWithContext(context.Background(), 70000, "../../configs/config_test.yaml", nil); err == nil {
		t.Error("expected error for invalid port 70000")
	}
	if _, err := NewApp("nonexistent.yaml", nil); err == nil {
		t.Error("expected error for nonexistent config")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := StartServerWithContext(ctx, 19877, "../../configs/config_test.yaml", nil); err != nil {
		t.Errorf("expected clean shutdown on canceled context, got %v", err)
	}
}
