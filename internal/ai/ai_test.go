package ai

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"supool_rsyslogs/internal/model"
)

func TestNormalizeEndpoint(t *testing.T) {
	ep1, leg1 := NormalizeEndpoint("http://127.0.0.1:1234/v1/completions")
	if ep1 != "http://127.0.0.1:1234/v1/completions" || !leg1 {
		t.Fatalf("expected legacy completions endpoint, got ep=%s leg=%v", ep1, leg1)
	}
	ep2, leg2 := NormalizeEndpoint("http://127.0.0.1:11434/v1")
	if ep2 != "http://127.0.0.1:11434/v1/chat/completions" || leg2 {
		t.Fatalf("expected normalized chat endpoint, got ep=%s leg=%v", ep2, leg2)
	}
	ep3, leg3 := NormalizeEndpoint("https://api.openai.com/v1/chat/completions")
	if ep3 != "https://api.openai.com/v1/chat/completions" || leg3 {
		t.Fatalf("expected chat completions endpoint, got ep=%s leg=%v", ep3, leg3)
	}
}

func TestAnalyzeOfflineAndDualLLMEndpoints(t *testing.T) {
	logs := []model.LogEntry{
		{ID: 1, ReceivedAt: "2026-12-28 03:10:01", SourceIP: "10.0.0.1", Host: "web-01", LogSource: "sshd", Severity: 3, Level: "ERROR", Message: "Failed password for invalid user admin from 1.2.3.4", RawContent: "Failed password for invalid user admin from 1.2.3.4"},
		{ID: 2, ReceivedAt: "2026-12-28 03:10:05", SourceIP: "10.0.0.1", Host: "web-01", LogSource: "kernel", Severity: 2, Level: "ERROR", Message: "Out of memory: Killed process 2048 (java)", RawContent: "Out of memory: Killed process 2048 (java)"},
	}

	// 1. 离线专家引擎
	offRec, err := Analyze(context.Background(), model.AIConfigStored{}, "", logs, "排查安全与宕机", "offline")
	if err != nil {
		t.Fatalf("offline analyze failed: %v", err)
	}
	if offRec.RiskLevel != "HIGH" || len(offRec.Findings) < 2 {
		t.Fatalf("expected HIGH risk with >=2 findings, got risk=%s findings=%d", offRec.RiskLevel, len(offRec.Findings))
	}

	// 2. Mock /v1/chat/completions
	chatSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"# 深度分析\n\n确认遭受 SSH 爆破并伴随 Java OOM 强杀。"}}]}`))
	}))
	defer chatSrv.Close()

	cfg := model.AIConfigStored{
		Enabled:        true,
		APIURL:         chatSrv.URL + "/v1",
		Model:          "mock-chat",
		TimeoutSeconds: 15,
		MaxInputTokens: 6000,
	}
	llmRec, err := Analyze(context.Background(), cfg, "sk-test", logs, "", "llm")
	if err != nil || llmRec.Mode != "llm" || !strings.Contains(llmRec.Content, "OOM") {
		t.Fatalf("chat LLM failed: err=%v rec=%+v", err, llmRec)
	}

	// 3. Mock /v1/completions
	compSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"text":"Legacy completions report: SSH brute force detected."}]}`))
	}))
	defer compSrv.Close()

	cfgComp := model.AIConfigStored{
		Enabled:        true,
		APIURL:         compSrv.URL + "/v1/completions",
		Model:          "gemma-4-e4b-it",
		TimeoutSeconds: 15,
		MaxInputTokens: 6000,
	}
	compRec, err := Analyze(context.Background(), cfgComp, "", logs, "", "llm")
	if err != nil || !strings.Contains(compRec.Content, "brute force") {
		t.Fatalf("legacy completions failed: err=%v rec=%+v", err, compRec)
	}
}
