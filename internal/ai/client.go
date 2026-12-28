package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"supool_rsyslogs/internal/model"
	"supool_rsyslogs/internal/security"
)

const (
	maxResponseBytes     = 4 * 1024 * 1024 // 4MB
	maxLogsPerPrompt     = 300
	maxSingleLineRunes   = 420
	minPromptRunes       = 1800
	defaultMaxOutputTok  = 1536
	maxBatchesPerAnalyze = 6
	systemOverheadTokens = 360
)

type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	Temperature float64       `json:"temperature,omitempty"`
	MaxTokens   int           `json:"max_tokens,omitempty"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type completionRequest struct {
	Model       string  `json:"model"`
	Prompt      string  `json:"prompt"`
	Temperature float64 `json:"temperature,omitempty"`
	MaxTokens   int     `json:"max_tokens,omitempty"`
}

type unifiedAIResponse struct {
	Choices []struct {
		Text    string `json:"text"`
		Message *struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"message,omitempty"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    any    `json:"code"`
	} `json:"error,omitempty"`
}

// ValidateConfig 校验 AI 接口 URL 与模型名称的合法性。
func ValidateConfig(apiURL string, modelName string) error {
	trimmedURL := strings.TrimSpace(apiURL)
	if trimmedURL == "" {
		return errors.New("API URL 不能为空")
	}
	u, err := url.Parse(trimmedURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("API URL 格式无效，仅支持 http:// 或 https:// 完整地址")
	}
	trimmedModel := strings.TrimSpace(modelName)
	if trimmedModel == "" {
		return errors.New("模型名称不能为空")
	}
	if len(trimmedModel) > 128 || strings.ContainsAny(trimmedModel, "\r\n\t ") {
		return errors.New("模型名称格式无效，不能包含空白字符或过长")
	}
	return nil
}

// NormalizeEndpoint 智能兼容三种常见配置：
// 1. 完整 /v1/completions（使用 prompt）
// 2. 完整 /v1/chat/completions（使用 messages）
// 3. Base URL（如 http://127.0.0.1:11434/v1）自动补全为 /chat/completions
func NormalizeEndpoint(apiURL string) (endpoint string, legacyCompletions bool) {
	trimmed := strings.TrimRight(strings.TrimSpace(apiURL), "/")
	if trimmed == "" {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return trimmed, false
	}
	p := strings.ToLower(strings.TrimRight(u.Path, "/"))
	if strings.HasSuffix(p, "/chat/completions") {
		return trimmed, false
	}
	if strings.HasSuffix(p, "/completions") {
		return trimmed, true
	}
	return trimmed + "/chat/completions", false
}

// TestConnection 测试配置的外部/本地 AI 接口连通性。
func TestConnection(ctx context.Context, cfg model.AIConfigStored, apiKey string) (string, int64, error) {
	if err := ValidateConfig(cfg.APIURL, cfg.Model); err != nil {
		return "", 0, err
	}
	timeoutSec := cfg.TimeoutSeconds
	if timeoutSec <= 0 || timeoutSec > 30 {
		timeoutSec = 30
	}
	start := time.Now()
	reply, err := doSingleAIRequest(ctx, cfg, apiKey, timeoutSec, "你是接口连通性测试助手。", "请仅回复：OK", 32)
	if err != nil {
		return "", time.Since(start).Milliseconds(), err
	}
	return reply, time.Since(start).Milliseconds(), nil
}

// Analyze 融合外部大模型分析与内置离线智能日志专家引擎：
// - mode="offline": 直接使用零联网离线专家引擎
// - mode="llm": 强制调用外部大模型（自动适配 /v1/completions 与 /v1/chat/completions、按服务器归组折叠、Token 分批、上下文超限重试）
// - mode="auto" (默认): 若已启用且配置了外部大模型则优先调用 LLM，失败时自动降级离线专家引擎并保留异常发现与排查命令
func Analyze(ctx context.Context, cfg model.AIConfigStored, apiKey string, logs []model.LogEntry, question string, mode string) (model.AIReportRecord, error) {
	if len(logs) == 0 {
		return model.AIReportRecord{}, errors.New("请先勾选至少一条日志后再执行 AI 分析")
	}

	selected := logs
	if len(selected) > maxLogsPerPrompt {
		selected = selected[:maxLogsPerPrompt]
	}

	start := time.Now()
	// 始终先跑一次毫秒级离线专家引擎，获取结构化风险评级、异常卡片与排查命令
	baseRec := AnalyzeOffline(selected, question)

	normMode := strings.ToLower(strings.TrimSpace(mode))
	if normMode == "" {
		normMode = "auto"
	}

	useLLM := false
	switch normMode {
	case "offline":
		useLLM = false
	case "llm":
		useLLM = true
	default: // auto
		useLLM = cfg.Enabled && strings.TrimSpace(cfg.APIURL) != "" && strings.TrimSpace(cfg.Model) != ""
	}

	if !useLLM {
		baseRec.ElapsedMs = time.Since(start).Milliseconds()
		return baseRec, nil
	}

	llmContent, err := analyzeWithLLM(ctx, cfg, apiKey, selected, baseRec, question)
	if err != nil {
		if normMode == "llm" {
			return model.AIReportRecord{}, err
		}
		// auto 模式下自动降级离线专家引擎
		baseRec.Summary += "（外部大模型调用失败，已自动降级为数普离线专家引擎：" + err.Error() + "）"
		baseRec.Content = BuildOfflineMarkdown(baseRec, selected)
		baseRec.ElapsedMs = time.Since(start).Milliseconds()
		return baseRec, nil
	}

	baseRec.Mode = "llm"
	baseRec.Model = strings.TrimSpace(cfg.Model)
	baseRec.Content = llmContent
	for _, line := range strings.Split(llmContent, "\n") {
		t := strings.TrimSpace(strings.TrimLeft(line, "#*- "))
		if len([]rune(t)) >= 12 {
			runes := []rune(t)
			if len(runes) > 160 {
				t = string(runes[:160]) + "..."
			}
			baseRec.Summary = t
			break
		}
	}
	baseRec.ElapsedMs = time.Since(start).Milliseconds()
	return baseRec, nil
}

func analyzeWithLLM(
	ctx context.Context,
	cfg model.AIConfigStored,
	apiKey string,
	selected []model.LogEntry,
	baseRec model.AIReportRecord,
	question string,
) (string, error) {
	if err := ValidateConfig(cfg.APIURL, cfg.Model); err != nil {
		return "", err
	}

	timeoutSec := cfg.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = model.DefaultAITimeoutSec
	}
	if timeoutSec > model.MaxAITimeoutSec {
		timeoutSec = model.MaxAITimeoutSec
	}

	maxInputTokens := cfg.MaxInputTokens
	if maxInputTokens <= 0 {
		maxInputTokens = model.DefaultAIMaxInputTokens
	}
	if maxInputTokens < model.MinAIMaxInputTokens {
		maxInputTokens = model.MinAIMaxInputTokens
	}
	if maxInputTokens > model.MaxAIMaxInputTokens {
		maxInputTokens = model.MaxAIMaxInputTokens
	}

	formattedLines := formatGroupedCompactLogs(selected)

	logBudgetTokens := maxInputTokens - systemOverheadTokens
	if logBudgetTokens < 600 {
		logBudgetTokens = 600
	}

	batches := splitLinesByTokenBudget(formattedLines, logBudgetTokens, maxBatchesPerAnalyze)
	if len(batches) == 0 {
		return "", errors.New("所选日志内容为空，无法分析")
	}

	systemPrompt := "你是一名资深 Linux 运维与安全日志分析专家（SOC/AIOps）。请针对用户勾选的日志，使用清晰简洁的中文 Markdown 输出：" +
		"1) 总体风险评级与核心异常摘要；2) 关键异常事件时间线与根因分析（区分安全入侵与系统/服务故障）；" +
		"3) 可直接执行的 Linux 排查命令与修复步骤；4) 长期预防与监控建议。不要编造日志中未出现的事实。"
	if extra := strings.TrimSpace(cfg.ExtraPrompt); extra != "" {
		systemPrompt += "\n补充分析要求：" + extra
	}

	questionPrefix := ""
	if q := strings.TrimSpace(question); q != "" {
		questionPrefix = "用户重点关注问题：" + q + "\n"
	}

	if len(batches) == 1 {
		userPrompt := fmt.Sprintf("%s初步统计：%s\n\n以下是用户选中的 %d 条日志（已按服务器归类去重精简），请进行深度分析：\n\n%s",
			questionPrefix, baseRec.Summary, len(selected), strings.Join(batches[0], "\n"))
		return sendWithContextRetry(ctx, cfg, apiKey, timeoutSec, systemPrompt, userPrompt, defaultMaxOutputTok)
	}

	var sections []string
	for idx, batch := range batches {
		userPrompt := fmt.Sprintf("%s以下是用户选中日志的第 %d/%d 批（共选中 %d 条，单批输入上限约 %d tokens），请提炼本批次的核心异常、可能原因与处理建议：\n\n%s",
			questionPrefix, idx+1, len(batches), len(selected), maxInputTokens, strings.Join(batch, "\n"))
		part, err := sendWithContextRetry(ctx, cfg, apiKey, timeoutSec, systemPrompt, userPrompt, 1024)
		if err != nil {
			return "", fmt.Errorf("第 %d/%d 批分析失败: %w", idx+1, len(batches), err)
		}
		sections = append(sections, fmt.Sprintf("## 【第 %d/%d 批分析】\n\n%s", idx+1, len(batches), part))
	}

	header := fmt.Sprintf("> 注：所选 %d 条日志按请求输入上限（%d tokens）已自动拆分为 %d 批完成分析。\n\n", len(selected), maxInputTokens, len(batches))
	return header + strings.Join(sections, "\n\n---\n\n"), nil
}

// formatGroupedCompactLogs 按服务器来源（SourceIP + Host）归组，并对连续重复日志折叠以节省 Token。
func formatGroupedCompactLogs(logs []model.LogEntry) []string {
	type serverGroup struct {
		key      string
		sourceIP string
		host     string
		entries  []model.LogEntry
	}

	groupIndex := make(map[string]int)
	var groups []*serverGroup

	for _, entry := range logs {
		ip := strings.TrimSpace(entry.SourceIP)
		host := strings.TrimSpace(entry.Host)
		key := ip + "|" + host
		idx, ok := groupIndex[key]
		if !ok {
			idx = len(groups)
			groupIndex[key] = idx
			groups = append(groups, &serverGroup{
				key:      key,
				sourceIP: ip,
				host:     host,
			})
		}
		groups[idx].entries = append(groups[idx].entries, entry)
	}

	var out []string
	for _, g := range groups {
		var header string
		if g.host != "" && g.host != g.sourceIP {
			header = fmt.Sprintf("=== 服务器 IP=%s 主机=%s ===", g.sourceIP, g.host)
		} else if g.sourceIP != "" {
			header = fmt.Sprintf("=== 服务器 IP=%s ===", g.sourceIP)
		} else {
			header = fmt.Sprintf("=== 服务器 主机=%s ===", g.host)
		}
		out = append(out, header)

		type compacted struct {
			key   string
			line  string
			count int
		}
		var items []compacted
		for _, entry := range g.entries {
			rawBody := entry.RawContent
			if strings.TrimSpace(rawBody) == "" {
				rawBody = entry.Message
			}
			body := cleanAndTruncate(rawBody, maxSingleLineRunes)
			dedupKey := entry.LogSource + "|" + entry.Level + "|" + body
			if n := len(items); n > 0 && items[n-1].key == dedupKey {
				items[n-1].count++
				continue
			}
			line := fmt.Sprintf("[%s] [%s] [%s] %s",
				entry.ReceivedAt, entry.LogSource, entry.Level, body)
			items = append(items, compacted{key: dedupKey, line: line, count: 1})
		}

		for i, it := range items {
			if it.count > 1 {
				out = append(out, fmt.Sprintf("%d. %s (重复%d次)", i+1, it.line, it.count))
			} else {
				out = append(out, fmt.Sprintf("%d. %s", i+1, it.line))
			}
		}
	}
	return out
}

func estimateTokens(s string) int {
	var nonASCII, ascii int
	for _, r := range s {
		if r > 127 {
			nonASCII++
		} else {
			ascii++
		}
	}
	return int(math.Ceil(float64(nonASCII)*1.1 + float64(ascii)/2.8))
}

func splitLinesByTokenBudget(lines []string, maxTokensPerBatch int, maxBatches int) [][]string {
	var batches [][]string
	var cur []string
	curTokens := 0
	lastServerHeader := ""

	for _, line := range lines {
		isHeader := strings.HasPrefix(line, "=== 服务器 ")
		if isHeader {
			lastServerHeader = line
		}
		lineTok := estimateTokens(line) + 2

		if len(cur) > 0 && curTokens+lineTok > maxTokensPerBatch {
			batches = append(batches, cur)
			if len(batches) >= maxBatches {
				return batches
			}
			cur = nil
			curTokens = 0
			if !isHeader && lastServerHeader != "" {
				cur = append(cur, lastServerHeader)
				curTokens += estimateTokens(lastServerHeader) + 2
			}
		}
		cur = append(cur, line)
		curTokens += lineTok
	}
	if len(cur) > 0 && len(batches) < maxBatches {
		batches = append(batches, cur)
	}
	return batches
}

func sendWithContextRetry(
	ctx context.Context,
	cfg model.AIConfigStored,
	apiKey string,
	timeoutSec int,
	systemPrompt string,
	userPrompt string,
	maxTokens int,
) (string, error) {
	curPrompt := userPrompt
	curMaxTok := maxTokens

	for attempt := 0; attempt < 3; attempt++ {
		content, err := doSingleAIRequest(ctx, cfg, apiKey, timeoutSec, systemPrompt, curPrompt, curMaxTok)
		if err == nil {
			return content, nil
		}
		if !isContextLengthError(err) || attempt == 2 {
			return "", err
		}
		runes := []rune(curPrompt)
		nextLen := len(runes) / 2
		if nextLen < minPromptRunes {
			nextLen = minPromptRunes
		}
		if nextLen >= len(runes) {
			return "", err
		}
		curPrompt = string(runes[:nextLen]) + "\n... [日志内容超出模型上下文上限，已自动截断后重试]"
		if curMaxTok > 1024 {
			curMaxTok = 1024
		}
	}
	return "", errors.New("AI 请求超出模型上下文限制，请调小 AI 请求输入 Tokens 上限或调大模型服务端 Context Length")
}

func doSingleAIRequest(
	ctx context.Context,
	cfg model.AIConfigStored,
	apiKey string,
	timeoutSec int,
	systemPrompt string,
	userPrompt string,
	maxTokens int,
) (string, error) {
	endpoint, isLegacy := NormalizeEndpoint(cfg.APIURL)
	temp := cfg.Temperature
	if temp < 0 || temp > 2 {
		temp = model.DefaultAITemperature
	}

	var payload []byte
	var err error
	if isLegacy {
		reqBody := completionRequest{
			Model:       strings.TrimSpace(cfg.Model),
			Prompt:      systemPrompt + "\n\n" + userPrompt + "\n\n分析报告：\n",
			Temperature: temp,
			MaxTokens:   maxTokens,
		}
		payload, err = json.Marshal(reqBody)
	} else {
		reqBody := chatRequest{
			Model: strings.TrimSpace(cfg.Model),
			Messages: []chatMessage{
				{Role: "system", Content: systemPrompt},
				{Role: "user", Content: userPrompt},
			},
			Temperature: temp,
			MaxTokens:   maxTokens,
		}
		payload, err = json.Marshal(reqBody)
	}
	if err != nil {
		return "", fmt.Errorf("构造 AI 请求体失败: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("创建 AI HTTP 请求失败: %s", security.SanitizeError(err, apiKey))
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if trimmedKey := strings.TrimSpace(apiKey); trimmedKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+trimmedKey)
	}

	client := &http.Client{
		Timeout: time.Duration(timeoutSec) * time.Second,
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return "", fmt.Errorf("AI 请求超时（已超过 %d 秒），请检查接口服务状态或适当延长超时时间", timeoutSec)
		}
		return "", fmt.Errorf("AI 接口请求失败: %s", security.SanitizeError(err, apiKey))
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return "", fmt.Errorf("读取 AI 响应失败: %s", security.SanitizeError(err, apiKey))
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", classifyHTTPError(resp.StatusCode, bodyBytes, apiKey)
	}

	var parsed unifiedAIResponse
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		return "", fmt.Errorf("AI 接口响应格式异常，无法解析 JSON（HTTP %d）", resp.StatusCode)
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return "", fmt.Errorf("AI 接口返回错误: %s", security.SanitizeError(errors.New(parsed.Error.Message), apiKey))
	}
	if len(parsed.Choices) == 0 {
		return "", errors.New("AI 接口未返回有效分析内容（choices 为空）")
	}

	content := ""
	if parsed.Choices[0].Message != nil && strings.TrimSpace(parsed.Choices[0].Message.Content) != "" {
		content = strings.TrimSpace(parsed.Choices[0].Message.Content)
	} else if strings.TrimSpace(parsed.Choices[0].Text) != "" {
		content = strings.TrimSpace(parsed.Choices[0].Text)
	}
	if content == "" {
		return "", errors.New("AI 接口返回内容为空")
	}
	return content, nil
}

func cleanAndTruncate(s string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' || r == 0x1d || (unicode.IsControl(r) && !unicode.IsSpace(r)) {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	cleaned := strings.TrimSpace(b.String())
	runes := []rune(cleaned)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "...[已截断]"
	}
	return cleaned
}

func isContextLengthError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "context size") ||
		strings.Contains(lower, "context length") ||
		strings.Contains(lower, "maximum context") ||
		strings.Contains(lower, "exceeds the available context") ||
		strings.Contains(lower, "too many tokens")
}

func classifyHTTPError(statusCode int, body []byte, apiKey string) error {
	detail := ""
	var parsed unifiedAIResponse
	if json.Unmarshal(body, &parsed) == nil && parsed.Error != nil && parsed.Error.Message != "" {
		detail = security.SanitizeError(errors.New(parsed.Error.Message), apiKey)
	} else if trimmed := strings.TrimSpace(string(body)); trimmed != "" && len(trimmed) < 400 {
		detail = security.SanitizeError(errors.New(trimmed), apiKey)
	}

	switch statusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("AI 接口鉴权失败（HTTP %d），请检查 API Key 是否有效及权限是否正确", statusCode)
	case http.StatusTooManyRequests:
		return fmt.Errorf("AI 接口触发限流（HTTP 429），请稍后重试或检查配额限制")
	case http.StatusNotFound:
		return fmt.Errorf("AI 接口路径不存在（HTTP 404），请确认 API URL（支持 /v1、/v1/completions 或 /v1/chat/completions）")
	default:
		if statusCode >= 500 {
			return fmt.Errorf("AI 上游服务暂时不可用（HTTP %d），请稍后重试", statusCode)
		}
		if detail != "" {
			return fmt.Errorf("AI 请求失败（HTTP %d）: %s", statusCode, detail)
		}
		return fmt.Errorf("AI 请求失败（HTTP %d）", statusCode)
	}
}
