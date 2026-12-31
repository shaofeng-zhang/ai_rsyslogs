package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"supool_rsyslogs/internal/model"
)

// WebServer 将统一 REST API 与前端静态资源挂载到 Wails AssetServer.Handler 及 -headless HTTP 服务。
type WebServer struct {
	app   *App
	webFS fs.FS
}

func newWebServer(app *App, webFS fs.FS) *WebServer {
	return &WebServer{app: app, webFS: webFS}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func contentDispositionAttachment(filename string) string {
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, filename, url.PathEscape(filename))
}

func (s *WebServer) newMux() *http.ServeMux {
	mux := http.NewServeMux()

	// 全局状态与仪表盘
	mux.HandleFunc("/api/state", s.handleState)

	// 本地 514 Rsyslog 服务管理
	mux.HandleFunc("/api/service/start", s.handleServiceStart)
	mux.HandleFunc("/api/service/stop", s.handleServiceStop)
	mux.HandleFunc("/api/service/restart", s.handleServiceRestart)
	mux.HandleFunc("/api/service/test-send", s.handleServiceTestSend)

	// 日志检索、详情、导出（log/csv/jsonl/docx）、归档与清理
	mux.HandleFunc("/api/logs", s.handleLogs)
	mux.HandleFunc("/api/logs/by-ids", s.handleLogsByIDs)
	mux.HandleFunc("/api/logs/export", s.handleLogsExport)
	mux.HandleFunc("/api/logs/purge", s.handleLogsPurge)
	mux.HandleFunc("/api/logs/archives", s.handleArchives)
	mux.HandleFunc("/api/logs/archives/download", s.handleArchiveDownload)

	// AI 智能分析（LLM + 离线专家引擎）、历史报告查询与导出 Word
	mux.HandleFunc("/api/ai/config", s.handleAIConfig)
	mux.HandleFunc("/api/ai/test", s.handleAITest)
	mux.HandleFunc("/api/ai/analyze", s.handleAIAnalyze)
	mux.HandleFunc("/api/ai/reports", s.handleAIReports)
	mux.HandleFunc("/api/ai/reports/export-docx", s.handleAIReportExportDocx)

	// 远端主机 / SSH 主动采集与 Rsyslog 转发运维
	mux.HandleFunc("/api/ssh/tasks", s.handleSSHTasks)
	mux.HandleFunc("/api/ssh/probe", s.handleSSHProbe)
	mux.HandleFunc("/api/ssh/test", s.handleSSHTest)
	mux.HandleFunc("/api/ssh/run", s.handleSSHRun)
	mux.HandleFunc("/api/ssh/select-key", s.handleSSHSelectKey)
	mux.HandleFunc("/api/ssh/csv-template", s.handleSSHCSVTemplate)
	mux.HandleFunc("/api/ssh/import-csv", s.handleSSHImportCSV)

	mux.HandleFunc("/api/remote/inspect", s.handleRemoteInspect)
	mux.HandleFunc("/api/remote/checks", s.handleRemoteChecks)
	mux.HandleFunc("/api/remote/configure-forward", s.handleRemoteConfigureForward)
	mux.HandleFunc("/api/remote/pull", s.handleRemotePull)

	// 通知中心（右侧悬浮通知 + 历史所有通知记录，后台固化 60 秒自动消失或手动确认消失）
	mux.HandleFunc("/api/notifications", s.handleNotifications)
	mux.HandleFunc("/api/notifications/ack", s.handleNotificationsAck)

	// 系统配置、数据库热备份、桌面托盘与退出
	mux.HandleFunc("/api/settings", s.handleSettings)
	mux.HandleFunc("/api/db/backup", s.handleDBBackup)
	mux.HandleFunc("/api/desktop/hide-tray", s.handleHideTray)
	mux.HandleFunc("/api/shutdown", s.handleShutdown)

	// 前端静态资源
	mux.HandleFunc("/", s.handleStatic)
	return mux
}

func (s *WebServer) handleStatic(w http.ResponseWriter, r *http.Request) {
	if s.webFS == nil {
		http.NotFound(w, r)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/")
	if p == "" {
		p = "index.html"
	}
	data, err := fs.ReadFile(s.webFS, p)
	if err != nil {
		data, err = fs.ReadFile(s.webFS, "index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		p = "index.html"
	}
	switch {
	case strings.HasSuffix(p, ".html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	case strings.HasSuffix(p, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(p, ".js"):
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case strings.HasSuffix(p, ".png"):
		w.Header().Set("Content-Type", "image/png")
	case strings.HasSuffix(p, ".ico"):
		w.Header().Set("Content-Type", "image/x-icon")
	case strings.HasSuffix(p, ".svg"):
		w.Header().Set("Content-Type", "image/svg+xml")
	}
	_, _ = w.Write(data)
}

func (s *WebServer) handleState(w http.ResponseWriter, r *http.Request) {
	settings, _ := s.app.GetAppSettings()
	aiCfg, _ := s.app.GetAIConfig()
	facets, _ := s.app.GetFilterOptions()
	tasks, _ := s.app.ListSSHTasks()
	checks, _ := s.app.ListRemoteChecks(50)
	reportHostIPs, _ := s.app.ListAIReportHostIPs()
	notifications, _ := s.app.ListNotifications(0)
	unreadNotifs := s.app.CountUnreadNotifications()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                    true,
		"app_name":              model.AppChineseName,
		"app_en_name":           model.AppEnglishName,
		"app_version":           model.AppVersion,
		"service_status":        s.app.GetServiceStatus(),
		"stats":                 s.app.GetLogStats(),
		"settings":              settings,
		"ai_config":             aiCfg,
		"facets":                facets,
		"ssh_tasks":             tasks,
		"remote_checks":         checks,
		"report_ips":            reportHostIPs,
		"notifications":         notifications,
		"unread_notifications":  unreadNotifs,
		"notify_auto_close_sec": model.NotifyAutoCloseSeconds,
	})
}

// ---------------------- 本地 514 服务控制 ----------------------

func (s *WebServer) handleServiceStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	if err := s.app.StartSyslogService(); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "service_status": s.app.GetServiceStatus()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service_status": s.app.GetServiceStatus()})
}

func (s *WebServer) handleServiceStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	s.app.StopSyslogService()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service_status": s.app.GetServiceStatus()})
}

func (s *WebServer) handleServiceRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	if err := s.app.RestartSyslogService(); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "service_status": s.app.GetServiceStatus()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service_status": s.app.GetServiceStatus()})
}

func (s *WebServer) handleServiceTestSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	var req struct {
		Protocol string `json:"protocol"`
		Message  string `json:"message"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)
	if err := s.app.SendTestSyslog(req.Protocol, req.Message); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service_status": s.app.GetServiceStatus()})
}

// ---------------------- 日志查询、导出、归档与清理 ----------------------

func parseLogQueryFromURL(r *http.Request) model.LogQuery {
	q := r.URL.Query()
	sev := -1
	if v := q.Get("severity"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			sev = n
		}
	}
	maxSev := -1
	if v := q.Get("maxSev"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			maxSev = n
		}
	}
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("pageSize"))
	return model.LogQuery{
		StartTime: q.Get("startTime"),
		EndTime:   q.Get("endTime"),
		Host:      q.Get("host"),
		SourceIP:  q.Get("sourceIp"),
		LogSource: q.Get("logSource"),
		Protocol:  q.Get("protocol"),
		Level:     q.Get("level"),
		Severity:  sev,
		MaxSev:    maxSev,
		Keyword:   q.Get("keyword"),
		Page:      page,
		PageSize:  pageSize,
	}
}

func (s *WebServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		res, err := s.app.QueryLogs(parseLogQueryFromURL(r))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"items":      res.Items,
			"total":      res.Total,
			"page":       res.Page,
			"pageSize":   res.PageSize,
			"totalPages": res.TotalPages,
		})
	case http.MethodDelete:
		var req struct {
			IDs []int64 `json:"ids"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "参数格式错误"})
			return
		}
		n, err := s.app.DeleteLogsByIDs(req.IDs)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": n})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
	}
}

func (s *WebServer) handleLogsByIDs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "参数格式错误"})
		return
	}
	items, err := s.app.GetLogsByIDs(req.IDs)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "items": items})
}

func (s *WebServer) handleLogsExport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "log"
	}

	var entries []model.LogEntry
	if idsParam := strings.TrimSpace(r.URL.Query().Get("ids")); idsParam != "" {
		var ids []int64
		for _, part := range strings.Split(idsParam, ",") {
			if n, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil && n > 0 {
				ids = append(ids, n)
			}
		}
		entries, _ = s.app.GetLogsByIDs(ids)
	} else {
		q := parseLogQueryFromURL(r)
		q.Page = 1
		q.PageSize = model.MaxAllowedPageSize
		res, _ := s.app.QueryLogs(q)
		entries = res.Items
	}

	ts := time.Now().Format("20060102-150405")
	switch format {
	case "docx":
		ids := make([]int64, 0, len(entries))
		for _, e := range entries {
			ids = append(ids, e.ID)
		}
		data, fileName, err := s.app.BuildLogsDocxBytes(ids, r.URL.Query().Get("title"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
		w.Header().Set("Content-Disposition", contentDispositionAttachment(fileName))
		_, _ = w.Write(data)
	case "csv":
		var buf bytes.Buffer
		buf.Write([]byte{0xEF, 0xBB, 0xBF})
		cw := csv.NewWriter(&buf)
		_ = cw.Write([]string{"ID", "接收时间", "日志时间", "来源IP", "端口", "主机名", "协议", "级别", "RFC级别", "设备(Facility)", "日志来源/应用", "PID", "日志内容"})
		for _, e := range entries {
			_ = cw.Write([]string{
				strconv.FormatInt(e.ID, 10), e.ReceivedAt, e.LogTime, e.SourceIP, strconv.Itoa(e.SourcePort),
				e.Host, e.Protocol, e.Level, e.SevName, e.FacName, e.LogSource, e.PID, e.Message,
			})
		}
		cw.Flush()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", contentDispositionAttachment(fmt.Sprintf("SUPOOL_Rsyslogs_%s.csv", ts)))
		_, _ = w.Write(buf.Bytes())
	case "jsonl":
		var buf bytes.Buffer
		for _, e := range entries {
			b, _ := json.Marshal(e)
			buf.Write(b)
			buf.WriteByte('\n')
		}
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		w.Header().Set("Content-Disposition", contentDispositionAttachment(fmt.Sprintf("SUPOOL_Rsyslogs_%s.jsonl", ts)))
		_, _ = w.Write(buf.Bytes())
	default:
		var buf bytes.Buffer
		for _, e := range entries {
			buf.WriteString(fmt.Sprintf("[%s] [%s] [%s/%s] %s (%s) %s: %s\n",
				e.ReceivedAt, e.Protocol, e.Level, e.SevName, e.Host, e.SourceIP, e.LogSource, e.Message))
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", contentDispositionAttachment(fmt.Sprintf("SUPOOL_Rsyslogs_%s.log", ts)))
		_, _ = w.Write(buf.Bytes())
	}
}

func (s *WebServer) handleLogsPurge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	var req struct {
		RetentionDays int `json:"retentionDays"`
		MaxLogs       int `json:"maxLogs"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)
	n, err := s.app.PurgeLogs(req.RetentionDays, req.MaxLogs)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": n})
}

func (s *WebServer) handleArchives(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"archiveDir": s.app.fileWriter.BaseDir(),
		"files":      s.app.ListArchiveFiles(),
	})
}

func (s *WebServer) handleArchiveDownload(w http.ResponseWriter, r *http.Request) {
	relPath := strings.TrimSpace(r.URL.Query().Get("path"))
	downloadName, data, err := s.app.ReadArchiveFile(relPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", contentDispositionAttachment(downloadName))
	_, _ = w.Write(data)
}

// ---------------------- AI 分析与历史报告 ----------------------

func (s *WebServer) handleAIConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg, _ := s.app.GetAIConfig()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ai_config": cfg})
	case http.MethodPost:
		var input model.AIConfigInput
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&input); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式错误"})
			return
		}
		msg, err := s.app.SaveAIConfig(input)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		cfg, _ := s.app.GetAIConfig()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg, "ai_config": cfg})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
	}
}

func (s *WebServer) handleAITest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	var input model.AIConfigInput
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&input)
	reply, ms, err := s.app.TestAIConnection(r.Context(), input)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "elapsedMs": ms})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reply": reply, "elapsedMs": ms})
}

func (s *WebServer) handleAIAnalyze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	var req model.AIAnalysisRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "参数格式错误"})
		return
	}
	rec, err := s.app.AnalyzeSelectedLogs(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": rec})
}

func (s *WebServer) handleAIReports(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if idStr := r.URL.Query().Get("id"); idStr != "" {
			id, err := strconv.ParseInt(idStr, 10, 64)
			if err != nil || id <= 0 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "无效的报告 ID"})
				return
			}
			rec, err := s.app.GetAIReportByID(id)
			if err != nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": rec})
			return
		}
		q := r.URL.Query()
		page, _ := strconv.Atoi(q.Get("page"))
		pageSize, _ := strconv.Atoi(q.Get("pageSize"))
		res, err := s.app.QueryAIReports(model.AIReportQuery{
			StartDate: q.Get("startDate"),
			EndDate:   q.Get("endDate"),
			HostIP:    q.Get("hostIp"),
			RiskLevel: q.Get("riskLevel"),
			Page:      page,
			PageSize:  pageSize,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"items":      res.Items,
			"total":      res.Total,
			"page":       res.Page,
			"pageSize":   res.PageSize,
			"totalPages": res.TotalPages,
		})
	case http.MethodDelete:
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil || id <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少有效 id"})
			return
		}
		if err := s.app.DeleteAIReport(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
	}
}

func (s *WebServer) handleAIReportExportDocx(w http.ResponseWriter, r *http.Request) {
	var (
		data     []byte
		fileName string
		err      error
	)

	switch r.Method {
	case http.MethodGet:
		id, parseErr := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("id")), 10, 64)
		if parseErr != nil || id <= 0 {
			http.Error(w, "缺少有效的报告 ID", http.StatusBadRequest)
			return
		}
		data, fileName, err = s.app.BuildAIReportDocxBytesByID(id)
	case http.MethodPost:
		var req struct {
			ID      int64                 `json:"id"`
			Report  *model.AIReportRecord `json:"report"`
			Title   string                `json:"title"`
			Meta    string                `json:"meta"`
			Content string                `json:"content"`
		}
		if decErr := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req); decErr != nil {
			http.Error(w, "请求格式错误", http.StatusBadRequest)
			return
		}
		switch {
		case req.ID > 0:
			data, fileName, err = s.app.BuildAIReportDocxBytesByID(req.ID)
		case req.Report != nil:
			data, fileName, err = s.app.BuildAIReportRecordDocxBytes(*req.Report)
		default:
			data, fileName, err = s.app.BuildAIReportDocxBytes(req.Title, req.Meta, req.Content)
		}
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}

	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	w.Header().Set("Content-Disposition", contentDispositionAttachment(fileName))
	_, _ = w.Write(data)
}

// ---------------------- 通知中心 API ----------------------

func (s *WebServer) handleNotifications(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.app.ListNotifications(0)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"notifications":  list,
			"unread_count":   s.app.CountUnreadNotifications(),
			"auto_close_sec": model.NotifyAutoCloseSeconds,
		})
	case http.MethodPost:
		var req struct {
			Title   string `json:"title"`
			Message string `json:"message"`
			Level   string `json:"level"`
			Source  string `json:"source"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式错误"})
			return
		}
		rec, err := s.app.AddNotification(model.NotificationRecord{
			Title:   req.Title,
			Message: req.Message,
			Level:   req.Level,
			Source:  req.Source,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"notification":   rec,
			"unread_count":   s.app.CountUnreadNotifications(),
			"auto_close_sec": model.NotifyAutoCloseSeconds,
		})
	case http.MethodDelete:
		clearAll := r.URL.Query().Get("all") == "1" || r.URL.Query().Get("all") == "true"
		id := r.URL.Query().Get("id")
		if !clearAll && strings.TrimSpace(id) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少通知 id"})
			return
		}
		if err := s.app.DeleteNotification(id, clearAll); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"unread_count": s.app.CountUnreadNotifications(),
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
	}
}

func (s *WebServer) handleNotificationsAck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	var req struct {
		ID  string `json:"id"`
		All bool   `json:"all"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req)
	if err := s.app.AckNotification(req.ID, req.All); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"unread_count": s.app.CountUnreadNotifications(),
	})
}

// ---------------------- SSH 主动采集与远端 Rsyslog 运维 ----------------------

func (s *WebServer) handleSSHTasks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		tasks, err := s.app.ListSSHTasks()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tasks": tasks})
	case http.MethodPost:
		var input model.SSHTaskInput
		if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&input); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式错误"})
			return
		}
		id, err := s.app.SaveSSHTask(input)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
	case http.MethodDelete:
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil || id <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少有效 id"})
			return
		}
		if err := s.app.DeleteSSHTask(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
	}
}

func (s *WebServer) handleSSHProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	var req struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "参数错误"})
		return
	}
	res, err := s.app.ProbeSSHHostKey(req.Host, req.Port)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

func (s *WebServer) handleSSHTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	var input model.SSHTaskInput
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "参数错误"})
		return
	}
	msg, err := s.app.TestSSHConnection(r.Context(), input)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

func (s *WebServer) handleSSHRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || req.ID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少有效任务 ID"})
		return
	}
	count, err := s.app.RunSSHTaskNow(r.Context(), req.ID)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "inserted": count, "message": fmt.Sprintf("增量采集完成，本次新增写入 %d 条日志", count)})
}

func (s *WebServer) handleSSHSelectKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	res, err := s.app.SelectSSHKeyFile()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "file": res})
}

func (s *WebServer) handleSSHCSVTemplate(w http.ResponseWriter, r *http.Request) {
	data := s.app.BuildSSHCSVTemplateBytes()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", contentDispositionAttachment("SUPOOL_Rsyslogs_SSH主机批量导入模板.csv"))
	_, _ = w.Write(data)
}

func (s *WebServer) handleSSHImportCSV(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	var req struct {
		CSV string `json:"csv"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "格式错误"})
		return
	}
	imported, skipped, err := s.app.ImportSSHTasksCSVText(req.CSV)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "imported": imported, "skipped": skipped})
}

func (s *WebServer) handleRemoteInspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	var req struct {
		TaskIDs []int64 `json:"taskIds"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)
	results, err := s.app.InspectRemoteHosts(r.Context(), req.TaskIDs)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "results": results})
}

func (s *WebServer) handleRemoteChecks(w http.ResponseWriter, r *http.Request) {
	checks, err := s.app.ListRemoteChecks(50)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "checks": checks})
}

func (s *WebServer) handleRemoteConfigureForward(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	var req struct {
		TaskID     int64  `json:"taskId"`
		TargetHost string `json:"targetHost"`
		Port       int    `json:"port"`
		Protocol   string `json:"protocol"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "参数错误"})
		return
	}
	out, err := s.app.ConfigureRemoteForward(r.Context(), req.TaskID, req.TargetHost, req.Port, req.Protocol)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func (s *WebServer) handleRemotePull(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	var req struct {
		TaskID int64  `json:"taskId"`
		Source string `json:"source"`
		Lines  int    `json:"lines"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "参数错误"})
		return
	}
	pulled, err := s.app.PullRemoteLogs(r.Context(), req.TaskID, req.Source, req.Lines)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pulled": pulled})
}

// ---------------------- 系统设置、备份与桌面控制 ----------------------

func (s *WebServer) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg, _ := s.app.GetAppSettings()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": cfg})
	case http.MethodPost:
		var req struct {
			Settings   model.AppSettings `json:"settings"`
			RestartNow bool              `json:"restartNow"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式错误"})
			return
		}
		if err := s.app.SaveAppSettings(req.Settings, req.RestartNow); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "service_status": s.app.GetServiceStatus()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service_status": s.app.GetServiceStatus()})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
	}
}

func (s *WebServer) handleDBBackup(w http.ResponseWriter, r *http.Request) {
	data, fileName, err := s.app.BackupDatabaseBytes()
	if err != nil {
		http.Error(w, "执行数据库热备份失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", contentDispositionAttachment(fileName))
	_, _ = w.Write(data)
}

func (s *WebServer) handleHideTray(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	if err := s.app.HideToTray(); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *WebServer) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "方法不支持"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	s.app.QuitApplication()
}
