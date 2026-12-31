package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	wailsRuntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"supool_rsyslogs/internal/access"
	"supool_rsyslogs/internal/ai"
	"supool_rsyslogs/internal/autostart"
	"supool_rsyslogs/internal/collector"
	"supool_rsyslogs/internal/exporter"
	"supool_rsyslogs/internal/model"
	"supool_rsyslogs/internal/security"
	"supool_rsyslogs/internal/sshcollector"
	"supool_rsyslogs/internal/storage"
	"supool_rsyslogs/internal/tray"
	"supool_rsyslogs/internal/webview2"
)

// App 是数普智能日志服务（SUPOOL_Rsyslogs）的核心应用控制器，
// 同时驱动 Wails 桌面绑定与内嵌 HTTP REST API（兼容桌面端与 -headless 无界面服务模式）。
type App struct {
	ctx            context.Context
	mu             sync.Mutex
	headless       bool
	customDataDir  string
	startMinimized bool
	wv2Info        webview2.Info
	quitting       atomic.Bool
	minimizeToTray atomic.Bool
	notifiedTray   atomic.Bool
	baseDir        string
	dataDir        string
	logDir         string
	secrets        *security.SecretManager
	store          *storage.Store
	fileWriter     *storage.FileLogWriter
	acl            *access.Controller
	server         *collector.Server
	sshMgr         *sshcollector.Manager
	trayMgr        *tray.Manager
	stopClean      context.CancelFunc
	onHeadlessQuit func()
}

// NewApp 创建应用控制器实例。
func NewApp(startMinimized bool, headless bool, customDataDir string, wv2Info webview2.Info) *App {
	return &App{
		startMinimized: startMinimized,
		headless:       headless,
		customDataDir:  strings.TrimSpace(customDataDir),
		wv2Info:        wv2Info,
	}
}

// Init 初始化存储、密钥、ACL、本地 514 接收服务、SSH 采集调度器与（桌面端）系统托盘。
func (a *App) Init(ctx context.Context) error {
	a.ctx = ctx

	baseDir := resolveBaseDir()
	dataDir := filepath.Join(baseDir, "data")
	if a.customDataDir != "" {
		if abs, err := filepath.Abs(a.customDataDir); err == nil {
			dataDir = abs
		} else {
			dataDir = a.customDataDir
		}
		baseDir = filepath.Dir(dataDir)
	}

	secrets, err := security.NewSecretManager(dataDir)
	if err != nil {
		return fmt.Errorf("初始化加密密钥管理器失败: %w", err)
	}

	store, err := storage.NewStore(dataDir, secrets)
	if err != nil {
		return fmt.Errorf("初始化 SQLite 日志库失败: %w", err)
	}

	settings, err := store.GetAppSettings()
	if err != nil {
		settings = model.DefaultAppSettings()
	}

	logDir := resolveLogDir(baseDir, settings.LogDir)
	fileWriter := storage.NewFileLogWriter(logDir, settings.ArchiveToFile, settings.MaxFileSizeMB, settings.MaxTotalLogSizeGB, settings.RetentionDays)

	acl, err := access.NewController(settings.AllowedClients, settings.EnableIPv6)
	if err != nil {
		acl, _ = access.NewController(nil, false)
	}

	srv := collector.NewServer(store, fileWriter, acl)
	sshMgr := sshcollector.NewManager(
		store,
		fileWriter,
		secrets,
		settings.MaxConcurrency,
		settings.SSHTimeoutSeconds,
		settings.MaxHistoryBatches,
	)

	var trayMgr *tray.Manager
	if !a.headless {
		trayMgr = tray.NewManager(tray.Callbacks{
			OnShow:      a.ShowWindow,
			OnHide:      func() { _ = a.HideToTray() },
			IsAutoStart: autostart.IsEnabled,
			OnToggleAutoStart: func() {
				a.toggleAutoStartFromTray()
			},
			OnQuit: a.QuitApplication,
		})
		trayMgr.Start(model.AppChineseName + " (" + model.AppEnglishName + ")")
	}

	a.minimizeToTray.Store(settings.MinimizeToTray)

	a.mu.Lock()
	a.baseDir = baseDir
	a.dataDir = dataDir
	a.logDir = logDir
	a.secrets = secrets
	a.store = store
	a.fileWriter = fileWriter
	a.acl = acl
	a.server = srv
	a.sshMgr = sshMgr
	a.trayMgr = trayMgr
	a.mu.Unlock()

	if settings.AutoStartService {
		_ = srv.Start(settings)
	}
	sshMgr.Start()

	cleanCtx, cancel := context.WithCancel(ctx)
	a.stopClean = cancel
	go a.retentionLoop(cleanCtx)
	return nil
}

func (a *App) startup(ctx context.Context) {
	if a.store != nil {
		a.ctx = ctx
		return
	}
	if err := a.Init(ctx); err != nil {
		panic(err.Error())
	}
}

// ShowWindow 恢复并前置显示主窗口（桌面模式下有效）。
func (a *App) ShowWindow() {
	if !a.headless && a.ctx != nil {
		wailsRuntime.WindowUnminimise(a.ctx)
		wailsRuntime.WindowShow(a.ctx)
	}
}

func (a *App) notifyHiddenToTrayOnce() {
	if a.trayMgr != nil && a.notifiedTray.CompareAndSwap(false, true) {
		a.trayMgr.Notify(model.AppChineseName, "程序已隐藏到系统托盘，后台 514 接收与 SSH 采集服务继续运行")
	}
}

func (a *App) toggleAutoStartFromTray() {
	if a.store == nil {
		return
	}
	cfg, err := a.store.GetAppSettings()
	if err != nil {
		cfg = model.DefaultAppSettings()
	}
	newEnabled := !autostart.IsEnabled()
	if err := autostart.Apply(newEnabled, cfg.AutoStartMinimized); err != nil {
		if a.trayMgr != nil {
			a.trayMgr.Notify("开机自启动设置失败", err.Error())
		}
		return
	}
	cfg.AutoStart = newEnabled
	_ = a.store.SaveAppSettings(cfg)
	if a.trayMgr != nil {
		if newEnabled {
			a.trayMgr.Notify(model.AppChineseName, "已开启 Windows 开机自启动")
		} else {
			a.trayMgr.Notify(model.AppChineseName, "已关闭 Windows 开机自启动")
		}
	}
}

func (a *App) beforeClose(ctx context.Context) bool {
	if a.quitting.Load() {
		return false
	}
	if a.minimizeToTray.Load() {
		wailsRuntime.WindowHide(ctx)
		a.notifyHiddenToTrayOnce()
		return true
	}
	return false
}

// HideToTray 将主窗口隐藏到 Windows 系统托盘。
func (a *App) HideToTray() error {
	if a.headless {
		return errors.New("当前为无界面 Web 服务模式，不支持系统托盘")
	}
	if a.ctx != nil {
		wailsRuntime.WindowHide(a.ctx)
		a.notifyHiddenToTrayOnce()
	}
	return nil
}

// QuitApplication 停止后台服务并退出程序。
func (a *App) QuitApplication() {
	a.quitting.Store(true)
	if a.headless {
		if a.onHeadlessQuit != nil {
			go func() {
				time.Sleep(150 * time.Millisecond)
				a.onHeadlessQuit()
			}()
		}
		return
	}
	if a.ctx != nil {
		wailsRuntime.Quit(a.ctx)
	}
}

func (a *App) shutdown(ctx context.Context) {
	if a.stopClean != nil {
		a.stopClean()
	}
	if a.trayMgr != nil {
		a.trayMgr.Stop()
	}
	if a.sshMgr != nil {
		a.sshMgr.Stop()
	}
	if a.server != nil {
		a.server.Stop()
	}
	if a.store != nil {
		_ = a.store.Close()
	}
}

func (a *App) retentionLoop(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if cfg, err := a.store.GetAppSettings(); err == nil {
				_, _ = a.store.EnforceLogRetention(cfg.RetentionDays, cfg.MaxDBLogs)
				_ = a.fileWriter.CleanupExpired()
			}
		}
	}
}

// ---------------------- 本地 514 Rsyslog 服务控制 ----------------------

// StartSyslogService 启动本地 TCP/UDP Rsyslog 接收服务。
func (a *App) StartSyslogService() error {
	cfg, _ := a.store.GetAppSettings()
	return a.server.Start(cfg)
}

// StopSyslogService 停止本地 TCP/UDP Rsyslog 接收服务。
func (a *App) StopSyslogService() {
	a.server.Stop()
}

// RestartSyslogService 重启本地 TCP/UDP Rsyslog 接收服务。
func (a *App) RestartSyslogService() error {
	cfg, _ := a.store.GetAppSettings()
	return a.server.Start(cfg)
}

// SendTestSyslog 向本地监听端口发送测试 Syslog 数据包。
func (a *App) SendTestSyslog(protocol string, message string) error {
	if err := a.server.SendTestSyslog(protocol, message); err != nil {
		return err
	}
	time.Sleep(100 * time.Millisecond)
	return nil
}

// GetServiceStatus 汇总本地 514 服务、SSH 调度、安全与运行环境状态。
func (a *App) GetServiceStatus() model.ServiceStatus {
	st := a.server.Status()
	cfg, _ := a.store.GetAppSettings()

	a.mu.Lock()
	dataDir := a.dataDir
	logDir := a.logDir
	a.mu.Unlock()

	return model.ServiceStatus{
		Running:                 st.Running,
		TCPRunning:              st.TCPRunning,
		TCPAddress:              st.TCPAddr,
		TCPError:                st.TCPError,
		UDPRunning:              st.UDPRunning,
		UDPAddress:              st.UDPAddr,
		UDPError:                st.UDPError,
		StartedAt:               st.StartedAt,
		ReceivedCount:           st.ReceivedCount,
		AllowAllClientsWarning:  a.acl.IsAllowAll(),
		EnableIPv6:              cfg.EnableIPv6,
		AutoStartEnabled:        autostart.IsEnabled(),
		ArchiveToFile:           cfg.ArchiveToFile,
		TotalLogs:               a.store.CountLogs(),
		ActiveSSHTasks:          a.sshMgr.ActiveCount(),
		EffectiveSSHIntervalMin: a.sshMgr.EffectiveIntervalMinutes(),
		DataDir:                 dataDir,
		DBPath:                  a.store.DBPath(),
		LogDir:                  logDir,
		KeyProtectionMode:       a.secrets.ProtectionMode(),
		WebView2Status:          formatWebView2Status(a.wv2Info),
		HeadlessMode:            a.headless,
		ServerTime:              model.NowLocalTime(),
	}
}

func formatWebView2Status(info webview2.Info) string {
	if !info.Available {
		return "未检测到"
	}
	if info.Mode == "fixed" {
		return fmt.Sprintf("Fixed Version 离线免安装 (%s)", info.BrowserPath)
	}
	if info.Version != "" && info.Source != "" {
		return fmt.Sprintf("%s · %s", info.Version, info.Source)
	}
	if info.Version != "" {
		return info.Version
	}
	return info.Source
}

// ---------------------- 日志查询、统计、导出、归档与清理 ----------------------

func (a *App) GetLogStats() model.LogStats {
	return a.store.GetLogStats()
}

func (a *App) QueryLogs(q model.LogQuery) (model.LogPageResult, error) {
	return a.store.QueryLogs(q)
}

func (a *App) GetLogsByIDs(ids []int64) ([]model.LogEntry, error) {
	if len(ids) == 0 {
		return nil, errors.New("请先在日志列表中勾选至少一条日志")
	}
	return a.store.GetLogsByIDs(ids)
}

func (a *App) DeleteLogsByIDs(ids []int64) (int64, error) {
	return a.store.DeleteLogsByIDs(ids)
}

func (a *App) PurgeLogs(retentionDays int, maxLogs int) (int64, error) {
	if retentionDays <= 0 && maxLogs <= 0 {
		cfg, _ := a.store.GetAppSettings()
		retentionDays = cfg.RetentionDays
		maxLogs = cfg.MaxDBLogs
	}
	n, err := a.store.EnforceLogRetention(retentionDays, maxLogs)
	_ = a.fileWriter.CleanupExpired()
	return n, err
}

func (a *App) GetFilterOptions() (model.LogFilterOptions, error) {
	return a.store.GetFilterOptions()
}

func (a *App) ListArchiveFiles() []model.ArchiveFileInfo {
	return a.fileWriter.ListArchiveFiles()
}

func (a *App) ReadArchiveFile(relPath string) (string, []byte, error) {
	return a.fileWriter.ReadArchiveFile(relPath)
}

// BuildLogsDocxBytes 构造选中日志的 Word (.docx) 字节流。
func (a *App) BuildLogsDocxBytes(ids []int64, title string) ([]byte, string, error) {
	if len(ids) == 0 {
		return nil, "", errors.New("没有可导出的日志记录")
	}
	logs, err := a.store.GetLogsByIDs(ids)
	if err != nil {
		return nil, "", fmt.Errorf("读取日志详情失败: %w", err)
	}
	if len(logs) == 0 {
		return nil, "", errors.New("未找到对应的日志记录")
	}
	if strings.TrimSpace(title) == "" {
		title = fmt.Sprintf("数普智能日志详情报告（共 %d 条）", len(logs))
	}
	data, err := exporter.BuildLogsDocxBytes(title, logs)
	if err != nil {
		return nil, "", err
	}
	fileName := fmt.Sprintf("SUPOOL_Rsyslogs_日志详情_%s.docx", time.Now().Format("20060102_150405"))
	return data, fileName, nil
}

// ExportLogsDocx 桌面端调用原生保存对话框导出日志 Word (.docx) 文档。
func (a *App) ExportLogsDocx(ids []int64, title string) (string, error) {
	data, defaultName, err := a.BuildLogsDocxBytes(ids, title)
	if err != nil {
		return "", err
	}
	if a.headless {
		return "", errors.New("请使用浏览器导出下载接口")
	}
	savePath, err := wailsRuntime.SaveFileDialog(a.ctx, wailsRuntime.SaveDialogOptions{
		Title:           "导出日志详情为 Word 文档",
		DefaultFilename: defaultName,
		Filters: []wailsRuntime.FileFilter{
			{DisplayName: "Word 文档 (*.docx)", Pattern: "*.docx"},
		},
	})
	if err != nil || strings.TrimSpace(savePath) == "" {
		return "", err
	}
	if !strings.HasSuffix(strings.ToLower(savePath), ".docx") {
		savePath += ".docx"
	}
	if err := os.WriteFile(savePath, data, 0644); err != nil {
		return "", err
	}
	return savePath, nil
}

// ---------------------- AI 智能日志分析（外部大模型 + 离线专家引擎） ----------------------

func (a *App) GetAIConfig() (model.AIConfigView, error) {
	stored, err := a.store.GetAIConfigStored()
	if err != nil {
		return model.AIConfigView{}, err
	}
	return model.AIConfigView{
		Enabled:        stored.Enabled,
		Model:          stored.Model,
		APIURL:         stored.APIURL,
		HasAPIKey:      stored.APIKeyEnc != "",
		APIKeyMasked:   stored.APIKeyMasked,
		TimeoutSeconds: stored.TimeoutSeconds,
		MaxInputTokens: stored.MaxInputTokens,
		Temperature:    stored.Temperature,
		ExtraPrompt:    stored.ExtraPrompt,
	}, nil
}

func (a *App) SaveAIConfig(input model.AIConfigInput) (string, error) {
	if strings.TrimSpace(input.APIURL) != "" || strings.TrimSpace(input.Model) != "" || input.Enabled {
		if err := ai.ValidateConfig(input.APIURL, input.Model); err != nil {
			return "", err
		}
	}

	existing, err := a.store.GetAIConfigStored()
	if err != nil {
		return "", err
	}

	timeoutSec := input.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = model.DefaultAITimeoutSec
	}
	if timeoutSec > model.MaxAITimeoutSec {
		timeoutSec = model.MaxAITimeoutSec
	}

	maxInputTokens := input.MaxInputTokens
	if maxInputTokens <= 0 {
		maxInputTokens = model.DefaultAIMaxInputTokens
	}
	if maxInputTokens < model.MinAIMaxInputTokens {
		maxInputTokens = model.MinAIMaxInputTokens
	}
	if maxInputTokens > model.MaxAIMaxInputTokens {
		maxInputTokens = model.MaxAIMaxInputTokens
	}

	temp := input.Temperature
	if temp < 0 || temp > 2 {
		temp = model.DefaultAITemperature
	}

	next := model.AIConfigStored{
		Enabled:        input.Enabled,
		Model:          strings.TrimSpace(input.Model),
		APIURL:         strings.TrimSpace(input.APIURL),
		APIKeyEnc:      existing.APIKeyEnc,
		APIKeyMasked:   existing.APIKeyMasked,
		TimeoutSeconds: timeoutSec,
		MaxInputTokens: maxInputTokens,
		Temperature:    temp,
		ExtraPrompt:    strings.TrimSpace(input.ExtraPrompt),
	}

	if input.ClearAPIKey {
		next.APIKeyEnc = ""
		next.APIKeyMasked = ""
	} else if trimmedKey := strings.TrimSpace(input.APIKey); trimmedKey != "" {
		enc, err := a.secrets.Encrypt(trimmedKey)
		if err != nil {
			return "", fmt.Errorf("加密 AI API Key 失败: %w", err)
		}
		next.APIKeyEnc = enc
		next.APIKeyMasked = security.MaskSecret(trimmedKey)
	}

	if err := a.store.SaveAIConfigStored(next); err != nil {
		return "", fmt.Errorf("保存 AI 配置失败: %w", err)
	}
	return "AI 接口配置已加密保存", nil
}

// TestAIConnection 测试 AI 大模型连通性（优先使用传入表单值，未填 API Key 时自动回退已保存密钥）。
func (a *App) TestAIConnection(ctx context.Context, input model.AIConfigInput) (string, int64, error) {
	stored, _ := a.store.GetAIConfigStored()
	if strings.TrimSpace(input.APIURL) != "" {
		stored.APIURL = strings.TrimSpace(input.APIURL)
	}
	if strings.TrimSpace(input.Model) != "" {
		stored.Model = strings.TrimSpace(input.Model)
	}
	if input.TimeoutSeconds > 0 {
		stored.TimeoutSeconds = input.TimeoutSeconds
	}
	apiKey := strings.TrimSpace(input.APIKey)
	if apiKey == "" && stored.APIKeyEnc != "" {
		if dec, err := a.secrets.Decrypt(stored.APIKeyEnc); err == nil {
			apiKey = dec
		}
	}
	return ai.TestConnection(ctx, stored, apiKey)
}

// AnalyzeSelectedLogs 对勾选的日志执行 AI 分析（支持 auto / llm / offline），并自动以「IP+日期时间」归档。
func (a *App) AnalyzeSelectedLogs(ctx context.Context, req model.AIAnalysisRequest) (model.AIReportRecord, error) {
	if len(req.LogIDs) == 0 {
		return model.AIReportRecord{}, errors.New("请先在日志列表中勾选至少一条需要分析的日志")
	}

	cfg, err := a.store.GetAIConfigStored()
	if err != nil {
		return model.AIReportRecord{}, err
	}

	logs, err := a.store.GetLogsByIDs(req.LogIDs)
	if err != nil {
		return model.AIReportRecord{}, fmt.Errorf("读取选中日志失败: %w", err)
	}
	if len(logs) == 0 {
		return model.AIReportRecord{}, errors.New("未找到选中的日志记录，请刷新列表后重试")
	}

	apiKey := ""
	if cfg.APIKeyEnc != "" {
		if dec, decErr := a.secrets.Decrypt(cfg.APIKeyEnc); decErr == nil {
			apiKey = dec
		}
	}

	if ctx == nil {
		ctx = context.Background()
	}
	rec, err := ai.Analyze(ctx, cfg, apiKey, logs, req.Question, req.Mode)
	if err != nil {
		return model.AIReportRecord{}, err
	}

	hostIPList := collectUniqueHostIPs(logs)
	hostIPsStr := strings.Join(hostIPList, ",")
	now := time.Now()
	rec.ReportDate = now.Format("2006-01-02")
	rec.CreatedAt = now.Format("2006-01-02 15:04:05")
	fileTS := now.Format("2006-01-02_15-04-05")
	primaryIP := "unknown"
	if len(hostIPList) > 0 {
		primaryIP = hostIPList[0]
	}
	if len(hostIPList) > 1 {
		rec.ReportName = fmt.Sprintf("%s等%d台_%s", primaryIP, len(hostIPList), fileTS)
	} else {
		rec.ReportName = fmt.Sprintf("%s_%s", primaryIP, fileTS)
	}
	rec.HostIPs = hostIPsStr

	if id, saveErr := a.store.SaveAIReport(rec); saveErr == nil {
		rec.ID = id
	}
	return rec, nil
}

func (a *App) QueryAIReports(q model.AIReportQuery) (model.AIReportPageResult, error) {
	return a.store.QueryAIReports(q)
}

func (a *App) GetAIReportByID(id int64) (model.AIReportRecord, error) {
	return a.store.GetAIReportByID(id)
}

func (a *App) DeleteAIReport(id int64) error {
	return a.store.DeleteAIReport(id)
}

func (a *App) ListAIReportHostIPs() ([]string, error) {
	return a.store.ListAIReportHostIPs()
}

// BuildAIReportRecordDocxBytes 根据完整 AIReportRecord 构造结构化 Word (.docx) 字节流（对齐 Ai_Ops 完整报告格式）。
func (a *App) BuildAIReportRecordDocxBytes(rec model.AIReportRecord) ([]byte, string, error) {
	if strings.TrimSpace(rec.Content) == "" && strings.TrimSpace(rec.Summary) == "" && len(rec.Findings) == 0 {
		return nil, "", errors.New("AI 分析内容为空，无法导出")
	}
	title := strings.TrimSpace(rec.ReportName)
	if title == "" {
		title = fmt.Sprintf("SUPOOL_Rsyslogs_AI报告_%s", time.Now().Format("20060102_150405"))
	}
	safeFileTitle := sanitizeFilenamePart(title)
	if safeFileTitle == "" {
		safeFileTitle = fmt.Sprintf("SUPOOL_Rsyslogs_AI报告_%s", time.Now().Format("20060102_150405"))
	}
	data, err := exporter.BuildAIReportRecordDocxBytes(rec)
	if err != nil {
		return nil, "", err
	}
	return data, safeFileTitle + ".docx", nil
}

// BuildAIReportDocxBytesByID 按报告 ID 从数据库加载完整 AI 分析记录并构造 Word (.docx) 字节流。
func (a *App) BuildAIReportDocxBytesByID(id int64) ([]byte, string, error) {
	rec, err := a.store.GetAIReportByID(id)
	if err != nil {
		return nil, "", fmt.Errorf("未找到指定的 AI 分析报告 (#%d): %w", id, err)
	}
	return a.BuildAIReportRecordDocxBytes(rec)
}

// BuildAIReportDocxBytes 构造 AI 分析报告的 Word (.docx) 字节流（兼容旧调用签名）。
func (a *App) BuildAIReportDocxBytes(title string, meta string, content string) ([]byte, string, error) {
	if strings.TrimSpace(content) == "" {
		return nil, "", errors.New("AI 分析内容为空，无法导出")
	}
	title = strings.TrimSpace(title)
	if title == "" {
		title = "数普智能日志分析报告"
	}
	safeFileTitle := sanitizeFilenamePart(title)
	if safeFileTitle == "" || safeFileTitle == "数普智能日志分析报告" {
		safeFileTitle = fmt.Sprintf("SUPOOL_Rsyslogs_AI报告_%s", time.Now().Format("20060102_150405"))
	}
	data, err := exporter.BuildAIReportDocxBytes(title, meta, content)
	if err != nil {
		return nil, "", err
	}
	return data, safeFileTitle + ".docx", nil
}

// ExportAIReportDocx 桌面端调用原生保存对话框导出 AI 分析报告为 Word (.docx)。
func (a *App) ExportAIReportDocx(title string, meta string, content string) (string, error) {
	data, defaultName, err := a.BuildAIReportDocxBytes(title, meta, content)
	if err != nil {
		return "", err
	}
	return a.saveDocxWithDialog("导出 AI 分析报告为 Word 文档", defaultName, data)
}

// ExportAIReportDocxByID 桌面端按报告 ID 调用原生保存对话框导出完整结构化 AI 评估报告为 Word (.docx)。
func (a *App) ExportAIReportDocxByID(id int64) (string, error) {
	data, defaultName, err := a.BuildAIReportDocxBytesByID(id)
	if err != nil {
		return "", err
	}
	return a.saveDocxWithDialog("导出 AI 评估报告为 Word 文档", defaultName, data)
}

func (a *App) saveDocxWithDialog(dialogTitle string, defaultName string, data []byte) (string, error) {
	if a.headless {
		return "", errors.New("请使用浏览器导出下载接口")
	}
	savePath, err := wailsRuntime.SaveFileDialog(a.ctx, wailsRuntime.SaveDialogOptions{
		Title:           dialogTitle,
		DefaultFilename: defaultName,
		Filters: []wailsRuntime.FileFilter{
			{DisplayName: "Word 文档 (*.docx)", Pattern: "*.docx"},
		},
	})
	if err != nil || strings.TrimSpace(savePath) == "" {
		return "", err
	}
	if !strings.HasSuffix(strings.ToLower(savePath), ".docx") {
		savePath += ".docx"
	}
	if err := os.WriteFile(savePath, data, 0644); err != nil {
		return "", err
	}
	return savePath, nil
}

// ---------------------- 系统通知中心 ----------------------

func (a *App) AddNotification(n model.NotificationRecord) (model.NotificationRecord, error) {
	return a.store.AddNotification(n)
}

func (a *App) ListNotifications(limit int) ([]model.NotificationRecord, error) {
	return a.store.ListNotifications(limit)
}

func (a *App) CountUnreadNotifications() int {
	return a.store.CountUnreadNotifications()
}

func (a *App) AckNotification(id string, ackAll bool) error {
	return a.store.AckNotification(id, ackAll)
}

func (a *App) DeleteNotification(id string, clearAll bool) error {
	return a.store.DeleteNotification(id, clearAll)
}

// ---------------------- 远端主机管理、SSH 主动采集与 Rsyslog 运维 ----------------------

func (a *App) SelectSSHKeyFile() (map[string]string, error) {
	if a.headless {
		return nil, errors.New("无界面模式请直接粘贴 PEM 私钥或填写服务器本地私钥路径")
	}
	filePath, err := wailsRuntime.OpenFileDialog(a.ctx, wailsRuntime.OpenDialogOptions{
		Title: "选择 SSH 私钥文件",
		Filters: []wailsRuntime.FileFilter{
			{DisplayName: "SSH 私钥文件 (*.pem;*.key;id_*)", Pattern: "*.pem;*.key;*.ppk;id_*;*"},
		},
	})
	if err != nil || strings.TrimSpace(filePath) == "" {
		return map[string]string{"fileName": "", "filePath": "", "content": ""}, err
	}
	info, err := os.Stat(filePath)
	if err != nil {
		return nil, fmt.Errorf("读取私钥文件信息失败: %w", err)
	}
	if info.Size() > 128*1024 {
		return nil, errors.New("私钥文件体积超过 128KB，请确认选择的是有效的 SSH 私钥文件")
	}
	content, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("读取私钥文件内容失败: %w", err)
	}
	return map[string]string{
		"fileName": filepath.Base(filePath),
		"filePath": filePath,
		"content":  string(content),
	}, nil
}

func (a *App) ListSSHTasks() ([]model.SSHTaskView, error) {
	records, err := a.store.ListSSHTasks()
	if err != nil {
		return nil, err
	}
	views := make([]model.SSHTaskView, 0, len(records))
	for _, r := range records {
		remotePath := r.RemotePath
		if strings.TrimSpace(remotePath) == "" {
			remotePath = model.DefaultSSHRemoteDir
		}
		intervalMin := r.IntervalMinutes
		if intervalMin <= 0 {
			intervalMin = model.DefaultSSHIntervalMinutes
		}
		views = append(views, model.SSHTaskView{
			ID:                  r.ID,
			GroupName:           r.GroupName,
			Name:                r.Name,
			Host:                r.Host,
			Port:                r.Port,
			Username:            r.Username,
			AuthType:            r.AuthType,
			HasPassword:         r.PasswordEnc != "",
			HasPrivateKey:       r.PrivateKeyEnc != "",
			KeyFilePath:         r.KeyFilePath,
			HasPassphrase:       r.PassphraseEnc != "",
			JumpTaskID:          r.JumpTaskID,
			Note:                r.Note,
			RemotePath:          remotePath,
			IntervalMinutes:     intervalMin,
			RecentDays:          r.RecentDays,
			Enabled:             r.Enabled,
			ExpectedFingerprint: r.ExpectedFingerprint,
			HostKeyTrusted:      r.HostKeyTrusted,
			LastRunAt:           r.LastRunAt,
			LastStatus:          r.LastStatus,
			LastError:           r.LastError,
		})
	}
	return views, nil
}

func (a *App) ProbeSSHHostKey(host string, port int) (model.SSHHostKeyProbeResult, error) {
	cfg, _ := a.store.GetAppSettings()
	return sshcollector.ProbeHostKey(host, port, cfg.SSHTimeoutSeconds)
}

func (a *App) TestSSHConnection(ctx context.Context, input model.SSHTaskInput) (string, error) {
	var rec model.SSHTaskRecord
	if input.ID > 0 {
		if existing, err := a.store.GetSSHTask(input.ID); err == nil {
			rec = existing
		}
	}
	if strings.TrimSpace(input.Host) != "" {
		rec.Host = strings.TrimSpace(input.Host)
	}
	if input.Port > 0 {
		rec.Port = input.Port
	}
	if rec.Port <= 0 {
		rec.Port = 22
	}
	if strings.TrimSpace(input.Username) != "" {
		rec.Username = strings.TrimSpace(input.Username)
	}
	if strings.TrimSpace(input.AuthType) != "" {
		rec.AuthType = strings.TrimSpace(input.AuthType)
	}
	if rec.AuthType == "" {
		rec.AuthType = "password"
	}
	if strings.TrimSpace(input.RemotePath) != "" {
		rec.RemotePath = input.RemotePath
	}
	if input.JumpTaskID > 0 {
		rec.JumpTaskID = input.JumpTaskID
	}
	if strings.TrimSpace(input.ExpectedFingerprint) != "" {
		rec.ExpectedFingerprint = strings.TrimSpace(input.ExpectedFingerprint)
		rec.HostKeyTrusted = input.HostKeyTrusted
	}
	if strings.TrimSpace(input.KeyFilePath) != "" {
		rec.KeyFilePath = strings.TrimSpace(input.KeyFilePath)
	}
	if input.Password != "" {
		enc, err := a.secrets.Encrypt(input.Password)
		if err != nil {
			return "", fmt.Errorf("加密临时测试密码失败: %w", err)
		}
		rec.PasswordEnc = enc
	}
	if input.PrivateKey != "" {
		enc, err := a.secrets.Encrypt(input.PrivateKey)
		if err != nil {
			return "", fmt.Errorf("加密临时测试私钥失败: %w", err)
		}
		rec.PrivateKeyEnc = enc
	}
	if input.Passphrase != "" {
		enc, err := a.secrets.Encrypt(input.Passphrase)
		if err != nil {
			return "", fmt.Errorf("加密临时测试口令失败: %w", err)
		}
		rec.PassphraseEnc = enc
	}

	if ctx == nil {
		ctx = context.Background()
	}
	cfg, _ := a.store.GetAppSettings()
	return a.sshMgr.TestConnection(ctx, rec, cfg.SSHTimeoutSeconds)
}

func (a *App) SaveSSHTask(input model.SSHTaskInput) (int64, error) {
	host := strings.TrimSpace(input.Host)
	if host == "" {
		return 0, errors.New("SSH 主机地址不能为空")
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = host
	}
	groupName := strings.TrimSpace(input.GroupName)
	if groupName == "" {
		groupName = "默认分组"
	}
	if input.Port <= 0 || input.Port > 65535 {
		input.Port = 22
	}
	if strings.TrimSpace(input.Username) == "" {
		return 0, errors.New("SSH 用户名不能为空")
	}
	remoteDir, err := sshcollector.NormalizeAndValidateRemoteDir(input.RemotePath)
	if err != nil {
		return 0, err
	}
	authType := strings.TrimSpace(input.AuthType)
	if authType == "" {
		authType = "password"
	}
	if authType != "password" && authType != "private_key" && authType != "key_file" {
		return 0, errors.New("认证方式仅支持 password、private_key 或 key_file")
	}
	if input.IntervalMinutes <= 0 {
		input.IntervalMinutes = model.DefaultSSHIntervalMinutes
	}
	if input.RecentDays < 1 {
		input.RecentDays = 1
	}
	if input.RecentDays > 90 {
		input.RecentDays = 90
	}

	var rec model.SSHTaskRecord
	if input.ID > 0 {
		existing, err := a.store.GetSSHTask(input.ID)
		if err != nil {
			return 0, fmt.Errorf("未找到要更新的 SSH 任务: %w", err)
		}
		rec = existing
	}

	rec.GroupName = groupName
	rec.Name = name
	rec.Host = host
	rec.Port = input.Port
	rec.Username = strings.TrimSpace(input.Username)
	rec.AuthType = authType
	rec.JumpTaskID = input.JumpTaskID
	rec.Note = strings.TrimSpace(input.Note)
	rec.RemotePath = remoteDir
	rec.IntervalMinutes = input.IntervalMinutes
	rec.IntervalSeconds = input.IntervalMinutes * 60
	rec.RecentDays = input.RecentDays
	rec.Enabled = input.Enabled
	rec.ExpectedFingerprint = strings.TrimSpace(input.ExpectedFingerprint)
	rec.HostKeyTrusted = input.HostKeyTrusted && rec.ExpectedFingerprint != ""

	if strings.TrimSpace(input.KeyFilePath) != "" {
		rec.KeyFilePath = strings.TrimSpace(input.KeyFilePath)
	}
	if input.Password != "" {
		enc, err := a.secrets.Encrypt(input.Password)
		if err != nil {
			return 0, fmt.Errorf("加密 SSH 密码失败: %w", err)
		}
		rec.PasswordEnc = enc
	}
	if input.PrivateKey != "" {
		enc, err := a.secrets.Encrypt(input.PrivateKey)
		if err != nil {
			return 0, fmt.Errorf("加密 SSH 私钥失败: %w", err)
		}
		rec.PrivateKeyEnc = enc
	}
	if input.Passphrase != "" {
		enc, err := a.secrets.Encrypt(input.Passphrase)
		if err != nil {
			return 0, fmt.Errorf("加密 SSH 私钥口令失败: %w", err)
		}
		rec.PassphraseEnc = enc
	}

	if rec.AuthType == "password" && rec.PasswordEnc == "" {
		return 0, errors.New("使用密码认证时必须填写 SSH 密码")
	}
	if rec.AuthType == "private_key" && rec.PrivateKeyEnc == "" {
		return 0, errors.New("使用私钥认证时必须粘贴或导入 SSH 私钥")
	}
	if rec.AuthType == "key_file" && rec.KeyFilePath == "" {
		return 0, errors.New("使用私钥文件路径认证时必须填写私钥文件路径")
	}

	return a.store.SaveSSHTask(rec)
}

func (a *App) DeleteSSHTask(id int64) error {
	return a.store.DeleteSSHTask(id)
}

func (a *App) RunSSHTaskNow(ctx context.Context, id int64) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return a.sshMgr.RunTaskNow(ctx, id)
}

func (a *App) InspectRemoteHosts(ctx context.Context, taskIDs []int64) ([]model.RemoteCheckRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return a.sshMgr.InspectRemoteHosts(ctx, taskIDs)
}

func (a *App) ListRemoteChecks(limit int) ([]model.RemoteCheckRecord, error) {
	return a.store.ListRemoteChecks(limit)
}

func (a *App) ConfigureRemoteForward(ctx context.Context, taskID int64, targetHost string, port int, protocol string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return a.sshMgr.ConfigureRemoteForward(ctx, taskID, targetHost, port, protocol)
}

func (a *App) PullRemoteLogs(ctx context.Context, taskID int64, source string, lines int) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return a.sshMgr.PullRemoteLogs(ctx, taskID, source, lines)
}

// BuildSSHCSVTemplateBytes 构造 UTF-8 BOM 格式的 SSH 批量导入 CSV 模板字节。
func (a *App) BuildSSHCSVTemplateBytes() []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"分组", "名称(可留空)", "主机IP或域名", "端口", "用户名", "认证方式(password/private_key/key_file)", "密码或私钥路径", "远程日志目录(多目录用分号;分隔)", "自动周期分钟", "最近天数", "开启自动采集(是/否)", "备注"})
	_ = w.Write([]string{"生产组", "Web节点-01", "192.168.10.11", "22", "root", "password", "请替换为实际密码", "/var/log;/var/log/nginx", "60", "1", "否", "业务前端节点"})
	_ = w.Write([]string{"数据库组", "DB节点-02", "192.168.10.12", "22", "ops", "password", "请替换为实际密码", "/var/log", "60", "3", "是", "主数据库节点"})
	w.Flush()
	return buf.Bytes()
}

// ImportSSHTasksCSVText 解析 CSV 文本批量导入 SSH 主机任务（同时兼容 12 列完整模板与旧版 8 列/10 列格式）。
func (a *App) ImportSSHTasksCSVText(csvText string) (int, []string, error) {
	raw := bytes.TrimPrefix([]byte(strings.TrimSpace(csvText)), []byte{0xEF, 0xBB, 0xBF})
	if len(raw) == 0 {
		return 0, nil, errors.New("CSV 内容为空")
	}

	r := csv.NewReader(bytes.NewReader(raw))
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	records, err := r.ReadAll()
	if err != nil {
		return 0, nil, fmt.Errorf("解析 CSV 格式失败（请使用 UTF-8 编码）: %w", err)
	}

	cell := func(row []string, idx int) string {
		if idx < 0 || idx >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[idx])
	}

	existing, _ := a.store.ListSSHTasks()
	seen := make(map[string]bool, len(existing))
	for _, t := range existing {
		seen[fmt.Sprintf("%s:%d", t.Host, t.Port)] = true
	}

	imported := 0
	var skipped []string

	for idx, row := range records {
		if len(row) < 2 {
			continue
		}
		c0, c1, c2 := cell(row, 0), cell(row, 1), cell(row, 2)
		if idx == 0 && (strings.Contains(c0, "分组") || strings.Contains(c0, "名称") || strings.EqualFold(c0, "group") || strings.Contains(c1, "主机") || strings.Contains(c2, "主机")) {
			continue
		}
		if strings.HasPrefix(c0, "#") {
			continue
		}

		// 自动识别是否包含“分组”首列：若第 3 列更像 IP/主机而第 4 列是端口，则按带分组列（12列/8列）解析
		hasGroup := true
		if len(row) >= 4 {
			if _, pErr := strconv.Atoi(c2); pErr == nil {
				hasGroup = false
			}
		}

		var groupName, name, host, portStr, username, authType, secret, rawDirs, intervalStr, daysStr, enabledStr, note string
		if hasGroup {
			groupName = c0
			name = c1
			host = c2
			portStr = cell(row, 3)
			username = cell(row, 4)
			authType = strings.ToLower(cell(row, 5))
			secret = cell(row, 6)
			if len(row) <= 8 {
				note = cell(row, 7)
			} else {
				rawDirs = cell(row, 7)
				intervalStr = cell(row, 8)
				daysStr = cell(row, 9)
				enabledStr = strings.ToLower(cell(row, 10))
				note = cell(row, 11)
			}
		} else {
			groupName = "默认分组"
			name = c0
			host = c1
			portStr = c2
			username = cell(row, 3)
			authType = strings.ToLower(cell(row, 4))
			secret = cell(row, 5)
			rawDirs = cell(row, 6)
			intervalStr = cell(row, 7)
			daysStr = cell(row, 8)
			enabledStr = strings.ToLower(cell(row, 9))
			note = cell(row, 10)
		}

		rowNum := idx + 1
		if host == "" {
			skipped = append(skipped, fmt.Sprintf("第 %d 行：主机地址为空", rowNum))
			continue
		}
		if groupName == "" {
			groupName = "默认分组"
		}
		if name == "" {
			name = host
		}
		port := 22
		if portStr != "" {
			p, pErr := strconv.Atoi(portStr)
			if pErr != nil || p < 1 || p > 65535 {
				skipped = append(skipped, fmt.Sprintf("第 %d 行(%s)：端口无效", rowNum, host))
				continue
			}
			port = p
		}
		dupKey := fmt.Sprintf("%s:%d", host, port)
		if seen[dupKey] {
			skipped = append(skipped, fmt.Sprintf("第 %d 行(%s)：已存在相同主机端口", rowNum, dupKey))
			continue
		}
		if username == "" {
			username = "root"
		}
		if authType == "" {
			authType = "password"
		}
		if authType == "key_text" {
			authType = "private_key"
		}
		if authType != "password" && authType != "private_key" && authType != "key_file" {
			skipped = append(skipped, fmt.Sprintf("第 %d 行(%s)：认证方式无效", rowNum, host))
			continue
		}

		rawDirs = strings.ReplaceAll(strings.ReplaceAll(rawDirs, ";", "\n"), "；", "\n")
		remoteDir, err := sshcollector.NormalizeAndValidateRemoteDir(rawDirs)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("第 %d 行(%s)：远程目录无效", rowNum, host))
			continue
		}

		intervalMin := model.DefaultSSHIntervalMinutes
		if m, err := strconv.Atoi(intervalStr); err == nil && m > 0 {
			intervalMin = m
		}
		recentDays := 1
		if d, err := strconv.Atoi(daysStr); err == nil && d >= 1 && d <= 90 {
			recentDays = d
		}
		enabled := enabledStr == "true" || enabledStr == "1" || enabledStr == "是" || enabledStr == "yes"

		rec := model.SSHTaskRecord{
			GroupName:       groupName,
			Name:            name,
			Host:            host,
			Port:            port,
			Username:        username,
			AuthType:        authType,
			Note:            note,
			RemotePath:      remoteDir,
			IntervalMinutes: intervalMin,
			IntervalSeconds: intervalMin * 60,
			RecentDays:      recentDays,
			Enabled:         enabled,
			HostKeyTrusted:  false,
		}
		switch authType {
		case "password":
			if secret == "" {
				skipped = append(skipped, fmt.Sprintf("第 %d 行(%s)：缺少密码", rowNum, host))
				continue
			}
			enc, err := a.secrets.Encrypt(secret)
			if err != nil {
				skipped = append(skipped, fmt.Sprintf("第 %d 行(%s)：凭据加密失败", rowNum, host))
				continue
			}
			rec.PasswordEnc = enc
		case "key_file":
			rec.KeyFilePath = secret
		case "private_key":
			if secret != "" {
				enc, err := a.secrets.Encrypt(secret)
				if err == nil {
					rec.PrivateKeyEnc = enc
				}
			}
		}

		if _, err := a.store.SaveSSHTask(rec); err != nil {
			skipped = append(skipped, fmt.Sprintf("第 %d 行(%s)：保存失败(%v)", rowNum, host, err))
			continue
		}
		seen[dupKey] = true
		imported++
	}

	return imported, skipped, nil
}

// ---------------------- 系统设置与数据库热备份 ----------------------

func (a *App) GetAppSettings() (model.AppSettings, error) {
	cfg, err := a.store.GetAppSettings()
	if err != nil {
		return cfg, err
	}
	if !a.headless {
		cfg.AutoStart = autostart.IsEnabled()
	}
	return cfg, nil
}

func (a *App) SaveAppSettings(cfg model.AppSettings, restartService bool) error {
	if err := validateAppSettings(&cfg); err != nil {
		return err
	}
	if err := a.acl.Update(cfg.AllowedClients, cfg.EnableIPv6); err != nil {
		return err
	}
	if !a.headless {
		if err := autostart.Apply(cfg.AutoStart, cfg.AutoStartMinimized); err != nil {
			return err
		}
	}
	if err := a.store.SaveAppSettings(cfg); err != nil {
		return fmt.Errorf("保存设置到数据库失败: %w", err)
	}

	a.minimizeToTray.Store(cfg.MinimizeToTray)
	a.sshMgr.UpdateRuntimeConfig(cfg.MaxConcurrency, cfg.SSHTimeoutSeconds, cfg.MaxHistoryBatches)

	logDir := resolveLogDir(a.baseDir, cfg.LogDir)
	a.mu.Lock()
	a.logDir = logDir
	a.mu.Unlock()
	a.fileWriter.UpdatePolicy(logDir, cfg.ArchiveToFile, cfg.MaxFileSizeMB, cfg.MaxTotalLogSizeGB, cfg.RetentionDays)
	go func() { _ = a.fileWriter.EnforceTotalSizeLimit() }()

	if restartService || a.server.Status().Running {
		return a.server.Start(cfg)
	}
	return nil
}

// BackupDatabaseBytes 通过 SQLite VACUUM INTO 生成一致性热备份字节流供 HTTP 下载。
func (a *App) BackupDatabaseBytes() ([]byte, string, error) {
	tmpFile, err := os.CreateTemp("", "supool_rsyslogs_backup_*.db")
	if err != nil {
		return nil, "", err
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)

	if err := a.store.BackupTo(tmpPath); err != nil {
		return nil, "", err
	}
	data, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, "", err
	}
	fileName := fmt.Sprintf("SUPOOL_Rsyslogs_backup_%s.db", time.Now().Format("20060102_150405"))
	return data, fileName, nil
}

// BackupDatabase 桌面端调用原生保存对话框热备份 SQLite 数据库。
func (a *App) BackupDatabase() (string, error) {
	if a.headless {
		return "", errors.New("请使用浏览器备份下载接口")
	}
	defaultName := fmt.Sprintf("SUPOOL_Rsyslogs_backup_%s.db", time.Now().Format("20060102_150405"))
	savePath, err := wailsRuntime.SaveFileDialog(a.ctx, wailsRuntime.SaveDialogOptions{
		Title:           "一键热备份数普智能日志数据库",
		DefaultFilename: defaultName,
		Filters: []wailsRuntime.FileFilter{
			{DisplayName: "SQLite 数据库备份 (*.db)", Pattern: "*.db"},
		},
	})
	if err != nil || strings.TrimSpace(savePath) == "" {
		return "", err
	}
	if !strings.HasSuffix(strings.ToLower(savePath), ".db") {
		savePath += ".db"
	}
	if err := a.store.BackupTo(savePath); err != nil {
		return "", err
	}
	return savePath, nil
}

// ---------------------- 工具函数 ----------------------

func validateAppSettings(cfg *model.AppSettings) error {
	cfg.TCPHost = strings.TrimSpace(cfg.TCPHost)
	if cfg.TCPHost == "" {
		cfg.TCPHost = model.DefaultListenHost
	}
	if _, err := netip.ParseAddr(cfg.TCPHost); err != nil {
		return fmt.Errorf("TCP 监听地址无效: %w", err)
	}
	if cfg.TCPPort < 1 || cfg.TCPPort > 65535 {
		return errors.New("TCP 监听端口必须在 1 到 65535 之间")
	}

	cfg.UDPHost = strings.TrimSpace(cfg.UDPHost)
	if cfg.UDPHost == "" {
		cfg.UDPHost = model.DefaultListenHost
	}
	if _, err := netip.ParseAddr(cfg.UDPHost); err != nil {
		return fmt.Errorf("UDP 监听地址无效: %w", err)
	}
	if cfg.UDPPort < 1 || cfg.UDPPort > 65535 {
		return errors.New("UDP 监听端口必须在 1 到 65535 之间")
	}

	cfg.LogDir = strings.TrimSpace(cfg.LogDir)
	if cfg.LogDir == "" {
		cfg.LogDir = model.DefaultLogDir
	}
	if strings.Contains(cfg.LogDir, "..") {
		return errors.New("日志存储目录不允许包含 '..' 路径穿越")
	}

	if cfg.RetentionDays < 1 {
		cfg.RetentionDays = 1
	}
	if cfg.MaxFileSizeMB < 1 {
		cfg.MaxFileSizeMB = 1
	}
	if cfg.MaxTotalLogSizeGB < 1 {
		cfg.MaxTotalLogSizeGB = model.DefaultMaxTotalLogSizeGB
	}
	if cfg.MaxTotalLogSizeGB > 10240 {
		cfg.MaxTotalLogSizeGB = 10240
	}
	if cfg.MaxDBLogs < 1000 {
		cfg.MaxDBLogs = 1000
	}
	if cfg.MaxConcurrency < 1 {
		cfg.MaxConcurrency = model.DefaultMaxConcurrency
	}
	if cfg.MaxConcurrency > 128 {
		cfg.MaxConcurrency = 128
	}
	if cfg.SSHTimeoutSeconds < 3 {
		cfg.SSHTimeoutSeconds = model.DefaultSSHTimeoutSec
	}
	if cfg.SSHTimeoutSeconds > 120 {
		cfg.SSHTimeoutSeconds = 120
	}
	if cfg.MaxHistoryBatches < 1 {
		cfg.MaxHistoryBatches = model.DefaultMaxHistoryBatches
	}
	if cfg.MaxHistoryBatches > 1000 {
		cfg.MaxHistoryBatches = 1000
	}
	if cfg.AutoRefreshMinutes < 1 {
		cfg.AutoRefreshMinutes = model.DefaultAutoRefreshMinutes
	}
	if cfg.AutoRefreshMinutes > 1440 {
		cfg.AutoRefreshMinutes = 1440
	}
	return nil
}

func collectUniqueHostIPs(logs []model.LogEntry) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0)
	for _, l := range logs {
		ip := strings.TrimSpace(l.SourceIP)
		if ip == "" {
			ip = strings.TrimSpace(l.Host)
		}
		if ip == "" {
			continue
		}
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	return out
}

func sanitizeFilenamePart(s string) string {
	replacer := strings.NewReplacer(
		"/", "-", "\\", "-", ":", "-", "*", "_",
		"?", "_", "\"", "_", "<", "_", ">", "_", "|", "_",
	)
	return strings.TrimSpace(replacer.Replace(s))
}

func resolveBaseDir() string {
	exe, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exe)
		if !strings.HasPrefix(strings.ToLower(dir), strings.ToLower(os.TempDir())) {
			return dir
		}
	}
	wd, err := os.Getwd()
	if err == nil {
		return wd
	}
	return "."
}

func resolveLogDir(baseDir string, configured string) string {
	if filepath.IsAbs(configured) {
		return filepath.Clean(configured)
	}
	return filepath.Join(baseDir, filepath.Clean(configured))
}
