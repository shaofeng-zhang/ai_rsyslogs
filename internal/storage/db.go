package storage

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"supool_rsyslogs/internal/model"
	"supool_rsyslogs/internal/security"
)

const (
	settingKeyApp = "app_settings"
	settingKeyAI  = "ai_config"
)

// Store 封装本地 SQLite 数据库的日志、配置、SSH 任务、远端巡检记录、AI 历史报告与采集断点操作。
type Store struct {
	db      *sql.DB
	dbPath  string
	mu      sync.Mutex
	secrets *security.SecretManager
}

// NewStore 在 dataDir 下打开或初始化 SQLite 数据库，并应用安全文件权限。
func NewStore(dataDir string, secrets *security.SecretManager) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("创建数据目录失败: %w", err)
	}
	dbPath := filepath.Join(dataDir, "supool_rsyslogs.db")

	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)", filepath.ToSlash(dbPath))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开 SQLite 数据库失败: %w", err)
	}
	db.SetMaxOpenConns(1)

	store := &Store{
		db:      db,
		dbPath:  dbPath,
		secrets: secrets,
	}
	if err := store.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	_ = security.RestrictFilePermissions(dbPath)
	return store, nil
}

// DBPath 返回当前数据库文件绝对路径。
func (s *Store) DBPath() string {
	return s.dbPath
}

// Close 关闭数据库连接前尝试合并 WAL。
func (s *Store) Close() error {
	if s.db != nil {
		_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		return s.db.Close()
	}
	return nil
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	received_at TEXT NOT NULL,
	log_time TEXT NOT NULL DEFAULT '',
	source_ip TEXT NOT NULL DEFAULT '',
	source_port INTEGER NOT NULL DEFAULT 0,
	protocol TEXT NOT NULL DEFAULT 'UDP',
	host TEXT NOT NULL DEFAULT '',
	log_source TEXT NOT NULL DEFAULT '',
	pid TEXT NOT NULL DEFAULT '',
	facility INTEGER NOT NULL DEFAULT 1,
	fac_name TEXT NOT NULL DEFAULT 'user',
	severity INTEGER NOT NULL DEFAULT 6,
	sev_name TEXT NOT NULL DEFAULT 'INFO',
	level TEXT NOT NULL DEFAULT 'UNKNOWN',
	message TEXT NOT NULL DEFAULT '',
	raw_content TEXT NOT NULL DEFAULT '',
	structured_json TEXT NOT NULL DEFAULT '{}',
	fingerprint TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_logs_received_at ON logs(received_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_host ON logs(host);
CREATE INDEX IF NOT EXISTS idx_logs_source ON logs(log_source);
CREATE INDEX IF NOT EXISTS idx_logs_level ON logs(level);
CREATE INDEX IF NOT EXISTS idx_logs_severity ON logs(severity);
CREATE INDEX IF NOT EXISTS idx_logs_protocol ON logs(protocol);
CREATE INDEX IF NOT EXISTS idx_logs_source_ip ON logs(source_ip);
CREATE UNIQUE INDEX IF NOT EXISTS idx_logs_fingerprint ON logs(fingerprint) WHERE fingerprint != '';

CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value_json TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ssh_tasks (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	group_name TEXT NOT NULL DEFAULT '默认分组',
	name TEXT NOT NULL,
	host TEXT NOT NULL,
	port INTEGER NOT NULL DEFAULT 22,
	username TEXT NOT NULL,
	auth_type TEXT NOT NULL DEFAULT 'password',
	password_enc TEXT NOT NULL DEFAULT '',
	private_key_enc TEXT NOT NULL DEFAULT '',
	key_file_path TEXT NOT NULL DEFAULT '',
	passphrase_enc TEXT NOT NULL DEFAULT '',
	jump_task_id INTEGER NOT NULL DEFAULT 0,
	note TEXT NOT NULL DEFAULT '',
	remote_path TEXT NOT NULL DEFAULT '/var/log',
	interval_seconds INTEGER NOT NULL DEFAULT 3600,
	interval_minutes INTEGER NOT NULL DEFAULT 60,
	recent_days INTEGER NOT NULL DEFAULT 1,
	enabled INTEGER NOT NULL DEFAULT 0,
	expected_fingerprint TEXT NOT NULL DEFAULT '',
	host_key_trusted INTEGER NOT NULL DEFAULT 0,
	last_run_at TEXT NOT NULL DEFAULT '',
	last_status TEXT NOT NULL DEFAULT '未执行',
	last_error TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ssh_checkpoints (
	task_id INTEGER NOT NULL,
	remote_path TEXT NOT NULL,
	file_identity TEXT NOT NULL,
	last_offset INTEGER NOT NULL DEFAULT 0,
	last_mod_time INTEGER NOT NULL DEFAULT 0,
	updated_at TEXT NOT NULL,
	PRIMARY KEY (task_id, remote_path, file_identity),
	FOREIGN KEY (task_id) REFERENCES ssh_tasks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ssh_batches (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	task_id INTEGER NOT NULL,
	started_at TEXT NOT NULL,
	finished_at TEXT NOT NULL,
	status TEXT NOT NULL,
	inserted_count INTEGER NOT NULL DEFAULT 0,
	error_msg TEXT NOT NULL DEFAULT '',
	FOREIGN KEY (task_id) REFERENCES ssh_tasks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS remote_checks (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	checked_at TEXT NOT NULL,
	task_id INTEGER NOT NULL DEFAULT 0,
	host_name TEXT NOT NULL DEFAULT '',
	host_ip TEXT NOT NULL DEFAULT '',
	reachable INTEGER NOT NULL DEFAULT 0,
	error TEXT NOT NULL DEFAULT '',
	rsyslog_state TEXT NOT NULL DEFAULT '',
	journald_state TEXT NOT NULL DEFAULT '',
	remote_rules TEXT NOT NULL DEFAULT '',
	forward_ok INTEGER NOT NULL DEFAULT 0,
	var_log_size TEXT NOT NULL DEFAULT '',
	recent_preview TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_remote_checks_time ON remote_checks(checked_at DESC);

CREATE TABLE IF NOT EXISTS ai_reports (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	report_name TEXT NOT NULL,
	host_ips TEXT NOT NULL DEFAULT '',
	report_date TEXT NOT NULL,
	created_at TEXT NOT NULL,
	mode TEXT NOT NULL DEFAULT 'llm',
	model TEXT NOT NULL DEFAULT '',
	question TEXT NOT NULL DEFAULT '',
	risk_level TEXT NOT NULL DEFAULT 'NORMAL',
	summary TEXT NOT NULL DEFAULT '',
	findings_json TEXT NOT NULL DEFAULT '[]',
	log_ids_json TEXT NOT NULL DEFAULT '[]',
	analyzed_count INTEGER NOT NULL DEFAULT 0,
	elapsed_ms INTEGER NOT NULL DEFAULT 0,
	content TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_reports_date ON ai_reports(report_date DESC);
CREATE INDEX IF NOT EXISTS idx_ai_reports_host_ips ON ai_reports(host_ips);

CREATE TABLE IF NOT EXISTS audit_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	created_at TEXT NOT NULL,
	category TEXT NOT NULL,
	message TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
	id TEXT PRIMARY KEY,
	title TEXT NOT NULL DEFAULT '',
	message TEXT NOT NULL DEFAULT '',
	level TEXT NOT NULL DEFAULT 'info',
	source TEXT NOT NULL DEFAULT '',
	acknowledged INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	ack_at TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_notifications_created_at ON notifications(created_at DESC);
`
	_, err := s.db.Exec(schema)
	if err != nil {
		return fmt.Errorf("初始化数据库表结构失败: %w", err)
	}
	return nil
}

// RecordAudit 写入不包含敏感信息的操作与安全策略审计记录。
func (s *Store) RecordAudit(category string, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(
		`INSERT INTO audit_events(created_at, category, message) VALUES (?, ?, ?)`,
		model.NowLocalTime(), category, message,
	)
}

// InsertLog 写入单条日志；当 Fingerprint 非空且已存在时自动去重忽略。
func (s *Store) InsertLog(entry model.LogEntry) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	normalizeEntryForInsert(&entry)
	res, err := s.db.Exec(
		`INSERT OR IGNORE INTO logs (
			received_at, log_time, source_ip, source_port, protocol, host, log_source,
			pid, facility, fac_name, severity, sev_name, level, message, raw_content, structured_json, fingerprint
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ReceivedAt, entry.LogTime, entry.SourceIP, entry.SourcePort, entry.Protocol,
		entry.Host, entry.LogSource, entry.PID, entry.Facility, entry.FacName,
		entry.Severity, entry.SevName, entry.Level, entry.Message,
		entry.RawContent, entry.StructuredJSON, entry.Fingerprint,
	)
	if err != nil {
		return 0, false, err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return 0, false, nil
	}
	id, _ := res.LastInsertId()
	return id, true, nil
}

// InsertLogsBatch 批量事务写入日志。
func (s *Store) InsertLogsBatch(entries []model.LogEntry) (int, error) {
	if len(entries) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO logs (
		received_at, log_time, source_ip, source_port, protocol, host, log_source,
		pid, facility, fac_name, severity, sev_name, level, message, raw_content, structured_json, fingerprint
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	defer stmt.Close()

	inserted := 0
	for i := range entries {
		e := entries[i]
		normalizeEntryForInsert(&e)
		res, execErr := stmt.Exec(
			e.ReceivedAt, e.LogTime, e.SourceIP, e.SourcePort, e.Protocol,
			e.Host, e.LogSource, e.PID, e.Facility, e.FacName,
			e.Severity, e.SevName, e.Level, e.Message,
			e.RawContent, e.StructuredJSON, e.Fingerprint,
		)
		if execErr == nil {
			if aff, _ := res.RowsAffected(); aff > 0 {
				inserted++
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return inserted, nil
}

func normalizeEntryForInsert(entry *model.LogEntry) {
	if entry.ReceivedAt == "" {
		entry.ReceivedAt = model.NowLocalTime()
	}
	if entry.LogTime == "" {
		entry.LogTime = entry.ReceivedAt
	}
	if entry.Level == "" {
		entry.Level = "UNKNOWN"
	}
	if entry.SevName == "" {
		entry.SevName = "INFO"
	}
	if entry.FacName == "" {
		entry.FacName = "user"
	}
	if entry.StructuredJSON == "" {
		entry.StructuredJSON = "{}"
	}
}

func buildLogWhere(q model.LogQuery) (string, []any) {
	var conds []string
	var args []any

	if v := strings.TrimSpace(q.StartTime); v != "" {
		conds = append(conds, "received_at >= ?")
		args = append(args, strings.ReplaceAll(v, "T", " "))
	}
	if v := strings.TrimSpace(q.EndTime); v != "" {
		conds = append(conds, "received_at <= ?")
		args = append(args, strings.ReplaceAll(v, "T", " "))
	}
	if v := strings.TrimSpace(q.Host); v != "" {
		conds = append(conds, "host = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(q.SourceIP); v != "" {
		conds = append(conds, "source_ip = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(q.LogSource); v != "" {
		conds = append(conds, "log_source = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(q.Protocol); v != "" {
		conds = append(conds, "UPPER(protocol) = UPPER(?)")
		args = append(args, v)
	}
	if lv := strings.ToUpper(strings.TrimSpace(q.Level)); lv != "" && lv != "ALL" {
		if lv == "ERR_PLUS" {
			conds = append(conds, "(severity <= 3 OR UPPER(level) IN ('FATAL','ERROR'))")
		} else {
			conds = append(conds, "UPPER(level) = ?")
			args = append(args, lv)
		}
	}
	if q.Severity >= 0 && q.Severity <= 7 {
		conds = append(conds, "severity = ?")
		args = append(args, q.Severity)
	} else if q.MaxSev >= 0 && q.MaxSev <= 7 {
		conds = append(conds, "severity <= ?")
		args = append(args, q.MaxSev)
	}
	if kw := strings.TrimSpace(q.Keyword); kw != "" {
		like := "%" + kw + "%"
		conds = append(conds, "(message LIKE ? OR raw_content LIKE ? OR source_ip LIKE ? OR host LIKE ? OR log_source LIKE ?)")
		args = append(args, like, like, like, like, like)
	}

	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// QueryLogs 按时间范围、主机、来源 IP、日志来源、协议、级别、关键词筛选并分页返回日志。
func (s *Store) QueryLogs(q model.LogQuery) (model.LogPageResult, error) {
	page := q.Page
	if page < 1 {
		page = 1
	}
	pageSize := q.PageSize
	if pageSize <= 0 {
		pageSize = model.DefaultPageSize
	}
	if pageSize > model.MaxAllowedPageSize {
		pageSize = model.MaxAllowedPageSize
	}

	whereClause, args := buildLogWhere(q)

	var total int64
	if err := s.db.QueryRow("SELECT COUNT(1) FROM logs"+whereClause, args...).Scan(&total); err != nil {
		return model.LogPageResult{}, err
	}

	totalPages := int(math.Ceil(float64(total) / float64(pageSize)))
	if totalPages == 0 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	offset := (page - 1) * pageSize

	querySQL := `SELECT id, received_at, log_time, source_ip, source_port, protocol, host, log_source,
		pid, facility, fac_name, severity, sev_name, level, message, raw_content, structured_json
		FROM logs` + whereClause + ` ORDER BY id DESC LIMIT ? OFFSET ?`
	queryArgs := append(append([]any{}, args...), pageSize, offset)

	rows, err := s.db.Query(querySQL, queryArgs...)
	if err != nil {
		return model.LogPageResult{}, err
	}
	defer rows.Close()

	items := make([]model.LogEntry, 0, pageSize)
	for rows.Next() {
		var item model.LogEntry
		if err := rows.Scan(
			&item.ID, &item.ReceivedAt, &item.LogTime, &item.SourceIP, &item.SourcePort,
			&item.Protocol, &item.Host, &item.LogSource, &item.PID,
			&item.Facility, &item.FacName, &item.Severity, &item.SevName,
			&item.Level, &item.Message, &item.RawContent, &item.StructuredJSON,
		); err != nil {
			return model.LogPageResult{}, err
		}
		items = append(items, item)
	}

	return model.LogPageResult{
		Items:      items,
		Total:      total,
		Page:       page,
		PageSize:   pageSize,
		TotalPages: totalPages,
	}, nil
}

// GetLogsByIDs 根据日志 ID 列表查询完整日志记录。
func (s *Store) GetLogsByIDs(ids []int64) ([]model.LogEntry, error) {
	if len(ids) == 0 {
		return []model.LogEntry{}, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	sqlStr := fmt.Sprintf(`SELECT id, received_at, log_time, source_ip, source_port, protocol, host, log_source,
		pid, facility, fac_name, severity, sev_name, level, message, raw_content, structured_json
		FROM logs WHERE id IN (%s) ORDER BY id ASC`, strings.Join(placeholders, ","))

	rows, err := s.db.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make([]model.LogEntry, 0, len(ids))
	for rows.Next() {
		var item model.LogEntry
		if err := rows.Scan(
			&item.ID, &item.ReceivedAt, &item.LogTime, &item.SourceIP, &item.SourcePort,
			&item.Protocol, &item.Host, &item.LogSource, &item.PID,
			&item.Facility, &item.FacName, &item.Severity, &item.SevName,
			&item.Level, &item.Message, &item.RawContent, &item.StructuredJSON,
		); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, nil
}

// DeleteLogsByIDs 批量删除指定 ID 的日志。
func (s *Store) DeleteLogsByIDs(ids []int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	res, err := s.db.Exec(`DELETE FROM logs WHERE id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// GetFilterOptions 返回数据库中已存在的主机、来源 IP、日志来源、协议与级别选项。
func (s *Store) GetFilterOptions() (model.LogFilterOptions, error) {
	opts := model.LogFilterOptions{
		Hosts:      []string{},
		SourceIPs:  []string{},
		LogSources: []string{},
		Protocols:  []string{"UDP", "TCP", "SSH", "SSH-PULL"},
		Levels:     []string{"FATAL", "ERROR", "WARN", "INFO", "DEBUG", "UNKNOWN"},
	}

	if rows, err := s.db.Query(`SELECT DISTINCT host FROM logs WHERE host != '' ORDER BY host ASC LIMIT 200`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var v string
			if rows.Scan(&v) == nil {
				opts.Hosts = append(opts.Hosts, v)
			}
		}
	}
	if rows, err := s.db.Query(`SELECT DISTINCT source_ip FROM logs WHERE source_ip != '' ORDER BY source_ip ASC LIMIT 200`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var v string
			if rows.Scan(&v) == nil {
				opts.SourceIPs = append(opts.SourceIPs, v)
			}
		}
	}
	if rows, err := s.db.Query(`SELECT DISTINCT log_source FROM logs WHERE log_source != '' ORDER BY log_source ASC LIMIT 200`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var v string
			if rows.Scan(&v) == nil {
				opts.LogSources = append(opts.LogSources, v)
			}
		}
	}
	return opts, nil
}

// GetLogStats 汇总服务概览统计指标（总数、今日数、错误数、警告数、来源主机数、级别分布与 TOP8 主机）。
func (s *Store) GetLogStats() model.LogStats {
	st := model.LogStats{
		BySeverity: map[string]int64{},
		ByLevel:    map[string]int64{},
		TopHosts:   []model.HostLogCount{},
	}
	todayPrefix := time.Now().Format("2006-01-02") + "%"
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM logs`).Scan(&st.Total)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM logs WHERE received_at LIKE ?`, todayPrefix).Scan(&st.TodayCount)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM logs WHERE severity <= 3 OR UPPER(level) IN ('FATAL','ERROR')`).Scan(&st.ErrorCount)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM logs WHERE severity = 4 OR UPPER(level) = 'WARN'`).Scan(&st.WarnCount)
	_ = s.db.QueryRow(`SELECT COUNT(DISTINCT COALESCE(NULLIF(host,''), source_ip)) FROM logs`).Scan(&st.SourceHosts)

	if rows, err := s.db.Query(`SELECT sev_name, COUNT(1) FROM logs GROUP BY sev_name`); err == nil {
		for rows.Next() {
			var k string
			var cnt int64
			if rows.Scan(&k, &cnt) == nil {
				st.BySeverity[k] = cnt
			}
		}
		_ = rows.Close()
	}
	if rows, err := s.db.Query(`SELECT level, COUNT(1) FROM logs GROUP BY level`); err == nil {
		for rows.Next() {
			var k string
			var cnt int64
			if rows.Scan(&k, &cnt) == nil {
				st.ByLevel[k] = cnt
			}
		}
		_ = rows.Close()
	}
	if rows, err := s.db.Query(`SELECT COALESCE(NULLIF(host,''), source_ip) AS h, COUNT(1) AS c FROM logs GROUP BY h ORDER BY c DESC LIMIT 8`); err == nil {
		for rows.Next() {
			var hc model.HostLogCount
			if rows.Scan(&hc.Host, &hc.Count) == nil {
				st.TopHosts = append(st.TopHosts, hc)
			}
		}
		_ = rows.Close()
	}
	return st
}

// CountLogs 返回当前本地日志总条数。
func (s *Store) CountLogs() int64 {
	var total int64
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM logs`).Scan(&total)
	return total
}

// EnforceLogRetention 按保留天数和最大条数清理过期日志，返回本次删除的条数。
func (s *Store) EnforceLogRetention(retentionDays int, maxDBLogs int) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var deleted int64
	if retentionDays > 0 {
		cutoff := time.Now().AddDate(0, 0, -retentionDays).Format("2006-01-02 15:04:05")
		if res, err := s.db.Exec(`DELETE FROM logs WHERE received_at < ?`, cutoff); err == nil {
			n, _ := res.RowsAffected()
			deleted += n
		}
	}
	if maxDBLogs > 0 {
		if res, err := s.db.Exec(`DELETE FROM logs WHERE id NOT IN (SELECT id FROM logs ORDER BY id DESC LIMIT ?)`, maxDBLogs); err == nil {
			n, _ := res.RowsAffected()
			deleted += n
		}
	}
	return deleted, nil
}

// GetAppSettings 读取收集与存储设置；首次启动返回默认设置。
func (s *Store) GetAppSettings() (model.AppSettings, error) {
	def := model.DefaultAppSettings()
	var raw string
	err := s.db.QueryRow(`SELECT value_json FROM settings WHERE key = ?`, settingKeyApp).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return def, nil
	}
	if err != nil {
		return def, err
	}
	if err := json.Unmarshal([]byte(raw), &def); err != nil {
		return model.DefaultAppSettings(), err
	}
	if def.TCPHost == "" {
		def.TCPHost = model.DefaultListenHost
	}
	if def.UDPHost == "" {
		def.UDPHost = model.DefaultListenHost
	}
	if def.LogDir == "" {
		def.LogDir = model.DefaultLogDir
	}
	if def.MaxConcurrency <= 0 {
		def.MaxConcurrency = model.DefaultMaxConcurrency
	}
	if def.SSHTimeoutSeconds <= 0 {
		def.SSHTimeoutSeconds = model.DefaultSSHTimeoutSec
	}
	if def.MaxHistoryBatches <= 0 {
		def.MaxHistoryBatches = model.DefaultMaxHistoryBatches
	}
	if def.MaxTotalLogSizeGB <= 0 {
		def.MaxTotalLogSizeGB = model.DefaultMaxTotalLogSizeGB
	}
	if def.AutoRefreshMinutes <= 0 {
		def.AutoRefreshMinutes = model.DefaultAutoRefreshMinutes
	}
	return def, nil
}

// SaveAppSettings 持久化收集与存储设置。
func (s *Store) SaveAppSettings(cfg model.AppSettings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO settings(key, value_json, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
		settingKeyApp, string(b), model.NowLocalTime(),
	)
	return err
}

// GetAIConfigStored 读取数据库中的 AI 配置（含加密后的 API Key）。
func (s *Store) GetAIConfigStored() (model.AIConfigStored, error) {
	def := model.AIConfigStored{
		Enabled:        false,
		Model:          model.DefaultAIModel,
		APIURL:         model.DefaultAIURL,
		TimeoutSeconds: model.DefaultAITimeoutSec,
		MaxInputTokens: model.DefaultAIMaxInputTokens,
		Temperature:    model.DefaultAITemperature,
	}
	var raw string
	err := s.db.QueryRow(`SELECT value_json FROM settings WHERE key = ?`, settingKeyAI).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return def, nil
	}
	if err != nil {
		return def, err
	}
	stored := def
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return def, err
	}
	if stored.TimeoutSeconds <= 0 {
		stored.TimeoutSeconds = model.DefaultAITimeoutSec
	}
	if stored.MaxInputTokens <= 0 {
		stored.MaxInputTokens = model.DefaultAIMaxInputTokens
	}
	if stored.Temperature < 0 || stored.Temperature > 2 {
		stored.Temperature = model.DefaultAITemperature
	}
	return stored, nil
}

// SaveAIConfigStored 持久化加密后的 AI 配置。
func (s *Store) SaveAIConfigStored(cfg model.AIConfigStored) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO settings(key, value_json, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
		settingKeyAI, string(b), model.NowLocalTime(),
	)
	return err
}

// ListSSHTasks 返回全部远端主机 / SSH 采集任务（仅内部使用，包含密文凭据）。
func (s *Store) ListSSHTasks() ([]model.SSHTaskRecord, error) {
	rows, err := s.db.Query(`SELECT id, group_name, name, host, port, username, auth_type,
		password_enc, private_key_enc, key_file_path, passphrase_enc, jump_task_id, note, remote_path,
		interval_seconds, interval_minutes, recent_days, enabled, expected_fingerprint, host_key_trusted,
		last_run_at, last_status, last_error, created_at, updated_at
		FROM ssh_tasks ORDER BY group_name ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tasks []model.SSHTaskRecord
	for rows.Next() {
		var t model.SSHTaskRecord
		var enabledInt, trustedInt int
		if err := rows.Scan(
			&t.ID, &t.GroupName, &t.Name, &t.Host, &t.Port, &t.Username, &t.AuthType,
			&t.PasswordEnc, &t.PrivateKeyEnc, &t.KeyFilePath, &t.PassphraseEnc, &t.JumpTaskID, &t.Note, &t.RemotePath,
			&t.IntervalSeconds, &t.IntervalMinutes, &t.RecentDays, &enabledInt, &t.ExpectedFingerprint, &trustedInt,
			&t.LastRunAt, &t.LastStatus, &t.LastError, &t.CreatedAt, &t.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if t.GroupName == "" {
			t.GroupName = "默认分组"
		}
		if t.IntervalMinutes <= 0 {
			t.IntervalMinutes = model.DefaultSSHIntervalMinutes
		}
		t.Enabled = enabledInt == 1
		t.HostKeyTrusted = trustedInt == 1
		tasks = append(tasks, t)
	}
	return tasks, nil
}

// GetSSHTask 读取单个远端主机 / SSH 采集任务。
func (s *Store) GetSSHTask(id int64) (model.SSHTaskRecord, error) {
	var t model.SSHTaskRecord
	var enabledInt, trustedInt int
	err := s.db.QueryRow(`SELECT id, group_name, name, host, port, username, auth_type,
		password_enc, private_key_enc, key_file_path, passphrase_enc, jump_task_id, note, remote_path,
		interval_seconds, interval_minutes, recent_days, enabled, expected_fingerprint, host_key_trusted,
		last_run_at, last_status, last_error, created_at, updated_at
		FROM ssh_tasks WHERE id = ?`, id).Scan(
		&t.ID, &t.GroupName, &t.Name, &t.Host, &t.Port, &t.Username, &t.AuthType,
		&t.PasswordEnc, &t.PrivateKeyEnc, &t.KeyFilePath, &t.PassphraseEnc, &t.JumpTaskID, &t.Note, &t.RemotePath,
		&t.IntervalSeconds, &t.IntervalMinutes, &t.RecentDays, &enabledInt, &t.ExpectedFingerprint, &trustedInt,
		&t.LastRunAt, &t.LastStatus, &t.LastError, &t.CreatedAt, &t.UpdatedAt,
	)
	if err != nil {
		return t, err
	}
	if t.GroupName == "" {
		t.GroupName = "默认分组"
	}
	if t.IntervalMinutes <= 0 {
		t.IntervalMinutes = model.DefaultSSHIntervalMinutes
	}
	t.Enabled = enabledInt == 1
	t.HostKeyTrusted = trustedInt == 1
	return t, nil
}

// SaveSSHTask 新增或更新远端主机 / SSH 采集任务（凭据已由调用方加密）。
func (s *Store) SaveSSHTask(rec model.SSHTaskRecord) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := model.NowLocalTime()
	if strings.TrimSpace(rec.GroupName) == "" {
		rec.GroupName = "默认分组"
	}
	if rec.IntervalMinutes <= 0 {
		rec.IntervalMinutes = model.DefaultSSHIntervalMinutes
	}
	rec.IntervalSeconds = rec.IntervalMinutes * 60
	enabledInt := 0
	if rec.Enabled {
		enabledInt = 1
	}
	trustedInt := 0
	if rec.HostKeyTrusted {
		trustedInt = 1
	}

	if rec.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO ssh_tasks (
			group_name, name, host, port, username, auth_type,
			password_enc, private_key_enc, key_file_path, passphrase_enc, jump_task_id, note, remote_path,
			interval_seconds, interval_minutes, recent_days, enabled, expected_fingerprint, host_key_trusted,
			last_run_at, last_status, last_error, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '未执行', '', ?, ?)`,
			rec.GroupName, rec.Name, rec.Host, rec.Port, rec.Username, rec.AuthType,
			rec.PasswordEnc, rec.PrivateKeyEnc, rec.KeyFilePath, rec.PassphraseEnc, rec.JumpTaskID, rec.Note, rec.RemotePath,
			rec.IntervalSeconds, rec.IntervalMinutes, rec.RecentDays, enabledInt, rec.ExpectedFingerprint, trustedInt,
			now, now,
		)
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	}

	_, err := s.db.Exec(`UPDATE ssh_tasks SET
		group_name = ?, name = ?, host = ?, port = ?, username = ?, auth_type = ?,
		password_enc = ?, private_key_enc = ?, key_file_path = ?, passphrase_enc = ?, jump_task_id = ?, note = ?, remote_path = ?,
		interval_seconds = ?, interval_minutes = ?, recent_days = ?, enabled = ?, expected_fingerprint = ?, host_key_trusted = ?,
		updated_at = ?
		WHERE id = ?`,
		rec.GroupName, rec.Name, rec.Host, rec.Port, rec.Username, rec.AuthType,
		rec.PasswordEnc, rec.PrivateKeyEnc, rec.KeyFilePath, rec.PassphraseEnc, rec.JumpTaskID, rec.Note, rec.RemotePath,
		rec.IntervalSeconds, rec.IntervalMinutes, rec.RecentDays, enabledInt, rec.ExpectedFingerprint, trustedInt,
		now, rec.ID,
	)
	return rec.ID, err
}

// UpdateSSHTaskStatus 更新 SSH 任务最近一次采集结果。
func (s *Store) UpdateSSHTaskStatus(id int64, status string, lastErr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := model.NowLocalTime()
	_, _ = s.db.Exec(
		`UPDATE ssh_tasks SET last_run_at = ?, last_status = ?, last_error = ?, updated_at = ? WHERE id = ?`,
		now, status, lastErr, now, id,
	)
}

// DeleteSSHTask 删除 SSH 采集任务及其断点记录。
func (s *Store) DeleteSSHTask(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM ssh_tasks WHERE id = ?`, id)
	return err
}

// GetSSHCheckpoint 读取指定任务与远程文件标识对应的已读字节偏移量。
func (s *Store) GetSSHCheckpoint(taskID int64, remotePath string, fileIdentity string) (int64, error) {
	var offset int64
	err := s.db.QueryRow(
		`SELECT last_offset FROM ssh_checkpoints WHERE task_id = ? AND remote_path = ? AND file_identity = ?`,
		taskID, remotePath, fileIdentity,
	).Scan(&offset)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return offset, err
}

// SaveSSHCheckpoint 更新远程文件采集偏移量断点，防止重复写入日志。
func (s *Store) SaveSSHCheckpoint(taskID int64, remotePath string, fileIdentity string, offset int64, modTime int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		`INSERT INTO ssh_checkpoints (task_id, remote_path, file_identity, last_offset, last_mod_time, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(task_id, remote_path, file_identity) DO UPDATE SET
			last_offset = excluded.last_offset,
			last_mod_time = excluded.last_mod_time,
			updated_at = excluded.updated_at`,
		taskID, remotePath, fileIdentity, offset, modTime, model.NowLocalTime(),
	)
	return err
}

// RecordSSHBatch 记录每次 SSH 采集历史批次，并按最大保留历史批次数自动清理旧批次。
func (s *Store) RecordSSHBatch(taskID int64, startedAt string, status string, insertedCount int, errMsg string, maxHistoryBatches int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(
		`INSERT INTO ssh_batches (task_id, started_at, finished_at, status, inserted_count, error_msg) VALUES (?, ?, ?, ?, ?, ?)`,
		taskID, startedAt, model.NowLocalTime(), status, insertedCount, errMsg,
	)
	if maxHistoryBatches > 0 {
		_, _ = s.db.Exec(`DELETE FROM ssh_batches WHERE id NOT IN (SELECT id FROM ssh_batches ORDER BY id DESC LIMIT ?)`, maxHistoryBatches)
	}
}

// SaveRemoteCheck 保存一条远端 Linux rsyslog/journald 状态巡检记录。
func (s *Store) SaveRemoteCheck(rec model.RemoteCheckRecord) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.CheckedAt == "" {
		rec.CheckedAt = model.NowLocalTime()
	}
	reach, fwd := 0, 0
	if rec.Reachable {
		reach = 1
	}
	if rec.ForwardOK {
		fwd = 1
	}
	res, err := s.db.Exec(`INSERT INTO remote_checks (
		checked_at, task_id, host_name, host_ip, reachable, error,
		rsyslog_state, journald_state, remote_rules, forward_ok, var_log_size, recent_preview
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.CheckedAt, rec.TaskID, rec.HostName, rec.HostIP, reach, rec.Error,
		rec.RsyslogState, rec.JournaldState, rec.RemoteRules, fwd, rec.VarLogSize, rec.RecentPreview,
	)
	if err != nil {
		return 0, err
	}
	_, _ = s.db.Exec(`DELETE FROM remote_checks WHERE id NOT IN (SELECT id FROM remote_checks ORDER BY id DESC LIMIT 200)`)
	return res.LastInsertId()
}

// ListRemoteChecks 查询最近的远端 rsyslog 巡检记录。
func (s *Store) ListRemoteChecks(limit int) ([]model.RemoteCheckRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT id, checked_at, task_id, host_name, host_ip, reachable, error,
		rsyslog_state, journald_state, remote_rules, forward_ok, var_log_size, recent_preview
		FROM remote_checks ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []model.RemoteCheckRecord{}
	for rows.Next() {
		var r model.RemoteCheckRecord
		var reach, fwd int
		if err := rows.Scan(
			&r.ID, &r.CheckedAt, &r.TaskID, &r.HostName, &r.HostIP, &reach, &r.Error,
			&r.RsyslogState, &r.JournaldState, &r.RemoteRules, &fwd, &r.VarLogSize, &r.RecentPreview,
		); err == nil {
			r.Reachable = reach == 1
			r.ForwardOK = fwd == 1
			out = append(out, r)
		}
	}
	return out, nil
}

// SaveAIReport 保存一条 AI 日志分析历史报告（兼容离线专家引擎与 LLM 模式）。
func (s *Store) SaveAIReport(rec model.AIReportRecord) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	findingsJSON, _ := json.Marshal(rec.Findings)
	if len(rec.Findings) == 0 {
		findingsJSON = []byte("[]")
	}
	logIDsJSON, _ := json.Marshal(rec.LogIDs)
	if len(rec.LogIDs) == 0 {
		logIDsJSON = []byte("[]")
	}
	if rec.Mode == "" {
		rec.Mode = "llm"
	}
	if rec.RiskLevel == "" {
		rec.RiskLevel = "NORMAL"
	}
	res, err := s.db.Exec(
		`INSERT INTO ai_reports (
			report_name, host_ips, report_date, created_at, mode, model, question,
			risk_level, summary, findings_json, log_ids_json, analyzed_count, elapsed_ms, content
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ReportName, rec.HostIPs, rec.ReportDate, rec.CreatedAt, rec.Mode, rec.Model, rec.Question,
		rec.RiskLevel, rec.Summary, string(findingsJSON), string(logIDsJSON),
		rec.AnalyzedCount, rec.ElapsedMs, rec.Content,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// QueryAIReports 按报告日期范围、主机 IP 与风险等级分页查询 AI 历史分析报告。
func (s *Store) QueryAIReports(q model.AIReportQuery) (model.AIReportPageResult, error) {
	page := q.Page
	if page < 1 {
		page = 1
	}
	pageSize := q.PageSize
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 200 {
		pageSize = 200
	}

	var where []string
	var args []any

	if start := strings.TrimSpace(q.StartDate); start != "" {
		where = append(where, `report_date >= ?`)
		args = append(args, start)
	}
	if end := strings.TrimSpace(q.EndDate); end != "" {
		where = append(where, `report_date <= ?`)
		args = append(args, end)
	}
	if ip := strings.TrimSpace(q.HostIP); ip != "" {
		where = append(where, `(host_ips LIKE ? OR report_name LIKE ?)`)
		like := "%" + ip + "%"
		args = append(args, like, like)
	}
	if rk := strings.ToUpper(strings.TrimSpace(q.RiskLevel)); rk != "" {
		where = append(where, `UPPER(risk_level) = ?`)
		args = append(args, rk)
	}

	whereClause := ""
	if len(where) > 0 {
		whereClause = " WHERE " + strings.Join(where, " AND ")
	}

	var total int64
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM ai_reports`+whereClause, args...).Scan(&total); err != nil {
		return model.AIReportPageResult{}, err
	}

	listArgs := append([]any{}, args...)
	listArgs = append(listArgs, pageSize, (page-1)*pageSize)
	rows, err := s.db.Query(
		`SELECT id, report_name, host_ips, report_date, created_at, mode, model, question,
			risk_level, summary, findings_json, log_ids_json, analyzed_count, elapsed_ms, content
		 FROM ai_reports`+whereClause+` ORDER BY id DESC LIMIT ? OFFSET ?`,
		listArgs...,
	)
	if err != nil {
		return model.AIReportPageResult{}, err
	}
	defer rows.Close()

	items := make([]model.AIReportRecord, 0)
	for rows.Next() {
		var r model.AIReportRecord
		var findingsStr, idsStr string
		if err := rows.Scan(
			&r.ID, &r.ReportName, &r.HostIPs, &r.ReportDate, &r.CreatedAt,
			&r.Mode, &r.Model, &r.Question, &r.RiskLevel, &r.Summary,
			&findingsStr, &idsStr, &r.AnalyzedCount, &r.ElapsedMs, &r.Content,
		); err != nil {
			return model.AIReportPageResult{}, err
		}
		_ = json.Unmarshal([]byte(findingsStr), &r.Findings)
		_ = json.Unmarshal([]byte(idsStr), &r.LogIDs)
		if r.Findings == nil {
			r.Findings = []model.LogFinding{}
		}
		if r.LogIDs == nil {
			r.LogIDs = []int64{}
		}
		items = append(items, r)
	}

	totalPages := int((total + int64(pageSize) - 1) / int64(pageSize))
	if totalPages < 1 {
		totalPages = 1
	}
	return model.AIReportPageResult{
		Items:      items,
		Total:      total,
		Page:       page,
		PageSize:   pageSize,
		TotalPages: totalPages,
	}, nil
}

// GetAIReportByID 读取单条 AI 历史分析报告。
func (s *Store) GetAIReportByID(id int64) (model.AIReportRecord, error) {
	var r model.AIReportRecord
	var findingsStr, idsStr string
	err := s.db.QueryRow(
		`SELECT id, report_name, host_ips, report_date, created_at, mode, model, question,
			risk_level, summary, findings_json, log_ids_json, analyzed_count, elapsed_ms, content
		 FROM ai_reports WHERE id = ?`, id,
	).Scan(
		&r.ID, &r.ReportName, &r.HostIPs, &r.ReportDate, &r.CreatedAt,
		&r.Mode, &r.Model, &r.Question, &r.RiskLevel, &r.Summary,
		&findingsStr, &idsStr, &r.AnalyzedCount, &r.ElapsedMs, &r.Content,
	)
	if err == nil {
		_ = json.Unmarshal([]byte(findingsStr), &r.Findings)
		_ = json.Unmarshal([]byte(idsStr), &r.LogIDs)
		if r.Findings == nil {
			r.Findings = []model.LogFinding{}
		}
		if r.LogIDs == nil {
			r.LogIDs = []int64{}
		}
	}
	return r, err
}

// DeleteAIReport 删除指定的 AI 历史分析报告。
func (s *Store) DeleteAIReport(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM ai_reports WHERE id = ?`, id)
	return err
}

// ListAIReportHostIPs 返回历史报告中出现过的去重主机 IP 列表，供筛选下拉建议。
func (s *Store) ListAIReportHostIPs() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT host_ips FROM ai_reports WHERE host_ips != '' ORDER BY id DESC LIMIT 500`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	seen := make(map[string]struct{})
	out := make([]string, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		for _, part := range strings.Split(raw, ",") {
			ip := strings.TrimSpace(part)
			if ip == "" {
				continue
			}
			if _, ok := seen[ip]; !ok {
				seen[ip] = struct{}{}
				out = append(out, ip)
			}
		}
	}
	return out, nil
}

// BackupTo 使用 SQLite 原生 VACUUM INTO 将当前数据库一致、完整地热备份到目标路径。
func (s *Store) BackupTo(destPath string) error {
	dest := filepath.Clean(strings.TrimSpace(destPath))
	if dest == "" || dest == "." {
		return errors.New("备份文件路径不能为空")
	}
	if strings.EqualFold(dest, filepath.Clean(s.dbPath)) {
		return errors.New("备份路径不能与当前运行中的数据库文件相同")
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return fmt.Errorf("创建备份目录失败: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := os.Stat(dest); err == nil {
		if err := os.Remove(dest); err != nil {
			return fmt.Errorf("覆盖已有备份文件失败: %w", err)
		}
	}

	if _, err := s.db.Exec(`VACUUM INTO ?`, dest); err != nil {
		return fmt.Errorf("执行 SQLite 热备份失败: %w", err)
	}
	_ = security.RestrictFilePermissions(dest)
	return nil
}

// ---------------------- 系统通知中心持久化 ----------------------

func normalizeNotificationLevel(lvl string) string {
	switch strings.ToLower(strings.TrimSpace(lvl)) {
	case "success", "ok":
		return "success"
	case "warn", "warning":
		return "warn"
	case "error", "err", "crit", "danger":
		return "error"
	default:
		return "info"
	}
}

func newNotificationID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("ntf_%d_%s", time.Now().UnixNano(), hex.EncodeToString(b[:]))
}

// AddNotification 写入一条持久化通知记录（用于右侧悬浮通知及通知中心历史留存）。
func (s *Store) AddNotification(n model.NotificationRecord) (model.NotificationRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if strings.TrimSpace(n.ID) == "" {
		n.ID = newNotificationID()
	}
	n.Level = normalizeNotificationLevel(n.Level)
	n.Title = strings.TrimSpace(n.Title)
	n.Message = strings.TrimSpace(n.Message)
	n.Source = strings.TrimSpace(n.Source)
	if n.Title == "" {
		switch n.Level {
		case "success":
			n.Title = "操作成功"
		case "warn":
			n.Title = "告警提示"
		case "error":
			n.Title = "操作失败"
		default:
			n.Title = "系统通知"
		}
	}
	if n.Source == "" {
		n.Source = "系统"
	}
	if n.CreatedAt == "" {
		n.CreatedAt = model.NowLocalTime()
	}
	ackInt := 0
	if n.Acknowledged {
		ackInt = 1
		if n.AckAt == "" {
			n.AckAt = n.CreatedAt
		}
	}

	_, err := s.db.Exec(
		`INSERT INTO notifications (id, title, message, level, source, acknowledged, created_at, ack_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		n.ID, n.Title, n.Message, n.Level, n.Source, ackInt, n.CreatedAt, n.AckAt,
	)
	return n, err
}

// ListNotifications 按时间倒序返回历史通知记录；limit <= 0 时返回全部记录。
func (s *Store) ListNotifications(limit int) ([]model.NotificationRecord, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if limit > 0 {
		rows, err = s.db.Query(
			`SELECT id, title, message, level, source, acknowledged, created_at, ack_at
			 FROM notifications ORDER BY created_at DESC, rowid DESC LIMIT ?`,
			limit,
		)
	} else {
		rows, err = s.db.Query(
			`SELECT id, title, message, level, source, acknowledged, created_at, ack_at
			 FROM notifications ORDER BY created_at DESC, rowid DESC`,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.NotificationRecord, 0)
	for rows.Next() {
		var r model.NotificationRecord
		var ackInt int
		if err := rows.Scan(&r.ID, &r.Title, &r.Message, &r.Level, &r.Source, &ackInt, &r.CreatedAt, &r.AckAt); err == nil {
			r.Acknowledged = ackInt != 0
			out = append(out, r)
		}
	}
	return out, nil
}

// CountUnreadNotifications 返回未手动确认的通知数量。
func (s *Store) CountUnreadNotifications() int {
	var cnt int
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM notifications WHERE acknowledged = 0`).Scan(&cnt)
	return cnt
}

// AckNotification 标记单条或全部通知为已确认。
func (s *Store) AckNotification(id string, ackAll bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := model.NowLocalTime()
	trimmed := strings.TrimSpace(id)
	if ackAll || trimmed == "" || strings.EqualFold(trimmed, "all") {
		_, err := s.db.Exec(`UPDATE notifications SET acknowledged = 1, ack_at = ? WHERE acknowledged = 0`, now)
		return err
	}
	_, err := s.db.Exec(`UPDATE notifications SET acknowledged = 1, ack_at = ? WHERE id = ?`, now, trimmed)
	return err
}

// DeleteNotification 删除单条或清空全部历史通知记录。
func (s *Store) DeleteNotification(id string, clearAll bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if clearAll {
		_, err := s.db.Exec(`DELETE FROM notifications`)
		return err
	}
	_, err := s.db.Exec(`DELETE FROM notifications WHERE id = ?`, strings.TrimSpace(id))
	return err
}
