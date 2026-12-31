package model

import "time"

const (
	AppChineseName            = "数普智能日志服务"
	AppEnglishName            = "SUPOOL_Rsyslogs"
	AppVersion                = "2.0.0"
	DefaultListenHost         = "0.0.0.0"
	DefaultTCPPort            = 514
	DefaultUDPPort            = 514
	DefaultAIModel            = "qwen2.5:7b"
	DefaultAIURL              = "http://127.0.0.1:11434/v1/chat/completions"
	DefaultAITimeoutSec       = 120
	MaxAITimeoutSec           = 600
	DefaultAIMaxInputTokens   = 6000
	MinAIMaxInputTokens       = 1000
	MaxAIMaxInputTokens       = 128000
	DefaultAITemperature      = 0.2
	DefaultSSHRemoteDir       = "/var/log"
	DefaultSSHIntervalMinutes = 60
	DefaultAutoRefreshMinutes = 10
	DefaultMaxConcurrency     = 12
	DefaultSSHTimeoutSec      = 15
	DefaultMaxHistoryBatches  = 50
	DefaultLogDir             = "logs"
	DefaultRetentionDays      = 30
	DefaultMaxFileSizeMB      = 100
	DefaultMaxTotalLogSizeGB  = 10
	DefaultMaxDBLogs          = 200000
	DefaultPageSize           = 50
	MaxAllowedPageSize        = 500
	MaxLogPacketSizeBytes     = 64 * 1024 // 64KB
	NotifyAutoCloseSeconds    = 60        // 后台固化通知自动消失时长（60 秒），用户也可手动点击确认立即消失
)

// LogEntry 表示一条持久化在本地日志库中的统一日志记录，融合 RFC3164/RFC5424/ISO/JSON 与标准分级字段。
type LogEntry struct {
	ID             int64  `json:"id"`
	ReceivedAt     string `json:"receivedAt"`
	LogTime        string `json:"logTime"`
	SourceIP       string `json:"sourceIp"`
	SourcePort     int    `json:"sourcePort"`
	Protocol       string `json:"protocol"` // TCP, UDP, SSH, SSH-PULL, TEST
	Host           string `json:"host"`
	LogSource      string `json:"logSource"` // 应用名或日志文件路径
	PID            string `json:"pid"`
	Facility       int    `json:"facility"`
	FacName        string `json:"facName"`
	Severity       int    `json:"severity"` // 0..7 (RFC5424)
	SevName        string `json:"sevName"`  // EMERG, ALERT, CRIT, ERR, WARN, NOTICE, INFO, DEBUG
	Level          string `json:"level"`    // FATAL, ERROR, WARN, INFO, DEBUG, UNKNOWN
	Message        string `json:"message"`
	RawContent     string `json:"rawContent"`
	StructuredJSON string `json:"structuredJson"`
	Fingerprint    string `json:"fingerprint,omitempty"`
}

// LogQuery 定义日志查询与分页筛选条件。
type LogQuery struct {
	StartTime string `json:"startTime"`
	EndTime   string `json:"endTime"`
	Host      string `json:"host"`
	SourceIP  string `json:"sourceIp"`
	LogSource string `json:"logSource"`
	Protocol  string `json:"protocol"`
	Level     string `json:"level"`    // FATAL, ERROR, WARN, INFO, DEBUG, UNKNOWN 或 ERR_PLUS
	Severity  int    `json:"severity"` // -1 表示不限；0..7 表示精确匹配
	MaxSev    int    `json:"maxSev"`   // >=0 时过滤 severity <= maxSev
	Keyword   string `json:"keyword"`
	Page      int    `json:"page"`
	PageSize  int    `json:"pageSize"`
}

// LogPageResult 表示分页查询结果。
type LogPageResult struct {
	Items      []LogEntry `json:"items"`
	Total      int64      `json:"total"`
	Page       int        `json:"page"`
	PageSize   int        `json:"pageSize"`
	TotalPages int        `json:"totalPages"`
}

// LogFilterOptions 提供前端筛选下拉框的可选主机、来源 IP、日志来源、协议与级别列表。
type LogFilterOptions struct {
	Hosts      []string `json:"hosts"`
	SourceIPs  []string `json:"sourceIps"`
	LogSources []string `json:"logSources"`
	Protocols  []string `json:"protocols"`
	Levels     []string `json:"levels"`
}

// HostLogCount 统计单个主机的日志数量。
type HostLogCount struct {
	Host  string `json:"host"`
	Count int64  `json:"count"`
}

// LogStats 汇总服务概览页所需的日志统计指标。
type LogStats struct {
	Total       int64            `json:"total"`
	TodayCount  int64            `json:"todayCount"`
	ErrorCount  int64            `json:"errorCount"` // severity <= 3 或 level IN (FATAL, ERROR)
	WarnCount   int64            `json:"warnCount"`  // severity == 4 或 level == WARN
	SourceHosts int64            `json:"sourceHosts"`
	BySeverity  map[string]int64 `json:"bySeverity"`
	ByLevel     map[string]int64 `json:"byLevel"`
	TopHosts    []HostLogCount   `json:"topHosts"`
}

// ArchiveFileInfo 描述本地归档的 .log 文件条目。
type ArchiveFileInfo struct {
	RelPath  string `json:"relPath"`
	SourceIP string `json:"sourceIp"`
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	ModTime  string `json:"modTime"`
}

// AppSettings 包含本地 514 服务、访问控制、存储归档策略、运行参数与系统托盘/自启动设置。
type AppSettings struct {
	// TCP 监听配置
	TCPEnabled bool   `json:"tcpEnabled"`
	TCPHost    string `json:"tcpHost"`
	TCPPort    int    `json:"tcpPort"`

	// UDP 监听配置
	UDPEnabled bool   `json:"udpEnabled"`
	UDPHost    string `json:"udpHost"`
	UDPPort    int    `json:"udpPort"`

	// 软件启动时是否自动启动本地 514 Rsyslog 监听服务
	AutoStartService bool `json:"autoStartService"`

	// 客户端访问控制（支持精确 IP 与 CIDR；留空默认允许全部 IPv4 客户端）
	AllowedClients []string `json:"allowedClients"`
	EnableIPv6     bool     `json:"enableIpv6"`

	// 存储与文件归档策略
	ArchiveToFile     bool   `json:"archiveToFile"`
	LogDir            string `json:"logDir"`
	RetentionDays     int    `json:"retentionDays"`
	MaxFileSizeMB     int    `json:"maxFileSizeMb"`
	MaxTotalLogSizeGB int    `json:"maxTotalLogSizeGb"`
	MaxDBLogs         int    `json:"maxDbLogs"`

	// 运行参数
	MaxConcurrency     int `json:"maxConcurrency"`
	SSHTimeoutSeconds  int `json:"sshTimeoutSeconds"`
	MaxHistoryBatches  int `json:"maxHistoryBatches"`
	AutoRefreshMinutes int `json:"autoRefreshMinutes"`

	// 托盘与 Windows 开机自启动
	MinimizeToTray     bool `json:"minimizeToTray"`
	AutoStart          bool `json:"autoStart"`
	AutoStartMinimized bool `json:"autoStartMinimized"`
}

// DefaultAppSettings 返回合理的默认收集、存储与运行参数配置。
func DefaultAppSettings() AppSettings {
	return AppSettings{
		TCPEnabled:         true,
		TCPHost:            DefaultListenHost,
		TCPPort:            DefaultTCPPort,
		UDPEnabled:         true,
		UDPHost:            DefaultListenHost,
		UDPPort:            DefaultUDPPort,
		AutoStartService:   true,
		AllowedClients:     []string{},
		EnableIPv6:         false,
		ArchiveToFile:      true,
		LogDir:             DefaultLogDir,
		RetentionDays:      DefaultRetentionDays,
		MaxFileSizeMB:      DefaultMaxFileSizeMB,
		MaxTotalLogSizeGB:  DefaultMaxTotalLogSizeGB,
		MaxDBLogs:          DefaultMaxDBLogs,
		MaxConcurrency:     DefaultMaxConcurrency,
		SSHTimeoutSeconds:  DefaultSSHTimeoutSec,
		MaxHistoryBatches:  DefaultMaxHistoryBatches,
		AutoRefreshMinutes: DefaultAutoRefreshMinutes,
		MinimizeToTray:     true,
		AutoStart:          false,
		AutoStartMinimized: false,
	}
}

// AIConfigStored 持久化到数据库中的 AI 配置（APIKeyEnc 为 AES-256-GCM 密文）。
type AIConfigStored struct {
	Enabled        bool    `json:"enabled"`
	Model          string  `json:"model"`
	APIURL         string  `json:"apiUrl"`
	APIKeyEnc      string  `json:"apiKeyEnc"`
	APIKeyMasked   string  `json:"apiKeyMasked"`
	TimeoutSeconds int     `json:"timeoutSeconds"`
	MaxInputTokens int     `json:"maxInputTokens"`
	Temperature    float64 `json:"temperature"`
	ExtraPrompt    string  `json:"extraPrompt"`
}

// AIConfigView 返回给前端展示的安全视图，绝不包含解密后的 API Key。
type AIConfigView struct {
	Enabled        bool    `json:"enabled"`
	Model          string  `json:"model"`
	APIURL         string  `json:"apiUrl"`
	HasAPIKey      bool    `json:"hasApiKey"`
	APIKeyMasked   string  `json:"apiKeyMasked"`
	TimeoutSeconds int     `json:"timeoutSeconds"`
	MaxInputTokens int     `json:"maxInputTokens"`
	Temperature    float64 `json:"temperature"`
	ExtraPrompt    string  `json:"extraPrompt"`
}

// AIConfigInput 前端提交保存的 AI 配置。
type AIConfigInput struct {
	Enabled        bool    `json:"enabled"`
	Model          string  `json:"model"`
	APIURL         string  `json:"apiUrl"`
	APIKey         string  `json:"apiKey"`
	ClearAPIKey    bool    `json:"clearApiKey"`
	TimeoutSeconds int     `json:"timeoutSeconds"`
	MaxInputTokens int     `json:"maxInputTokens"`
	Temperature    float64 `json:"temperature"`
	ExtraPrompt    string  `json:"extraPrompt"`
}

// LogFinding 表示离线专家引擎或结构化研判识别出的异常项。
type LogFinding struct {
	Category     string `json:"category"`
	Severity     string `json:"severity"` // CRIT | WARN | INFO
	Priority     string `json:"priority,omitempty"`
	Host         string `json:"host,omitempty"`
	Count        int    `json:"count"`
	Title        string `json:"title"`
	Detail       string `json:"detail"`
	RootCause    string `json:"rootCause"`
	Suggestion   string `json:"suggestion"`
	Command      string `json:"command"`
	RollbackHint string `json:"rollbackHint,omitempty"`
}

// NotificationRecord 表示一条持久化在 SQLite 中的系统通知历史记录。
type NotificationRecord struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Message      string `json:"message"`
	Level        string `json:"level"`        // info | success | warn | error
	Source       string `json:"source"`       // 来源模块，如 514 服务 / 日志中心 / AI 分析 / 报告导出 / 远端运维 / SSH 采集 / 系统设置
	Acknowledged bool   `json:"acknowledged"` // 是否已手动点击确认
	CreatedAt    string `json:"created_at"`
	AckAt        string `json:"ack_at,omitempty"`
}

// AIAnalysisRequest 表示一次 AI 所选日志分析请求。
type AIAnalysisRequest struct {
	LogIDs   []int64 `json:"logIds"`
	Question string  `json:"question"`
	Mode     string  `json:"mode"` // auto | llm | offline
}

// AIReportRecord 持久化在本地数据库中的 AI 分析历史报告（融合 IP+日期时间命名、风险评级与结构化异常卡片）。
type AIReportRecord struct {
	ID            int64        `json:"id"`
	ReportName    string       `json:"reportName"`
	HostIPs       string       `json:"hostIps"`
	ReportDate    string       `json:"reportDate"`
	CreatedAt     string       `json:"createdAt"`
	Mode          string       `json:"mode"` // llm | offline
	Model         string       `json:"model"`
	Question      string       `json:"question"`
	RiskLevel     string       `json:"riskLevel"` // HIGH | MEDIUM | LOW | NORMAL
	Summary       string       `json:"summary"`
	Findings      []LogFinding `json:"findings"`
	LogIDs        []int64      `json:"logIds"`
	AnalyzedCount int          `json:"analyzedCount"`
	ElapsedMs     int64        `json:"elapsedMs"`
	Content       string       `json:"content"`
}

// AIReportQuery 定义 AI 历史报告的日期范围与主机 IP 筛选条件。
type AIReportQuery struct {
	StartDate string `json:"startDate"`
	EndDate   string `json:"endDate"`
	HostIP    string `json:"hostIp"`
	RiskLevel string `json:"riskLevel"`
	Page      int    `json:"page"`
	PageSize  int    `json:"pageSize"`
}

// AIReportPageResult 表示 AI 历史报告的分页查询结果。
type AIReportPageResult struct {
	Items      []AIReportRecord `json:"items"`
	Total      int64            `json:"total"`
	Page       int              `json:"page"`
	PageSize   int              `json:"pageSize"`
	TotalPages int              `json:"totalPages"`
}

// SSHTaskRecord 数据库中存储的远端主机与 SSH 主动采集任务（所有凭据均为密文）。
type SSHTaskRecord struct {
	ID                  int64
	GroupName           string
	Name                string
	Host                string
	Port                int
	Username            string
	AuthType            string // "password" | "private_key" | "key_file"
	PasswordEnc         string
	PrivateKeyEnc       string
	KeyFilePath         string
	PassphraseEnc       string
	JumpTaskID          int64
	Note                string
	RemotePath          string // 远程日志目录（默认 /var/log），支持多目录换行分隔
	IntervalMinutes     int    // 自动采集周期（分钟，默认 60 分钟；主机数超过周期时自动扩大）
	IntervalSeconds     int
	RecentDays          int
	Enabled             bool // 默认 false（仅手动采集）；开启后加入自动分台错峰采集队列
	ExpectedFingerprint string
	HostKeyTrusted      bool
	LastRunAt           string
	LastStatus          string
	LastError           string
	CreatedAt           string
	UpdatedAt           string
}

// SSHTaskView 返回给前端的远端主机/SSH 采集任务安全视图，不暴露任何敏感凭据。
type SSHTaskView struct {
	ID                  int64  `json:"id"`
	GroupName           string `json:"groupName"`
	Name                string `json:"name"`
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Username            string `json:"username"`
	AuthType            string `json:"authType"`
	HasPassword         bool   `json:"hasPassword"`
	HasPrivateKey       bool   `json:"hasPrivateKey"`
	KeyFilePath         string `json:"keyFilePath"`
	HasPassphrase       bool   `json:"hasPassphrase"`
	JumpTaskID          int64  `json:"jumpTaskId"`
	Note                string `json:"note"`
	RemotePath          string `json:"remotePath"`
	IntervalMinutes     int    `json:"intervalMinutes"`
	RecentDays          int    `json:"recentDays"`
	Enabled             bool   `json:"enabled"`
	ExpectedFingerprint string `json:"expectedFingerprint"`
	HostKeyTrusted      bool   `json:"hostKeyTrusted"`
	LastRunAt           string `json:"lastRunAt"`
	LastStatus          string `json:"lastStatus"`
	LastError           string `json:"lastError"`
}

// SSHTaskInput 前端新增或更新远端主机/SSH 任务时的输入。
type SSHTaskInput struct {
	ID                  int64  `json:"id"`
	GroupName           string `json:"groupName"`
	Name                string `json:"name"`
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Username            string `json:"username"`
	AuthType            string `json:"authType"`
	Password            string `json:"password"`
	PrivateKey          string `json:"privateKey"`
	KeyFilePath         string `json:"keyFilePath"`
	Passphrase          string `json:"passphrase"`
	JumpTaskID          int64  `json:"jumpTaskId"`
	Note                string `json:"note"`
	RemotePath          string `json:"remotePath"`
	IntervalMinutes     int    `json:"intervalMinutes"`
	RecentDays          int    `json:"recentDays"`
	Enabled             bool   `json:"enabled"`
	ExpectedFingerprint string `json:"expectedFingerprint"`
	HostKeyTrusted      bool   `json:"hostKeyTrusted"`
}

// SSHHostKeyProbeResult 首次连接探测远程主机公钥指纹的结果。
type SSHHostKeyProbeResult struct {
	Host              string `json:"host"`
	Port              int    `json:"port"`
	KeyType           string `json:"keyType"`
	FingerprintSHA256 string `json:"fingerprintSha256"`
}

// RemoteCheckRecord 记录远端 Linux 主机 rsyslog / journald 状态与转发合规巡检结果。
type RemoteCheckRecord struct {
	ID            int64  `json:"id"`
	CheckedAt     string `json:"checkedAt"`
	TaskID        int64  `json:"taskId"`
	HostName      string `json:"hostName"`
	HostIP        string `json:"hostIp"`
	Reachable     bool   `json:"reachable"`
	Error         string `json:"error"`
	RsyslogState  string `json:"rsyslogState"`
	JournaldState string `json:"journaldState"`
	RemoteRules   string `json:"remoteRules"`
	ForwardOK     bool   `json:"forwardOk"`
	VarLogSize    string `json:"varLogSize"`
	RecentPreview string `json:"recentPreview"`
}

// ServiceStatus 汇总当前日志服务的运行状态与环境信息。
type ServiceStatus struct {
	Running                 bool   `json:"running"`
	TCPRunning              bool   `json:"tcpRunning"`
	TCPAddress              string `json:"tcpAddress"`
	TCPError                string `json:"tcpError"`
	UDPRunning              bool   `json:"udpRunning"`
	UDPAddress              string `json:"udpAddress"`
	UDPError                string `json:"udpError"`
	StartedAt               string `json:"startedAt"`
	ReceivedCount           int64  `json:"receivedCount"`
	AllowAllClientsWarning  bool   `json:"allowAllClientsWarning"`
	EnableIPv6              bool   `json:"enableIpv6"`
	AutoStartEnabled        bool   `json:"autoStartEnabled"`
	ArchiveToFile           bool   `json:"archiveToFile"`
	TotalLogs               int64  `json:"totalLogs"`
	ActiveSSHTasks          int    `json:"activeSshTasks"`
	EffectiveSSHIntervalMin int    `json:"effectiveSshIntervalMin"`
	DataDir                 string `json:"dataDir"`
	DBPath                  string `json:"dbPath"`
	LogDir                  string `json:"logDir"`
	KeyProtectionMode       string `json:"keyProtectionMode"`
	WebView2Status          string `json:"webview2Status"`
	HeadlessMode            bool   `json:"headlessMode"`
	ServerTime              string `json:"serverTime"`
}

// NowRFC3339 返回统一格式的本地时间字符串（YYYY-MM-DD HH:MM:SS，兼容字符串范围比较）。
func NowLocalTime() string {
	return time.Now().Format("2006-01-02 15:04:05")
}

// NowRFC3339 返回 RFC3339 本地时间字符串。
func NowRFC3339() string {
	return time.Now().Format(time.RFC3339)
}
