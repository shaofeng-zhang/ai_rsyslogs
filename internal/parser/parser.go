package parser

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ParsedLog 表示对原始日志内容进行结构化解析后的结果，同时保留 RFC Syslog 数值分级与归一化 Level。
type ParsedLog struct {
	LogTime        string
	Host           string
	LogSource      string
	PID            string
	Facility       int
	FacName        string
	Severity       int
	SevName        string
	Level          string
	Message        string
	StructuredJSON string
}

var severityNames = []string{
	"EMERG", "ALERT", "CRIT", "ERR", "WARN", "NOTICE", "INFO", "DEBUG",
}

var facilityNames = []string{
	"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
	"uucp", "cron", "authpriv", "ftp", "ntp", "security", "console", "solaris-cron",
	"local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
}

// SeverityLabel 返回 RFC5424 数值严重级别对应的标准标签。
func SeverityLabel(sev int) string {
	if sev >= 0 && sev < len(severityNames) {
		return severityNames[sev]
	}
	return "INFO"
}

// FacilityLabel 返回 RFC5424 数值设备类型对应的标准名称。
func FacilityLabel(fac int) string {
	if fac >= 0 && fac < len(facilityNames) {
		return facilityNames[fac]
	}
	return fmt.Sprintf("fac%d", fac)
}

var (
	// 带 <PRI> 前缀的通用提取
	priOnlyRe = regexp.MustCompile(`^<(\d{1,3})>(.*)$`)
	// RFC5424: VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
	rfc5424BodyRe = regexp.MustCompile(`^(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+|\[.*?\])\s*(.*)$`)
	// 现代 ISO 时间戳 rsyslog 格式: 2026-12-28T03:15:02+08:00 HOST TAG[PID]: MSG
	iso3164BodyRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$`)
	// 传统 RFC3164 格式: Mon DD HH:MM:SS HOST TAG[PID]: MSG
	rfc3164BodyRe = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$`)
	// 通用文本日志级别匹配
	levelTokenRe = regexp.MustCompile(`(?i)(?:^|[\s\[\(\{=:"'])(FATAL|CRITICAL|CRIT|EMERG|ALERT|ERROR|ERR|WARN|WARNING|INFO|NOTICE|DEBUG|TRACE)(?:$|[\s\]\)\}=:"',;])`)
)

// Parse 对任意原始日志行进行尽力解析，兼容 JSON、RFC5424、现代 ISO rsyslog、RFC3164 与纯文本；绝不丢弃日志。
func Parse(raw string, defaultHost string, defaultSource string) ParsedLog {
	cleaned := strings.TrimRight(raw, "\r\n\x00")
	res := ParsedLog{
		Host:      defaultHost,
		LogSource: defaultSource,
		Facility:  1,
		FacName:   "user",
		Severity:  6,
		SevName:   "INFO",
		Level:     "UNKNOWN",
		Message:   cleaned,
	}

	fields := make(map[string]any)
	trimmed := strings.TrimSpace(cleaned)

	// 1. 尝试直接解析 JSON 日志
	if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
			fields["format"] = "json"
			for k, v := range obj {
				fields[k] = v
			}
			if ts := firstStringField(obj, "timestamp", "time", "ts", "@timestamp"); ts != "" {
				res.LogTime = ts
			}
			if lv := firstStringField(obj, "level", "severity", "lvl", "log.level"); lv != "" {
				res.Level = NormalizeLevel(lv)
				res.Severity = LevelToSeverity(res.Level)
				res.SevName = SeverityLabel(res.Severity)
			}
			if h := firstStringField(obj, "host", "hostname", "server"); h != "" {
				res.Host = h
			}
			if src := firstStringField(obj, "source", "service", "app", "logger", "component", "program"); src != "" {
				res.LogSource = src
			}
			if msg := firstStringField(obj, "message", "msg", "error"); msg != "" {
				res.Message = msg
			}
			res.StructuredJSON = marshalFields(fields)
			return res
		}
	}

	// 2. 提取可选的 <PRI> 前缀
	body := trimmed
	hasPRI := false
	if m := priOnlyRe.FindStringSubmatch(body); len(m) == 3 {
		if pri, err := strconv.Atoi(m[1]); err == nil && pri >= 0 && pri <= 191 {
			hasPRI = true
			res.Facility = pri / 8
			res.Severity = pri % 8
			res.FacName = FacilityLabel(res.Facility)
			res.SevName = SeverityLabel(res.Severity)
			res.Level = SyslogSeverityToLevel(res.Severity)
			fields["priority"] = pri
			fields["facility"] = res.Facility
			fields["severity"] = res.Severity
		}
		body = strings.TrimSpace(m[2])
	}

	// 3. 尝试解析 RFC5424 Syslog
	if m := rfc5424BodyRe.FindStringSubmatch(body); len(m) == 9 {
		fields["format"] = "rfc5424"
		fields["version"] = m[1]
		if m[2] != "-" {
			res.LogTime = m[2]
			fields["timestamp"] = m[2]
		}
		if m[3] != "-" {
			res.Host = m[3]
		}
		if m[4] != "-" {
			res.LogSource = m[4]
		}
		if m[5] != "-" {
			res.PID = m[5]
			fields["procid"] = m[5]
		}
		if m[6] != "-" {
			fields["msgid"] = m[6]
		}
		if m[7] != "-" {
			fields["structured_data"] = m[7]
		}
		res.Message = strings.TrimSpace(m[8])
		if !hasPRI {
			inferLevelAndSeverity(&res)
		}
		res.StructuredJSON = marshalFields(fields)
		return res
	}

	// 4. 尝试解析现代 ISO 时间戳 rsyslog 格式
	if m := iso3164BodyRe.FindStringSubmatch(body); len(m) == 6 {
		fields["format"] = "rfc3164-iso"
		res.LogTime = m[1]
		fields["timestamp"] = m[1]
		if m[2] != "" {
			res.Host = m[2]
		}
		if m[3] != "" {
			res.LogSource = m[3]
		}
		if m[4] != "" {
			res.PID = m[4]
			fields["pid"] = m[4]
		}
		res.Message = strings.TrimSpace(m[5])
		if !hasPRI {
			inferLevelAndSeverity(&res)
		}
		res.StructuredJSON = marshalFields(fields)
		return res
	}

	// 5. 尝试解析传统 RFC3164 Syslog
	if m := rfc3164BodyRe.FindStringSubmatch(body); len(m) == 6 {
		fields["format"] = "rfc3164"
		res.LogTime = m[1]
		fields["timestamp"] = m[1]
		if m[2] != "" {
			res.Host = m[2]
		}
		if m[3] != "" {
			res.LogSource = m[3]
		}
		if m[4] != "" {
			res.PID = m[4]
			fields["pid"] = m[4]
		}
		res.Message = strings.TrimSpace(m[5])
		if !hasPRI {
			inferLevelAndSeverity(&res)
		}
		res.StructuredJSON = marshalFields(fields)
		return res
	}

	// 6. 仅带 <PRI> 或普通纯文本日志
	if hasPRI {
		fields["format"] = "syslog-pri"
	} else {
		fields["format"] = "plain"
	}
	res.Message = body
	if !hasPRI {
		inferLevelAndSeverity(&res)
	}
	extractKeyValues(body, fields)
	res.StructuredJSON = marshalFields(fields)
	return res
}

func inferLevelAndSeverity(res *ParsedLog) {
	if detected := detectLevelFromText(res.Message); detected != "UNKNOWN" {
		res.Level = detected
		res.Severity = LevelToSeverity(detected)
		res.SevName = SeverityLabel(res.Severity)
		return
	}
	low := strings.ToLower(res.Message)
	switch {
	case strings.Contains(low, "kernel panic") || strings.Contains(low, "emerg"):
		res.Severity = 0
		res.SevName = "EMERG"
		res.Level = "FATAL"
	case strings.Contains(low, "oom-killer") || strings.Contains(low, "out of memory") || strings.Contains(low, "segfault"):
		res.Severity = 2
		res.SevName = "CRIT"
		res.Level = "ERROR"
	case strings.Contains(low, "failed password") || strings.Contains(low, "i/o error") || strings.Contains(low, "no space left on device"):
		res.Severity = 3
		res.SevName = "ERR"
		res.Level = "ERROR"
	case strings.Contains(low, "invalid user") || strings.Contains(low, "permission denied") || strings.Contains(low, "connection refused") || strings.Contains(low, "timed out"):
		res.Severity = 4
		res.SevName = "WARN"
		res.Level = "WARN"
	}
}

// NormalizeLevel 将不同系统的日志级别名称归一化。
func NormalizeLevel(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "FATAL", "EMERG", "EMERGENCY", "PANIC":
		return "FATAL"
	case "ERROR", "ERR", "CRIT", "CRITICAL", "ALERT", "SEVERE":
		return "ERROR"
	case "WARN", "WARNING":
		return "WARN"
	case "INFO", "INFORMATION", "NOTICE":
		return "INFO"
	case "DEBUG", "TRACE", "FINE":
		return "DEBUG"
	default:
		return "UNKNOWN"
	}
}

// SyslogSeverityToLevel 将 RFC5424 严重级别（0..7）映射为归一化 Level。
func SyslogSeverityToLevel(sev int) string {
	switch sev {
	case 0, 1:
		return "FATAL"
	case 2, 3:
		return "ERROR"
	case 4:
		return "WARN"
	case 5, 6:
		return "INFO"
	case 7:
		return "DEBUG"
	default:
		return "UNKNOWN"
	}
}

// LevelToSeverity 将归一化 Level 映射为 RFC5424 数值严重级别。
func LevelToSeverity(level string) int {
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "FATAL":
		return 0
	case "ERROR":
		return 3
	case "WARN":
		return 4
	case "INFO":
		return 6
	case "DEBUG":
		return 7
	default:
		return 6
	}
}

func detectLevelFromText(text string) string {
	m := levelTokenRe.FindStringSubmatch(text)
	if len(m) >= 2 {
		return NormalizeLevel(m[1])
	}
	return "UNKNOWN"
}

func firstStringField(obj map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := obj[k]; ok && v != nil {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func extractKeyValues(text string, out map[string]any) {
	tokens := strings.Fields(text)
	count := 0
	for _, tok := range tokens {
		if count >= 16 {
			break
		}
		idx := strings.IndexByte(tok, '=')
		if idx <= 0 || idx >= len(tok)-1 {
			continue
		}
		k := strings.Trim(tok[:idx], `"'[](){},;`)
		v := strings.Trim(tok[idx+1:], `"'[](){},;`)
		if k == "" || v == "" || len(k) > 32 || len(v) > 256 {
			continue
		}
		out[k] = v
		count++
	}
}

func marshalFields(fields map[string]any) string {
	if len(fields) == 0 {
		return "{}"
	}
	b, err := json.Marshal(fields)
	if err != nil {
		return "{}"
	}
	return string(b)
}
