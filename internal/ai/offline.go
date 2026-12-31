package ai

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"supool_rsyslogs/internal/model"
)

type logPatternRule struct {
	Category     string
	Severity     string
	Priority     string
	Title        string
	Pattern      *regexp.Regexp
	RootCause    string
	Suggestion   string
	Command      string
	RollbackHint string
}

var logAnomalyRules = []logPatternRule{
	{
		Category:     "安全入侵",
		Severity:     "CRIT",
		Priority:     "P0 紧急整改",
		Title:        "SSH 认证失败 / 疑似暴力破解",
		Pattern:      regexp.MustCompile(`(?i)(failed password|authentication failure|invalid user|too many authentication failures|connection closed by authenticating user)`),
		RootCause:    "存在来自外部或内网异常源 IP 的持续 SSH 口令猜测或非法用户名探测。",
		Suggestion:   "核实来源 IP 合法性；立即在防火墙封禁恶意源 IP，禁用 root 密码登录，启用 pam_faillock 或 fail2ban。",
		Command:      "grep -E 'Failed password|Invalid user' /var/log/auth.log /var/log/secure 2>/dev/null | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr | head -n 10",
		RollbackHint: "修改 sshd_config 或防火墙前先保留当前 SSH 会话并备份配置，异常时使用备份文件恢复并执行 systemctl reload sshd。",
	},
	{
		Category:     "内存故障",
		Severity:     "CRIT",
		Priority:     "P0 紧急整改",
		Title:        "OOM Killer 触发进程被强杀",
		Pattern:      regexp.MustCompile(`(?i)(out of memory|oom-killer|killed process|invoked oom-killer)`),
		RootCause:    "系统物理内存及 Swap 耗尽，内核 OOM Killer 强制终止了高内存占用进程。",
		Suggestion:   "排查被杀进程是否存在内存泄漏；合理配置服务 MemoryMax/JVM 堆上限，并评估扩容内存或增加 Swap。",
		Command:      "dmesg -T | grep -iE 'oom|killed process' && free -h && ps aux --sort=-%mem | head -n 15",
		RollbackHint: "调整 systemd MemoryMax 或 JVM 参数前备份原 unit/启动脚本，如服务无法启动可回退原参数后执行 systemctl daemon-reload。",
	},
	{
		Category:     "磁盘/存储",
		Severity:     "CRIT",
		Priority:     "P0 紧急整改",
		Title:        "磁盘空间耗尽或底层 I/O 错误",
		Pattern:      regexp.MustCompile(`(?i)(no space left on device|i/o error|read-only file system|ext4-fs error|xfs_error|blk_update_request)`),
		RootCause:    "磁盘分区写满、inode 耗尽或底层块设备出现坏道/存储链路异常。",
		Suggestion:   "立即检查磁盘与 inode 使用率及 SMART 健康度；切勿盲目重启，先清理无用大文件或联系硬件运维备份数据。",
		Command:      "df -h && df -i && dmesg -T | grep -iE 'i/o error|ext4|xfs|read-only' | tail -n 20",
		RollbackHint: "清理日志或大文件前先确认无正在写入的句柄（lsof +L1）并对关键业务数据做好快照备份，避免误删不可恢复。",
	},
	{
		Category:     "内核异常",
		Severity:     "CRIT",
		Priority:     "P0 紧急整改",
		Title:        "内核崩溃 / 程序段错误（Segfault）",
		Pattern:      regexp.MustCompile(`(?i)(kernel panic|segfault at|general protection fault|call trace|bug: unable to handle)`),
		RootCause:    "应用程序非法内存访问或内核驱动/硬件不兼容触发严重异常。",
		Suggestion:   "收集完整 Call Trace 与核心转储文件，核对近期内核或业务版本变更，必要时回退版本。",
		Command:      "journalctl -k -p err -n 50 --no-pager",
		RollbackHint: "如需升级或回退内核/驱动，请在维护窗口保留 GRUB 旧内核启动项，确保故障时可切换旧内核启动。",
	},
	{
		Category:     "服务稳定性",
		Severity:     "WARN",
		Priority:     "P1 优先整改",
		Title:        "Systemd 服务异常退出或反复重启",
		Pattern:      regexp.MustCompile(`(?i)(entered failed state|failed with result|main process exited|start request repeated too quickly|terminated unexpectedly)`),
		RootCause:    "目标守护进程配置错误、依赖不可达或运行期崩溃导致 systemd 判定失败。",
		Suggestion:   "查看对应单元完整日志定位退出码与依赖状态，修复配置或资源限制后重新启动。",
		Command:      "systemctl --failed && journalctl -u <service_name> -n 100 --no-pager",
		RollbackHint: "变更服务配置前备份配置文件，变更后若服务启动异常立即恢复备份文件并重启对应 systemd 单元。",
	},
	{
		Category:     "权限与审计",
		Severity:     "WARN",
		Priority:     "P1 优先整改",
		Title:        "特权提权 / sudo 或账号安全变更",
		Pattern:      regexp.MustCompile(`(?i)(sudo:|useradd|usermod|userdel|passwd|session opened for user root|not in sudoers)`),
		RootCause:    "记录到 root 会话开启、sudo 提权或账号属性修改行为。",
		Suggestion:   "与变更工单核对操作人、来源 IP 与时间窗口；若为非授权操作请立即冻结账号并展开溯源审计。",
		Command:      "last -n 20 && grep -E 'sudo:|useradd|usermod' /var/log/auth.log /var/log/secure 2>/dev/null | tail -n 30",
		RollbackHint: "修改 sudoers 务必使用 visudo 校验语法并备份原文件；锁定可疑账号可用 usermod -U 恢复误锁账号。",
	},
	{
		Category:     "网络异常",
		Severity:     "WARN",
		Priority:     "P1 优先整改",
		Title:        "网络连接超时 / 拒绝或链路丢包",
		Pattern:      regexp.MustCompile(`(?i)(connection refused|connection timed out|network is unreachable|link is down|nf_conntrack: table full|broken pipe)`),
		RootCause:    "上游服务不可达、防火墙拦截、网卡链路闪断或 conntrack 连接跟踪表溢出。",
		Suggestion:   "检查目标端口连通性、网卡状态及内核 conntrack 使用率，排查防火墙或负载均衡策略。",
		Command:      "ss -tunap | head -n 30 && ip -s link && sysctl net.netfilter.nf_conntrack_count net.netfilter.nf_conntrack_max 2>/dev/null",
		RollbackHint: "调整 sysctl 网络参数或防火墙规则前导出当前配置快照，异常时通过 sysctl -p 或恢复防火墙规则回滚。",
	},
}

// AnalyzeOffline 使用内置离线智能日志专家引擎对所选日志进行零联网聚合分析。
func AnalyzeOffline(logs []model.LogEntry, question string) model.AIReportRecord {
	start := time.Now()
	ids := make([]int64, 0, len(logs))
	hostSet := map[string]int{}
	critSevCnt, warnSevCnt := 0, 0
	var firstTime, lastTime string

	for i, l := range logs {
		ids = append(ids, l.ID)
		h := strings.TrimSpace(l.Host)
		if h == "" {
			h = strings.TrimSpace(l.SourceIP)
		}
		if h == "" {
			h = "unknown"
		}
		hostSet[h]++
		lv := strings.ToUpper(l.Level)
		if l.Severity <= 3 || lv == "FATAL" || lv == "ERROR" {
			critSevCnt++
		} else if l.Severity == 4 || lv == "WARN" {
			warnSevCnt++
		}
		t := l.ReceivedAt
		if t == "" {
			t = l.LogTime
		}
		if i == 0 || (t != "" && t < firstTime) {
			firstTime = t
		}
		if i == 0 || (t != "" && t > lastTime) {
			lastTime = t
		}
	}

	findings := make([]model.LogFinding, 0)
	for _, rule := range logAnomalyRules {
		var matchedSamples []string
		matchedHosts := map[string]struct{}{}
		matchCount := 0
		for _, l := range logs {
			text := l.LogSource + " " + l.Message + " " + l.RawContent
			if rule.Pattern.MatchString(text) {
				matchCount++
				hostLabel := strings.TrimSpace(l.SourceIP)
				if hostLabel == "" {
					hostLabel = strings.TrimSpace(l.Host)
				} else if h := strings.TrimSpace(l.Host); h != "" && h != hostLabel {
					hostLabel = fmt.Sprintf("%s (%s)", h, hostLabel)
				}
				if hostLabel != "" {
					matchedHosts[hostLabel] = struct{}{}
				}
				if len(matchedSamples) < 3 {
					sample := strings.TrimSpace(l.Message)
					if sample == "" {
						sample = strings.TrimSpace(l.RawContent)
					}
					runes := []rune(sample)
					if len(runes) > 110 {
						sample = string(runes[:110]) + "..."
					}
					matchedSamples = append(matchedSamples, fmt.Sprintf("[#%d %s] %s", l.ID, l.Host, sample))
				}
			}
		}
		if matchCount > 0 {
			hostList := make([]string, 0, len(matchedHosts))
			for hk := range matchedHosts {
				hostList = append(hostList, hk)
			}
			sort.Strings(hostList)
			findings = append(findings, model.LogFinding{
				Category:     rule.Category,
				Severity:     rule.Severity,
				Priority:     rule.Priority,
				Host:         strings.Join(hostList, ", "),
				Count:        matchCount,
				Title:        rule.Title,
				Detail:       fmt.Sprintf("命中 %d 条日志；示例：%s", matchCount, strings.Join(matchedSamples, " | ")),
				RootCause:    rule.RootCause,
				Suggestion:   rule.Suggestion,
				Command:      rule.Command,
				RollbackHint: rule.RollbackHint,
			})
		}
	}

	if len(findings) == 0 && critSevCnt > 0 {
		allHosts := make([]string, 0, len(hostSet))
		for hk := range hostSet {
			allHosts = append(allHosts, hk)
		}
		sort.Strings(allHosts)
		findings = append(findings, model.LogFinding{
			Category:     "系统报错",
			Severity:     "WARN",
			Priority:     "P1 优先整改",
			Host:         strings.Join(allHosts, ", "),
			Count:        critSevCnt,
			Title:        "检测到高等级错误日志（FATAL/ERROR/CRIT/ERR）",
			Detail:       fmt.Sprintf("所选日志中包含 %d 条 ERR/ERROR 及以上严重级别记录。", critSevCnt),
			RootCause:    "系统组件或业务进程运行期抛出错误事件。",
			Suggestion:   "结合错误上下文与对应应用日志定位具体异常堆栈，并确认是否影响业务可用性。",
			Command:      "journalctl -p err -n 50 --no-pager",
			RollbackHint: "调整组件配置或回滚业务版本前请先备份当前配置文件与运行状态。",
		})
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity == "CRIT"
		}
		return findings[i].Count > findings[j].Count
	})

	riskLevel := "NORMAL"
	hasCritFinding := false
	for _, f := range findings {
		if f.Severity == "CRIT" {
			hasCritFinding = true
		}
	}
	switch {
	case hasCritFinding || critSevCnt >= 3:
		riskLevel = "HIGH"
	case len(findings) > 0 || critSevCnt > 0 || warnSevCnt >= 3:
		riskLevel = "MEDIUM"
	case warnSevCnt > 0:
		riskLevel = "LOW"
	}

	var hosts []string
	for h, c := range hostSet {
		hosts = append(hosts, fmt.Sprintf("%s(%d条)", h, c))
	}
	sort.Strings(hosts)

	var summary string
	if len(findings) == 0 {
		summary = fmt.Sprintf("共分析所选 %d 条日志（涉及主机：%s，时间范围：%s ~ %s），未发现显著安全入侵或高危故障特征，整体状态正常。",
			len(logs), strings.Join(hosts, "、"), firstTime, lastTime)
	} else {
		var titles []string
		for _, f := range findings {
			titles = append(titles, fmt.Sprintf("%s(%d条)", f.Title, f.Count))
		}
		summary = fmt.Sprintf("共分析所选 %d 条日志（涉及主机：%s，错误级及以上 %d 条，WARN %d 条），识别出 %d 类重点异常：%s。建议优先处理 CRIT 级异常并按下方命令开展排查。",
			len(logs), strings.Join(hosts, "、"), critSevCnt, warnSevCnt, len(findings), strings.Join(titles, "；"))
	}

	rec := model.AIReportRecord{
		CreatedAt:     model.NowLocalTime(),
		Mode:          "offline",
		Model:         "数普离线智能日志专家引擎",
		Question:      strings.TrimSpace(question),
		RiskLevel:     riskLevel,
		Summary:       summary,
		Findings:      findings,
		LogIDs:        ids,
		AnalyzedCount: len(logs),
		ElapsedMs:     time.Since(start).Milliseconds(),
	}
	rec.Content = BuildOfflineMarkdown(rec, logs)
	return rec
}

// BuildOfflineMarkdown 将离线分析结果渲染为结构化中文 Markdown 报告。
func BuildOfflineMarkdown(rec model.AIReportRecord, logs []model.LogEntry) string {
	var b strings.Builder
	b.WriteString("# 数普智能日志分析报告（SUPOOL_Rsyslogs）\n\n")
	b.WriteString(fmt.Sprintf("- **分析时间**：%s\n", rec.CreatedAt))
	b.WriteString(fmt.Sprintf("- **分析引擎**：%s（%s）\n", rec.Model, rec.Mode))
	b.WriteString(fmt.Sprintf("- **所选日志数**：%d 条\n", rec.AnalyzedCount))
	b.WriteString(fmt.Sprintf("- **综合风险评级**：%s\n", rec.RiskLevel))
	if rec.Question != "" {
		b.WriteString(fmt.Sprintf("- **指定分析关注点**：%s\n", rec.Question))
	}
	b.WriteString("\n## 一、核心结论摘要\n\n")
	b.WriteString(rec.Summary + "\n\n")
	b.WriteString("## 二、异常归因与处置建议\n\n")
	if len(rec.Findings) == 0 {
		b.WriteString("所选日志未命中已知高危异常规则，建议结合业务监控确认无隐性超时或慢请求。\n\n")
	} else {
		for i, f := range rec.Findings {
			b.WriteString(fmt.Sprintf("### %d. [%s] %s · %s（命中 %d 条）\n\n", i+1, f.Severity, f.Category, f.Title, f.Count))
			b.WriteString(fmt.Sprintf("- **现象摘要**：%s\n", f.Detail))
			b.WriteString(fmt.Sprintf("- **根因分析**：%s\n", f.RootCause))
			b.WriteString(fmt.Sprintf("- **处置建议**：%s\n", f.Suggestion))
			if f.Command != "" {
				b.WriteString(fmt.Sprintf("- **参考加固/排查命令**：\n```bash\n%s\n```\n", f.Command))
			}
			if f.RollbackHint != "" {
				b.WriteString(fmt.Sprintf("- **回滚提示**：%s\n", f.RollbackHint))
			}
			b.WriteString("\n")
		}
	}
	b.WriteString("## 三、分析日志样本（最多展示前 20 条）\n\n```text\n")
	lim := len(logs)
	if lim > 20 {
		lim = 20
	}
	for i := 0; i < lim; i++ {
		l := logs[i]
		b.WriteString(fmt.Sprintf("#%d [%s] [%s] %s %s: %s\n", l.ID, l.ReceivedAt, l.Level, l.Host, l.LogSource, l.Message))
	}
	b.WriteString("```\n")
	return b.String()
}
