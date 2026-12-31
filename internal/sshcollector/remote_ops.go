package sshcollector

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"supool_rsyslogs/internal/model"
	"supool_rsyslogs/internal/parser"
)

// 远端 Linux rsyslog 状态与转发合规巡检脚本（非 root 用户默认启用 sudo 免密读取）
const remoteRsyslogInspectScript = `
export LC_ALL=C
SUDO=""
if [ "$(id -u)" -ne 0 ] && (sudo -n true 2>/dev/null || sudo -n -l >/dev/null 2>&1); then
    SUDO="sudo -n"
fi
echo "===RSYSLOG_SVC==="
echo "rsyslog=$(systemctl is-active rsyslog 2>/dev/null || service rsyslog status >/dev/null 2>&1 && echo active || echo inactive)"
echo "journald=$(systemctl is-active systemd-journald 2>/dev/null)"
echo "rsyslog_remote=$($SUDO grep -Eh '^[[:space:]]*(\*\.\*|[^#].*@@?)' /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null | grep -E '@@?[0-9A-Za-z._:-]+' | head -n 5 | tr '\n' ';')"
echo "var_log_size=$($SUDO du -sh /var/log 2>/dev/null | awk '{print $1}')"
echo "===RECENT_LOG==="
if $SUDO test -r /var/log/syslog 2>/dev/null; then
    $SUDO tail -n 10 /var/log/syslog 2>/dev/null
elif $SUDO test -r /var/log/messages 2>/dev/null; then
    $SUDO tail -n 10 /var/log/messages 2>/dev/null
else
    $SUDO journalctl -n 10 --no-pager 2>/dev/null
fi
echo "===END==="
`

var reValidHostPortTarget = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// BuildConfigureForwardScript 构造远端 rsyslog 转发配置下发脚本（写入 /etc/rsyslog.d/99-supool-rsyslogs-forward.conf）。
func BuildConfigureForwardScript(targetHost string, port int, protocol string) (string, error) {
	targetHost = strings.TrimSpace(targetHost)
	if targetHost == "" || !reValidHostPortTarget.MatchString(targetHost) {
		return "", errors.New("日志服务器地址格式无效（仅支持 IP 或合法域名）")
	}
	if port <= 0 || port > 65535 {
		port = 514
	}
	prefix := "@@" // TCP
	if strings.ToLower(strings.TrimSpace(protocol)) == "udp" {
		prefix = "@"
	}
	rule := fmt.Sprintf("*.* %s%s:%d", prefix, targetHost, port)
	return fmt.Sprintf(`
set -e
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    if sudo -n true 2>/dev/null || sudo -n -l >/dev/null 2>&1; then
        SUDO="sudo -n"
    else
        echo "NEED_SUDO" >&2
        exit 1
    fi
fi
$SUDO mkdir -p /etc/rsyslog.d
printf '%%s\n' '# Managed by SUPOOL_Rsyslogs (数普智能日志服务)' '%s' | $SUDO tee /etc/rsyslog.d/99-supool-rsyslogs-forward.conf >/dev/null
if command -v rsyslogd >/dev/null 2>&1; then
    $SUDO rsyslogd -N1 >/dev/null 2>&1 || true
fi
$SUDO systemctl enable --now rsyslog 2>/dev/null || true
$SUDO systemctl restart rsyslog 2>/dev/null || $SUDO service rsyslog restart 2>/dev/null || true
echo "CONFIGURED:%s"
`, rule, rule), nil
}

// BuildPullLogsScript 构造远端指定日志源（syslog / auth / journal-err / kern）快速拉取脚本（非 root 用户默认启用 sudo 免密读取）。
func BuildPullLogsScript(source string, lines int) string {
	if lines <= 0 || lines > 1000 {
		lines = 100
	}
	var cmd string
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "auth":
		cmd = fmt.Sprintf(`if $SUDO test -r /var/log/auth.log 2>/dev/null; then $SUDO tail -n %d /var/log/auth.log 2>/dev/null; elif $SUDO test -r /var/log/secure 2>/dev/null; then $SUDO tail -n %d /var/log/secure 2>/dev/null; else $SUDO journalctl -u ssh -u sshd -n %d --no-pager 2>/dev/null; fi`, lines, lines, lines)
	case "journal-err":
		cmd = fmt.Sprintf(`$SUDO journalctl -p err -n %d --no-pager 2>/dev/null`, lines)
	case "kern":
		cmd = fmt.Sprintf(`if $SUDO test -r /var/log/kern.log 2>/dev/null; then $SUDO tail -n %d /var/log/kern.log 2>/dev/null; else $SUDO dmesg -T 2>/dev/null | tail -n %d; fi`, lines, lines)
	default:
		cmd = fmt.Sprintf(`if $SUDO test -r /var/log/syslog 2>/dev/null; then $SUDO tail -n %d /var/log/syslog 2>/dev/null; elif $SUDO test -r /var/log/messages 2>/dev/null; then $SUDO tail -n %d /var/log/messages 2>/dev/null; else $SUDO journalctl -n %d --no-pager 2>/dev/null; fi`, lines, lines, lines)
	}
	return fmt.Sprintf(`
export LC_ALL=C
SUDO=""
if [ "$(id -u)" -ne 0 ] && (sudo -n true 2>/dev/null || sudo -n -l >/dev/null 2>&1); then
    SUDO="sudo -n"
fi
%s
`, cmd)
}

// ParseRemoteInspectOutput 解析远端 rsyslog 状态巡检脚本输出。
func ParseRemoteInspectOutput(raw string) (rsyslogState, journaldState, remoteRules, varLogSize, preview string, forwardOK bool) {
	sections := map[string][]string{}
	cur := ""
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "===") && strings.HasSuffix(trim, "===") && len(trim) > 6 {
			cur = strings.Trim(trim, "=")
			continue
		}
		if cur != "" {
			sections[cur] = append(sections[cur], line)
		}
	}
	kv := map[string]string{}
	for _, line := range sections["RSYSLOG_SVC"] {
		if idx := strings.Index(line, "="); idx > 0 {
			kv[strings.TrimSpace(line[:idx])] = strings.TrimSpace(line[idx+1:])
		}
	}
	rsyslogState = kv["rsyslog"]
	if rsyslogState == "" {
		rsyslogState = "unknown"
	}
	journaldState = kv["journald"]
	if journaldState == "" {
		journaldState = "unknown"
	}
	remoteRules = strings.Trim(strings.TrimSpace(kv["rsyslog_remote"]), ";")
	varLogSize = kv["var_log_size"]
	forwardOK = remoteRules != ""
	var prevLines []string
	for _, l := range sections["RECENT_LOG"] {
		if strings.TrimSpace(l) != "" {
			prevLines = append(prevLines, l)
		}
	}
	preview = strings.Join(prevLines, "\n")
	return
}

// InspectRemoteHosts 并发巡检指定或全部远端 Linux 主机的 rsyslog / journald 状态与转发配置。
func (m *Manager) InspectRemoteHosts(ctx context.Context, taskIDs []int64) ([]model.RemoteCheckRecord, error) {
	allTasks, err := m.store.ListSSHTasks()
	if err != nil {
		return nil, err
	}
	taskMap := make(map[int64]model.SSHTaskRecord, len(allTasks))
	for _, t := range allTasks {
		taskMap[t.ID] = t
	}

	var targets []model.SSHTaskRecord
	if len(taskIDs) == 0 {
		targets = allTasks
	} else {
		for _, id := range taskIDs {
			if t, ok := taskMap[id]; ok {
				targets = append(targets, t)
			}
		}
	}
	if len(targets) == 0 {
		return nil, errors.New("请先在「SSH 采集与主机」中添加目标 Linux 主机")
	}

	sema, sshTimeout, _ := m.runtimeParams()
	nowStr := model.NowLocalTime()
	results := make([]model.RemoteCheckRecord, len(targets))

	var wg sync.WaitGroup
	for i, task := range targets {
		wg.Add(1)
		go func(idx int, t model.SSHTaskRecord) {
			defer wg.Done()
			select {
			case sema <- struct{}{}:
				defer func() { <-sema }()
			case <-ctx.Done():
				return
			}

			rec := model.RemoteCheckRecord{
				CheckedAt: nowStr,
				TaskID:    t.ID,
				HostName:  t.Name,
				HostIP:    t.Host,
			}

			client, cleanup, err := m.dialTaskSSH(ctx, t, sshTimeout, false)
			if err != nil {
				rec.Reachable = false
				rec.Error = err.Error()
			} else {
				out, cmdErr := runSSHCommand(ctx, client, remoteRsyslogInspectScript, sshTimeout*2)
				cleanup()
				if cmdErr != nil && len(out) == 0 {
					rec.Reachable = false
					rec.Error = cmdErr.Error()
				} else {
					rec.Reachable = true
					rec.RsyslogState, rec.JournaldState, rec.RemoteRules, rec.VarLogSize, rec.RecentPreview, rec.ForwardOK = ParseRemoteInspectOutput(string(out))
				}
			}

			if id, saveErr := m.store.SaveRemoteCheck(rec); saveErr == nil {
				rec.ID = id
			}
			results[idx] = rec
		}(i, task)
	}
	wg.Wait()
	return results, nil
}

// ConfigureRemoteForward 向指定远端 Linux 主机下发 /etc/rsyslog.d/99-supool-rsyslogs-forward.conf 转发规则。
func (m *Manager) ConfigureRemoteForward(ctx context.Context, taskID int64, targetHost string, port int, protocol string) (string, error) {
	task, err := m.store.GetSSHTask(taskID)
	if err != nil {
		return "", errors.New("目标远端主机不存在")
	}
	script, err := BuildConfigureForwardScript(targetHost, port, protocol)
	if err != nil {
		return "", err
	}

	_, sshTimeout, _ := m.runtimeParams()
	client, cleanup, err := m.dialTaskSSH(ctx, task, sshTimeout, false)
	if err != nil {
		return "", err
	}
	defer cleanup()

	out, err := runSSHCommand(ctx, client, script, sshTimeout*2)
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "NEED_SUDO") {
			return "", errors.New("目标主机当前账号无免密 sudo 权限，无法写入 /etc/rsyslog.d/99-supool-rsyslogs-forward.conf")
		}
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// PullRemoteLogs 通过 SSH 按源快速拉取远端最新日志（syslog/auth/journal-err/kern）并直接写入本地库与归档文件。
func (m *Manager) PullRemoteLogs(ctx context.Context, taskID int64, source string, lines int) (int, error) {
	task, err := m.store.GetSSHTask(taskID)
	if err != nil {
		return 0, errors.New("目标远端主机不存在")
	}

	_, sshTimeout, _ := m.runtimeParams()
	client, cleanup, err := m.dialTaskSSH(ctx, task, sshTimeout, false)
	if err != nil {
		return 0, err
	}
	defer cleanup()

	script := BuildPullLogsScript(source, lines)
	out, err := runSSHCommand(ctx, client, script, sshTimeout*2)
	if err != nil && len(out) == 0 {
		return 0, err
	}

	srcLabel := "ssh-pull:" + strings.TrimSpace(source)
	if strings.TrimSpace(source) == "" {
		srcLabel = "ssh-pull:syslog"
	}

	var entries []model.LogEntry
	nowStr := model.NowLocalTime()
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		rawLine := strings.ReplaceAll(line, "\x00", "")
		if strings.TrimSpace(rawLine) == "" {
			continue
		}
		parsed := parser.Parse(rawLine, task.Name, srcLabel)
		hostName := parsed.Host
		if hostName == "" || hostName == task.Host {
			hostName = task.Name
		}
		logTime := parsed.LogTime
		if logTime == "" {
			logTime = nowStr
		}
		entries = append(entries, model.LogEntry{
			ReceivedAt:     nowStr,
			LogTime:        logTime,
			SourceIP:       task.Host,
			SourcePort:     task.Port,
			Protocol:       "SSH-PULL",
			Host:           hostName,
			LogSource:      parsed.LogSource,
			PID:            parsed.PID,
			Facility:       parsed.Facility,
			FacName:        parsed.FacName,
			Severity:       parsed.Severity,
			SevName:        parsed.SevName,
			Level:          parsed.Level,
			Message:        parsed.Message,
			RawContent:     rawLine,
			StructuredJSON: parsed.StructuredJSON,
		})
	}

	inserted, err := m.store.InsertLogsBatch(entries)
	if err != nil {
		return 0, err
	}
	for _, e := range entries {
		_ = m.fileWriter.Write(e)
	}
	m.store.UpdateSSHTaskStatus(task.ID, fmt.Sprintf("快速拉取成功（%d 条）", inserted), "")
	return inserted, nil
}
