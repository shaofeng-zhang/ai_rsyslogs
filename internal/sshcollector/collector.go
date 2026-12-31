package sshcollector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"supool_rsyslogs/internal/model"
	"supool_rsyslogs/internal/parser"
	"supool_rsyslogs/internal/security"
	"supool_rsyslogs/internal/storage"
)

const (
	sshMaxRetries          = 2
	maxFilesPerTaskRun     = 200
	maxChunkBytesPerRun    = 4 * 1024 * 1024 // 单次采集单文件最多增量读取 4MB
	maxSingleRemoteLineLen = 64 * 1024
	staggerDelayPerHost    = 1 * time.Minute // 每台主机默认延后 1 分钟依次开始采集
)

// 校验远程日志目录或路径：若填写则必须以 / 开头，禁止路径穿越与 Shell 注入字符。
var safeRemotePathRe = regexp.MustCompile(`^/[A-Za-z0-9._/\-]*$`)

type remoteFileMeta struct {
	Path       string
	Inode      string
	Size       int64
	ModTime    int64
	Compressed bool
}

// Manager 负责调度、并发控制和执行所有 SSH 主动日志采集任务以及远端 rsyslog 运维操作。
type Manager struct {
	store      *storage.Store
	fileWriter *storage.FileLogWriter
	secrets    *security.SecretManager

	mu                   sync.Mutex
	cancel               context.CancelFunc
	wg                   sync.WaitGroup
	sema                 chan struct{}
	maxConcurrency       int
	sshTimeout           time.Duration
	maxHistoryBatches    int
	running              map[int64]bool
	activeCt             int
	effectiveIntervalMin int
}

// NewManager 创建 SSH 主动采集与远端 rsyslog 运维管理器。
func NewManager(store *storage.Store, fileWriter *storage.FileLogWriter, secrets *security.SecretManager, maxConcurrency int, sshTimeoutSec int, maxHistoryBatches int) *Manager {
	if maxConcurrency < 1 {
		maxConcurrency = model.DefaultMaxConcurrency
	}
	if sshTimeoutSec < 3 {
		sshTimeoutSec = model.DefaultSSHTimeoutSec
	}
	if maxHistoryBatches < 1 {
		maxHistoryBatches = model.DefaultMaxHistoryBatches
	}
	return &Manager{
		store:                store,
		fileWriter:           fileWriter,
		secrets:              secrets,
		sema:                 make(chan struct{}, maxConcurrency),
		maxConcurrency:       maxConcurrency,
		sshTimeout:           time.Duration(sshTimeoutSec) * time.Second,
		maxHistoryBatches:    maxHistoryBatches,
		running:              make(map[int64]bool),
		effectiveIntervalMin: model.DefaultSSHIntervalMinutes,
	}
}

// UpdateRuntimeConfig 动态更新最大并发线程数、单机 SSH 超时与历史批次保留数。
func (m *Manager) UpdateRuntimeConfig(maxConcurrency int, sshTimeoutSec int, maxHistoryBatches int) {
	if maxConcurrency < 1 {
		maxConcurrency = model.DefaultMaxConcurrency
	}
	if sshTimeoutSec < 3 {
		sshTimeoutSec = model.DefaultSSHTimeoutSec
	}
	if maxHistoryBatches < 1 {
		maxHistoryBatches = model.DefaultMaxHistoryBatches
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.maxConcurrency != maxConcurrency {
		m.maxConcurrency = maxConcurrency
		m.sema = make(chan struct{}, maxConcurrency)
	}
	m.sshTimeout = time.Duration(sshTimeoutSec) * time.Second
	m.maxHistoryBatches = maxHistoryBatches
}

func (m *Manager) runtimeParams() (chan struct{}, time.Duration, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sema, m.sshTimeout, m.maxHistoryBatches
}

// SplitRemoteDirs 将多目录配置拆分为去重后的目录切片（支持换行、逗号、分号分隔）。
func SplitRemoteDirs(remotePath string) []string {
	rawParts := strings.FieldsFunc(remotePath, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';'
	})
	seen := make(map[string]struct{})
	out := make([]string, 0, len(rawParts))
	for _, part := range rawParts {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if len(p) > 1 {
			p = strings.TrimRight(p, "/")
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return []string{model.DefaultSSHRemoteDir}
	}
	return out
}

// NormalizeAndValidateRemoteDir 校验一个或多个远程日志目录；留空时默认采集 /var/log 目录下的全部日志。
func NormalizeAndValidateRemoteDir(remotePath string) (string, error) {
	dirs := SplitRemoteDirs(remotePath)
	for _, p := range dirs {
		if strings.Contains(p, "..") {
			return "", fmt.Errorf("远程日志目录 %q 不允许包含 '..' 路径穿越片段", p)
		}
		if !safeRemotePathRe.MatchString(p) {
			return "", fmt.Errorf("远程日志目录 %q 必须是以 '/' 开头的合法路径，且仅允许字母、数字、'.'、'_'、'-'、'/'", p)
		}
	}
	return strings.Join(dirs, "\n"), nil
}

// ProbeHostKey 首次连接远程 SSH 主机以获取其公钥 SHA-256 指纹，供用户人工核对并确认信任。
func ProbeHostKey(host string, port int, timeoutSec int) (model.SSHHostKeyProbeResult, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return model.SSHHostKeyProbeResult{}, errors.New("SSH 主机地址不能为空")
	}
	if port <= 0 || port > 65535 {
		return model.SSHHostKeyProbeResult{}, errors.New("SSH 端口必须在 1 到 65535 之间")
	}
	if timeoutSec < 3 {
		timeoutSec = model.DefaultSSHTimeoutSec
	}

	var capturedKey ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:    "probe",
		Auth:    []ssh.AuthMethod{},
		Timeout: time.Duration(timeoutSec) * time.Second,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			capturedKey = key
			return errors.New("host key captured")
		},
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	_, err := ssh.Dial("tcp", addr, cfg)
	if capturedKey != nil {
		return model.SSHHostKeyProbeResult{
			Host:              host,
			Port:              port,
			KeyType:           capturedKey.Type(),
			FingerprintSHA256: ssh.FingerprintSHA256(capturedKey),
		}, nil
	}
	if err != nil {
		return model.SSHHostKeyProbeResult{}, fmt.Errorf("连接 %s 获取主机指纹失败: %w", addr, err)
	}
	return model.SSHHostKeyProbeResult{}, errors.New("未能获取到远程主机公钥指纹")
}

// dialTaskSSH 统一建立到目标主机的 SSH 连接（支持密码/私钥文本/私钥文件认证、默认自动信任远程主机指纹以及跳板机转发）。
func (m *Manager) dialTaskSSH(ctx context.Context, task model.SSHTaskRecord, timeout time.Duration, _ bool) (*ssh.Client, func(), error) {
	targetCfg, secretsToRedact, err := m.buildClientConfig(task, timeout)
	if err != nil {
		return nil, nil, err
	}
	targetAddr := net.JoinHostPort(task.Host, strconv.Itoa(task.Port))

	if task.JumpTaskID <= 0 || task.JumpTaskID == task.ID {
		dialer := &net.Dialer{Timeout: timeout}
		rawConn, err := dialer.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			return nil, nil, fmt.Errorf("TCP 连接 %s 失败: %s", targetAddr, security.SanitizeError(err, secretsToRedact...))
		}
		c, chans, reqs, err := ssh.NewClientConn(rawConn, targetAddr, targetCfg)
		if err != nil {
			_ = rawConn.Close()
			return nil, nil, fmt.Errorf("SSH 握手或认证失败: %s", security.SanitizeError(err, secretsToRedact...))
		}
		client := ssh.NewClient(c, chans, reqs)
		return client, func() { _ = client.Close() }, nil
	}

	jumpTask, err := m.store.GetSSHTask(task.JumpTaskID)
	if err != nil {
		return nil, nil, fmt.Errorf("未找到配置的跳板机 (ID=%d): %w", task.JumpTaskID, err)
	}
	jumpCfg, jumpSecrets, err := m.buildClientConfig(jumpTask, timeout)
	if err != nil {
		return nil, nil, fmt.Errorf("跳板机认证配置错误: %w", err)
	}
	allSecrets := append(secretsToRedact, jumpSecrets...)

	jumpAddr := net.JoinHostPort(jumpTask.Host, strconv.Itoa(jumpTask.Port))
	dialer := &net.Dialer{Timeout: timeout}
	rawJumpConn, err := dialer.DialContext(ctx, "tcp", jumpAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("连接跳板机 %s 失败: %s", jumpAddr, security.SanitizeError(err, allSecrets...))
	}
	jc, jChans, jReqs, err := ssh.NewClientConn(rawJumpConn, jumpAddr, jumpCfg)
	if err != nil {
		_ = rawJumpConn.Close()
		return nil, nil, fmt.Errorf("跳板机 SSH 握手失败: %s", security.SanitizeError(err, allSecrets...))
	}
	jClient := ssh.NewClient(jc, jChans, jReqs)

	tunConn, err := jClient.Dial("tcp", targetAddr)
	if err != nil {
		_ = jClient.Close()
		return nil, nil, fmt.Errorf("通过跳板机连接目标主机 %s 失败: %s", targetAddr, security.SanitizeError(err, allSecrets...))
	}
	nc, nChans, nReqs, err := ssh.NewClientConn(tunConn, targetAddr, targetCfg)
	if err != nil {
		_ = tunConn.Close()
		_ = jClient.Close()
		return nil, nil, fmt.Errorf("目标主机 SSH 握手失败: %s", security.SanitizeError(err, allSecrets...))
	}
	client := ssh.NewClient(nc, nChans, nReqs)
	return client, func() {
		_ = client.Close()
		_ = jClient.Close()
	}, nil
}

func (m *Manager) buildClientConfig(task model.SSHTaskRecord, timeout time.Duration) (*ssh.ClientConfig, []string, error) {
	authMethods, secretsToRedact, err := m.buildAuthMethods(task)
	if err != nil {
		return nil, nil, err
	}

	// 默认自动信任远程主机 SSH 公钥指纹，免除手工探测与校验步骤
	return &ssh.ClientConfig{
		User:            task.Username,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         timeout,
	}, secretsToRedact, nil
}

// sudoNonRootPreamble 针对非 root 用户默认检测并启用免密 sudo（sudo -n），root 用户直连不加 sudo。
const sudoNonRootPreamble = `SUDO=""
if [ "$(id -u)" -ne 0 ] && (sudo -n true 2>/dev/null || sudo -n -l >/dev/null 2>&1); then
  SUDO="sudo -n"
fi`

// BuildTestDirReadableCmd 构造目录/文件可读性检测命令（非 root 用户默认通过免密 sudo 检测）。
func BuildTestDirReadableCmd(dir string) string {
	q := shellQuote(dir)
	return fmt.Sprintf(`%s
if [ -n "$SUDO" ] && $SUDO test -e %s && $SUDO test -r %s; then
  echo "OK:sudo"
elif [ -e %s ] && [ -r %s ]; then
  echo "OK:direct"
else
  echo "NOACCESS"
fi`, sudoNonRootPreamble, q, q, q, q)
}

// TestConnection 测试 SSH 主机连通性、身份认证、系统信息以及目标日志目录可访问性（非 root 自动启用免密 sudo）。
func (m *Manager) TestConnection(ctx context.Context, task model.SSHTaskRecord, timeoutSec int) (string, error) {
	if strings.TrimSpace(task.Host) == "" {
		return "", errors.New("SSH 主机地址不能为空")
	}
	if task.Port <= 0 || task.Port > 65535 {
		return "", errors.New("SSH 端口必须在 1 到 65535 之间")
	}
	if strings.TrimSpace(task.Username) == "" {
		return "", errors.New("SSH 用户名不能为空")
	}
	remoteDir, err := NormalizeAndValidateRemoteDir(task.RemotePath)
	if err != nil {
		return "", err
	}
	if timeoutSec < 3 {
		_, curTimeout, _ := m.runtimeParams()
		timeoutSec = int(curTimeout.Seconds())
	}
	timeout := time.Duration(timeoutSec) * time.Second

	start := time.Now()
	client, cleanup, err := m.dialTaskSSH(ctx, task, timeout, false)
	if err != nil {
		return "", err
	}
	defer cleanup()

	hostInfo, _ := runSSHCommand(ctx, client, "hostname && uname -sr", timeout)
	infoSummary := strings.ReplaceAll(strings.TrimSpace(string(hostInfo)), "\n", " / ")

	dirs := SplitRemoteDirs(remoteDir)
	var unreadable []string
	usedSudo := false
	for _, d := range dirs {
		out, cmdErr := runSSHCommand(ctx, client, BuildTestDirReadableCmd(d), timeout)
		res := strings.TrimSpace(string(out))
		if cmdErr != nil || !strings.HasPrefix(res, "OK") {
			unreadable = append(unreadable, d)
		} else if res == "OK:sudo" {
			usedSudo = true
		}
	}
	elapsedMs := time.Since(start).Milliseconds()
	sudoNote := ""
	if usedSudo {
		sudoNote = "，已自动启用 sudo 免密读取"
	}

	if len(unreadable) == 0 {
		return fmt.Sprintf("SSH 连接成功（%s，全部 %d 个日志目录可读%s，耗时 %d ms）", infoSummary, len(dirs), sudoNote, elapsedMs), nil
	}
	return fmt.Sprintf("SSH 认证成功（%s%s，耗时 %d ms），但以下目录不存在或无读取权限：%s", infoSummary, sudoNote, elapsedMs, strings.Join(unreadable, ", ")), nil
}

// Start 启动后台分台错峰自动采集调度器。
func (m *Manager) Start() {
	m.Stop()
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.cancel = cancel
	m.mu.Unlock()

	m.wg.Add(1)
	go m.staggeredLoop(ctx)
}

// Stop 优雅停止所有 SSH 调度循环。
func (m *Manager) Stop() {
	m.mu.Lock()
	cancel := m.cancel
	m.cancel = nil
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	m.wg.Wait()
}

// ActiveCount 返回当前已开启自动采集的 SSH 任务数量。
func (m *Manager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activeCt
}

// EffectiveIntervalMinutes 返回当前生效的自动采集轮询周期（分钟）。
func (m *Manager) EffectiveIntervalMinutes() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.effectiveIntervalMin
}

func (m *Manager) staggeredLoop(ctx context.Context) {
	defer m.wg.Done()

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		enabledTasks := m.loadEnabledTasks()
		n := len(enabledTasks)
		if n == 0 {
			m.mu.Lock()
			m.activeCt = 0
			m.effectiveIntervalMin = model.DefaultSSHIntervalMinutes
			m.mu.Unlock()

			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
				continue
			}
		}

		baseIntervalMin := model.DefaultSSHIntervalMinutes
		for _, t := range enabledTasks {
			if t.IntervalMinutes > 0 {
				baseIntervalMin = t.IntervalMinutes
				break
			}
		}
		effectiveCycleMin := baseIntervalMin
		if n > effectiveCycleMin {
			effectiveCycleMin = n
		}

		m.mu.Lock()
		m.activeCt = n
		m.effectiveIntervalMin = effectiveCycleMin
		m.mu.Unlock()

		cycleStart := time.Now()

		for idx, task := range enabledTasks {
			select {
			case <-ctx.Done():
				return
			default:
			}

			m.launchTaskAsync(ctx, task)

			if idx < n-1 {
				if !sleepContext(ctx, staggerDelayPerHost) {
					return
				}
			} else {
				minNextStart := time.Now().Add(staggerDelayPerHost)
				plannedNextStart := cycleStart.Add(time.Duration(effectiveCycleMin) * time.Minute)
				nextStart := plannedNextStart
				if minNextStart.After(nextStart) {
					nextStart = minNextStart
				}
				waitDur := time.Until(nextStart)
				if waitDur > 0 {
					if !sleepContext(ctx, waitDur) {
						return
					}
				}
			}
		}
	}
}

func (m *Manager) loadEnabledTasks() []model.SSHTaskRecord {
	tasks, err := m.store.ListSSHTasks()
	if err != nil {
		return nil
	}
	var enabled []model.SSHTaskRecord
	for _, t := range tasks {
		if t.Enabled {
			enabled = append(enabled, t)
		}
	}
	return enabled
}

func (m *Manager) launchTaskAsync(ctx context.Context, task model.SSHTaskRecord) {
	m.mu.Lock()
	if m.running[task.ID] {
		m.mu.Unlock()
		return
	}
	m.running[task.ID] = true
	m.mu.Unlock()

	m.wg.Add(1)
	go func(t model.SSHTaskRecord) {
		defer m.wg.Done()
		defer func() {
			m.mu.Lock()
			m.running[t.ID] = false
			m.mu.Unlock()
		}()
		_, _ = m.executeTask(ctx, t)
	}(task)
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// RunTaskNow 手动触发单个 SSH 采集任务并返回采集到的新增日志条数。
func (m *Manager) RunTaskNow(ctx context.Context, taskID int64) (int, error) {
	task, err := m.store.GetSSHTask(taskID)
	if err != nil {
		return 0, fmt.Errorf("未找到对应的 SSH 采集任务: %w", err)
	}
	return m.executeTask(ctx, task)
}

func (m *Manager) executeTask(ctx context.Context, task model.SSHTaskRecord) (int, error) {
	sema, sshTimeout, maxBatches := m.runtimeParams()
	startedAt := model.NowLocalTime()

	select {
	case sema <- struct{}{}:
		defer func() { <-sema }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}

	normalizedDir, err := NormalizeAndValidateRemoteDir(task.RemotePath)
	if err != nil {
		m.store.UpdateSSHTaskStatus(task.ID, "配置异常", err.Error())
		m.store.RecordSSHBatch(task.ID, startedAt, "配置异常", 0, err.Error(), maxBatches)
		return 0, err
	}
	task.RemotePath = normalizedDir

	var lastErr error
	for attempt := 0; attempt <= sshMaxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(attempt*2) * time.Second
			if !sleepContext(ctx, backoff) {
				return 0, ctx.Err()
			}
		}

		count, err := m.collectOnce(ctx, task, sshTimeout)
		if err == nil {
			status := fmt.Sprintf("采集成功（新增 %d 条）", count)
			m.store.UpdateSSHTaskStatus(task.ID, status, "")
			m.store.RecordSSHBatch(task.ID, startedAt, status, count, "", maxBatches)
			return count, nil
		}
		lastErr = err
		if strings.Contains(err.Error(), "认证凭据") {
			break
		}
	}

	errMsg := "未知错误"
	if lastErr != nil {
		errMsg = lastErr.Error()
	}
	m.store.UpdateSSHTaskStatus(task.ID, "采集失败", errMsg)
	m.store.RecordSSHBatch(task.ID, startedAt, "采集失败", 0, errMsg, maxBatches)
	return 0, lastErr
}

func (m *Manager) collectOnce(ctx context.Context, task model.SSHTaskRecord, sshTimeout time.Duration) (int, error) {
	client, cleanup, err := m.dialTaskSSH(ctx, task, sshTimeout, false)
	if err != nil {
		return 0, err
	}
	defer cleanup()

	cmdTimeout := sshTimeout * 2
	if cmdTimeout < 20*time.Second {
		cmdTimeout = 20 * time.Second
	}
	dirs := SplitRemoteDirs(task.RemotePath)
	seenPath := make(map[string]struct{})
	var files []remoteFileMeta
	var lastDiscoverErr error
	for _, d := range dirs {
		found, dErr := discoverRemoteLogFiles(ctx, client, d, task.RecentDays, cmdTimeout)
		if dErr != nil {
			lastDiscoverErr = dErr
			continue
		}
		for _, f := range found {
			if _, ok := seenPath[f.Path]; !ok {
				seenPath[f.Path] = struct{}{}
				files = append(files, f)
			}
		}
	}
	if len(files) == 0 {
		if lastDiscoverErr != nil {
			return 0, lastDiscoverErr
		}
		return 0, nil
	}

	sort.Slice(files, func(i, j int) bool {
		return files[i].ModTime < files[j].ModTime
	})

	totalInserted := 0
	for _, f := range files {
		inserted, err := m.collectRemoteFile(ctx, client, task, f, cmdTimeout)
		if err != nil {
			continue
		}
		totalInserted += inserted
	}
	return totalInserted, nil
}

func (m *Manager) buildAuthMethods(task model.SSHTaskRecord) ([]ssh.AuthMethod, []string, error) {
	var redact []string

	switch task.AuthType {
	case "private_key":
		privKeyPEM, err := m.secrets.Decrypt(task.PrivateKeyEnc)
		if err != nil || strings.TrimSpace(privKeyPEM) == "" {
			return nil, nil, errors.New("SSH 私钥认证凭据为空或解密失败")
		}
		redact = append(redact, privKeyPEM)
		signer, err := m.parseSignerWithOptionalPassphrase([]byte(privKeyPEM), task.PassphraseEnc, &redact)
		if err != nil {
			return nil, redact, err
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, redact, nil

	case "key_file":
		path := strings.TrimSpace(task.KeyFilePath)
		if path == "" {
			return nil, nil, errors.New("未指定本地 SSH 私钥文件路径")
		}
		keyBytes, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, fmt.Errorf("读取私钥文件失败: %w", err)
		}
		signer, err := m.parseSignerWithOptionalPassphrase(keyBytes, task.PassphraseEnc, &redact)
		if err != nil {
			return nil, redact, err
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, redact, nil

	default: // password
		password, err := m.secrets.Decrypt(task.PasswordEnc)
		if err != nil || password == "" {
			return nil, nil, errors.New("SSH 密码认证凭据为空或解密失败")
		}
		redact = append(redact, password)
		return []ssh.AuthMethod{ssh.Password(password)}, redact, nil
	}
}

func (m *Manager) parseSignerWithOptionalPassphrase(pemBytes []byte, passphraseEnc string, redact *[]string) (ssh.Signer, error) {
	if passphraseEnc != "" {
		passphrase, decErr := m.secrets.Decrypt(passphraseEnc)
		if decErr != nil {
			return nil, errors.New("SSH 私钥口令解密失败")
		}
		*redact = append(*redact, passphrase)
		signer, err := ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(passphrase))
		if err != nil {
			return nil, fmt.Errorf("解析 SSH 私钥认证凭据失败: %s", security.SanitizeError(err, *redact...))
		}
		return signer, nil
	}
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("解析 SSH 私钥认证凭据失败: %s", security.SanitizeError(err, *redact...))
	}
	return signer, nil
}

// BuildDiscoverLogFilesCmd 构造远程日志目录扫描命令（非 root 用户默认通过免密 sudo 扫描并读取文件元数据）。
func BuildDiscoverLogFilesCmd(targetPath string, recentDays int, maxFiles int) string {
	if recentDays <= 0 {
		recentDays = 1
	}
	if maxFiles <= 0 {
		maxFiles = maxFilesPerTaskRun
	}
	q := shellQuote(targetPath)
	findArgs := fmt.Sprintf(
		`%s -maxdepth 3 -type f -readable ! -name 'wtmp*' ! -name 'btmp*' ! -name 'lastlog*' ! -name 'faillog*' ! -name '*.journal*' ! -name '*.bin' ! -name '*.db' ! -name '*.sqlite*' ! -name '*.xz' ! -name '*.bz2' ! -name '*.tar*' ! -name '*.zip' -mtime -%d -exec stat -c '%%i|%%s|%%Y|%%n' {} +`,
		q, recentDays+1,
	)
	return fmt.Sprintf(`export LC_ALL=C
%s
if [ -n "$SUDO" ] && $SUDO test -e %s 2>/dev/null; then
  $SUDO find %s 2>/dev/null | head -n %d
else
  find %s 2>/dev/null | head -n %d
fi`, sudoNonRootPreamble, q, findArgs, maxFiles, findArgs, maxFiles)
}

// BuildReadRemoteFileCmd 构造远程日志增量读取命令（支持 .gz 解压与字节偏移读取，非 root 用户默认使用 sudo 免密模式）。
func BuildReadRemoteFileCmd(remotePath string, compressed bool, lastOffset int64, readLen int64) string {
	q := shellQuote(remotePath)
	if compressed {
		return fmt.Sprintf(`%s
if [ -n "$SUDO" ]; then
  $SUDO gzip -dc %s 2>/dev/null | head -c %d
else
  gzip -dc %s 2>/dev/null | head -c %d
fi`, sudoNonRootPreamble, q, maxChunkBytesPerRun, q, maxChunkBytesPerRun)
	}
	return fmt.Sprintf(`%s
if [ -n "$SUDO" ]; then
  $SUDO tail -c +%d %s 2>/dev/null | head -c %d
else
  tail -c +%d %s 2>/dev/null | head -c %d
fi`, sudoNonRootPreamble, lastOffset+1, q, readLen, lastOffset+1, q, readLen)
}

func discoverRemoteLogFiles(ctx context.Context, client *ssh.Client, targetPath string, recentDays int, cmdTimeout time.Duration) ([]remoteFileMeta, error) {
	if recentDays <= 0 {
		recentDays = 1
	}
	cutoffEpoch := time.Now().AddDate(0, 0, -recentDays).Unix()

	cmd := BuildDiscoverLogFilesCmd(targetPath, recentDays, maxFilesPerTaskRun)

	out, err := runSSHCommand(ctx, client, cmd, cmdTimeout)
	if err != nil && len(bytes.TrimSpace(out)) == 0 {
		return nil, fmt.Errorf("扫描远程目录 %s 日志文件失败: %w", targetPath, err)
	}

	var files []remoteFileMeta
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 4)
		if len(parts) != 4 {
			continue
		}
		size, _ := strconv.ParseInt(parts[1], 10, 64)
		mtime, _ := strconv.ParseInt(parts[2], 10, 64)
		if size <= 0 || mtime < cutoffEpoch {
			continue
		}
		fPath := parts[3]
		if _, vErr := NormalizeAndValidateRemoteDir(fPath); vErr != nil {
			continue
		}
		files = append(files, remoteFileMeta{
			Path:       fPath,
			Inode:      parts[0],
			Size:       size,
			ModTime:    mtime,
			Compressed: strings.HasSuffix(strings.ToLower(fPath), ".gz"),
		})
	}
	return files, nil
}

func (m *Manager) collectRemoteFile(ctx context.Context, client *ssh.Client, task model.SSHTaskRecord, meta remoteFileMeta, cmdTimeout time.Duration) (int, error) {
	fileID := fmt.Sprintf("inode:%s", meta.Inode)
	lastOffset, err := m.store.GetSSHCheckpoint(task.ID, meta.Path, fileID)
	if err != nil {
		return 0, err
	}

	var cmd string
	var newOffset int64

	if meta.Compressed {
		if lastOffset >= meta.Size && meta.Size > 0 {
			return 0, nil
		}
		cmd = BuildReadRemoteFileCmd(meta.Path, true, 0, maxChunkBytesPerRun)
		newOffset = meta.Size
	} else {
		if lastOffset > meta.Size {
			lastOffset = 0
		}
		if lastOffset == meta.Size {
			return 0, nil
		}
		readLen := meta.Size - lastOffset
		if readLen > maxChunkBytesPerRun {
			readLen = maxChunkBytesPerRun
		}
		cmd = BuildReadRemoteFileCmd(meta.Path, false, lastOffset, readLen)
		newOffset = lastOffset + readLen
	}

	out, err := runSSHCommand(ctx, client, cmd, cmdTimeout)
	if err != nil && len(out) == 0 {
		return 0, fmt.Errorf("读取远程文件 %s 失败: %w", meta.Path, err)
	}

	if len(out) > 0 && bytes.Count(out[:minInt(len(out), 512)], []byte{0}) > 8 {
		_ = m.store.SaveSSHCheckpoint(task.ID, meta.Path, fileID, newOffset, meta.ModTime)
		return 0, nil
	}

	inserted := 0
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), maxSingleRemoteLineLen)

	lineIdx := 0
	for scanner.Scan() {
		rawLine := strings.ReplaceAll(scanner.Text(), "\x00", "")
		if strings.TrimSpace(rawLine) == "" {
			continue
		}
		lineIdx++

		parsed := parser.Parse(rawLine, task.Host, meta.Path)
		fp := buildLineFingerprint(task.ID, meta.Path, meta.Inode, lastOffset, lineIdx, rawLine)
		nowStr := model.NowLocalTime()
		logTime := parsed.LogTime
		if logTime == "" {
			logTime = nowStr
		}

		entry := model.LogEntry{
			ReceivedAt:     nowStr,
			LogTime:        logTime,
			SourceIP:       task.Host,
			SourcePort:     task.Port,
			Protocol:       "SSH",
			Host:           parsed.Host,
			LogSource:      meta.Path,
			PID:            parsed.PID,
			Facility:       parsed.Facility,
			FacName:        parsed.FacName,
			Severity:       parsed.Severity,
			SevName:        parsed.SevName,
			Level:          parsed.Level,
			Message:        parsed.Message,
			RawContent:     rawLine,
			StructuredJSON: parsed.StructuredJSON,
			Fingerprint:    fp,
		}

		if _, ok, insErr := m.store.InsertLog(entry); insErr == nil && ok {
			inserted++
			_ = m.fileWriter.Write(entry)
		}
	}

	_ = m.store.SaveSSHCheckpoint(task.ID, meta.Path, fileID, newOffset, meta.ModTime)
	return inserted, nil
}

func runSSHCommand(ctx context.Context, client *ssh.Client, cmd string, timeout time.Duration) ([]byte, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer session.Close()

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr

	done := make(chan error, 1)
	go func() {
		done <- session.Run(cmd)
	}()

	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	select {
	case err := <-done:
		if err != nil && stdout.Len() == 0 {
			return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return stdout.Bytes(), nil
	case <-cmdCtx.Done():
		_ = session.Signal(ssh.SIGKILL)
		return nil, errors.New("远程 SSH 命令执行超时")
	}
}

func buildLineFingerprint(taskID int64, remotePath string, inode string, baseOffset int64, lineIdx int, line string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d|%s|%s|%d|%d|%s", taskID, remotePath, inode, baseOffset, lineIdx, line)
	return hex.EncodeToString(h.Sum(nil))
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
