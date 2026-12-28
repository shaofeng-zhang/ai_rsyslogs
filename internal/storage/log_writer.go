package storage

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"supool_rsyslogs/internal/model"
)

// FileLogWriter 负责将收集到的日志按来源 IP 建立子目录并按日落盘，例如 logs/192.168.1.10/2026-12-28.log。
// 同时支持开关控制、单文件大小轮转（MB）、总容量上限（GB）、按天清理以及归档列表/安全下载。
type FileLogWriter struct {
	mu             sync.Mutex
	enabled        bool
	baseDir        string
	maxFileSizeMB  int
	maxTotalSizeGB int
	retentionDays  int
	writeCounter   uint64
}

// NewFileLogWriter 创建基于来源 IP 分目录的日志文件写入器。
func NewFileLogWriter(baseDir string, enabled bool, maxFileSizeMB int, maxTotalSizeGB int, retentionDays int) *FileLogWriter {
	if maxFileSizeMB <= 0 {
		maxFileSizeMB = model.DefaultMaxFileSizeMB
	}
	if maxTotalSizeGB <= 0 {
		maxTotalSizeGB = model.DefaultMaxTotalLogSizeGB
	}
	if retentionDays <= 0 {
		retentionDays = model.DefaultRetentionDays
	}
	return &FileLogWriter{
		enabled:        enabled,
		baseDir:        baseDir,
		maxFileSizeMB:  maxFileSizeMB,
		maxTotalSizeGB: maxTotalSizeGB,
		retentionDays:  retentionDays,
	}
}

// BaseDir 返回当前日志归档根目录。
func (w *FileLogWriter) BaseDir() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.baseDir
}

// UpdatePolicy 动态更新日志落盘开关、目录、单文件上限、全部日志存储上限（GB）与保留天数。
func (w *FileLogWriter) UpdatePolicy(baseDir string, enabled bool, maxFileSizeMB int, maxTotalSizeGB int, retentionDays int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.enabled = enabled
	if strings.TrimSpace(baseDir) != "" {
		w.baseDir = baseDir
	}
	if maxFileSizeMB > 0 {
		w.maxFileSizeMB = maxFileSizeMB
	}
	if maxTotalSizeGB > 0 {
		w.maxTotalSizeGB = maxTotalSizeGB
	}
	if retentionDays > 0 {
		w.retentionDays = retentionDays
	}
}

// Write 将单条日志追加写入 logs/<source_ip>/<YYYY-MM-DD>.log，必要时按大小切分。
func (w *FileLogWriter) Write(entry model.LogEntry) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.enabled || strings.TrimSpace(w.baseDir) == "" {
		return nil
	}

	safeIP := sanitizeIPDir(entry.SourceIP)
	ipDir := filepath.Join(w.baseDir, safeIP)
	if err := os.MkdirAll(ipDir, 0750); err != nil {
		return fmt.Errorf("创建来源 IP 日志目录失败: %w", err)
	}

	dateName := time.Now().Format("2006-01-02")
	logPath := filepath.Join(ipDir, dateName+".log")

	if info, err := os.Stat(logPath); err == nil {
		limitBytes := int64(w.maxFileSizeMB) * 1024 * 1024
		if info.Size() >= limitBytes {
			rotatedPath := filepath.Join(ipDir, fmt.Sprintf("%s_%s.log", dateName, time.Now().Format("150405")))
			_ = os.Rename(logPath, rotatedPath)
		}
	}

	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return fmt.Errorf("打开日志文件失败: %w", err)
	}
	defer f.Close()

	line := fmt.Sprintf("[%s] [%s] [%s:%d] [host=%s] [source=%s] [%s] %s\n",
		entry.ReceivedAt,
		entry.Protocol,
		entry.SourceIP,
		entry.SourcePort,
		entry.Host,
		entry.LogSource,
		entry.Level,
		entry.RawContent,
	)
	_, err = f.WriteString(line)
	if err == nil {
		w.writeCounter++
		if w.writeCounter%200 == 0 {
			go func() {
				_ = w.EnforceTotalSizeLimit()
			}()
		}
	}
	return err
}

// ListArchiveFiles 列出归档目录（含各来源 IP 子目录）下全部 .log 文件，按修改时间倒序排列。
func (w *FileLogWriter) ListArchiveFiles() []model.ArchiveFileInfo {
	w.mu.Lock()
	baseDir := w.baseDir
	w.mu.Unlock()

	list := []model.ArchiveFileInfo{}
	if strings.TrimSpace(baseDir) == "" {
		return list
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		absBase = baseDir
	}

	_ = filepath.WalkDir(absBase, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d == nil || d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(d.Name()), ".log") {
			return nil
		}
		info, statErr := d.Info()
		if statErr != nil {
			return nil
		}
		rel, err := filepath.Rel(absBase, path)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		sourceIP := "-"
		if parts := strings.Split(relSlash, "/"); len(parts) > 1 {
			sourceIP = parts[0]
		}
		list = append(list, model.ArchiveFileInfo{
			RelPath:  relSlash,
			SourceIP: sourceIP,
			Name:     d.Name(),
			Size:     info.Size(),
			ModTime:  info.ModTime().Format("2006-01-02 15:04:05"),
		})
		return nil
	})

	sort.Slice(list, func(i, j int) bool {
		if list[i].ModTime != list[j].ModTime {
			return list[i].ModTime > list[j].ModTime
		}
		return list[i].RelPath > list[j].RelPath
	})
	return list
}

// ReadArchiveFile 安全读取归档目录下的 .log 文件，严格阻止路径穿越。
func (w *FileLogWriter) ReadArchiveFile(relPath string) (string, []byte, error) {
	w.mu.Lock()
	baseDir := w.baseDir
	w.mu.Unlock()

	cleaned := filepath.Clean(strings.TrimSpace(relPath))
	if cleaned == "" || cleaned == "." || strings.Contains(cleaned, "..") || filepath.IsAbs(cleaned) {
		return "", nil, errors.New("无效的归档文件路径")
	}
	if !strings.HasSuffix(strings.ToLower(cleaned), ".log") {
		return "", nil, errors.New("仅允许下载 .log 归档文件")
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", nil, err
	}
	full := filepath.Join(absBase, cleaned)
	absFull, err := filepath.Abs(full)
	if err != nil {
		return "", nil, err
	}
	if !strings.HasPrefix(absFull, absBase+string(filepath.Separator)) {
		return "", nil, errors.New("禁止访问归档目录以外的路径")
	}
	data, err := os.ReadFile(absFull)
	if err != nil {
		return "", nil, err
	}
	downloadName := strings.ReplaceAll(filepath.ToSlash(cleaned), "/", "_")
	return downloadName, data, nil
}

// CleanupExpired 清理超过保留天数的历史日志文件，并强制执行全部日志存储上限。
func (w *FileLogWriter) CleanupExpired() error {
	w.mu.Lock()
	baseDir := w.baseDir
	retentionDays := w.retentionDays
	w.mu.Unlock()

	if retentionDays > 0 && baseDir != "" {
		cutoff := time.Now().AddDate(0, 0, -retentionDays)
		_ = filepath.WalkDir(baseDir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d == nil || d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(strings.ToLower(d.Name()), ".log") {
				return nil
			}
			info, statErr := d.Info()
			if statErr != nil {
				return nil
			}
			if info.ModTime().Before(cutoff) {
				_ = os.Remove(path)
			}
			return nil
		})
	}
	return w.EnforceTotalSizeLimit()
}

// EnforceTotalSizeLimit 检查日志目录总占用空间，若超过设置的全部日志存储上限（GB），按修改时间从旧到新清理历史日志文件。
func (w *FileLogWriter) EnforceTotalSizeLimit() error {
	w.mu.Lock()
	baseDir := w.baseDir
	maxTotalGB := w.maxTotalSizeGB
	w.mu.Unlock()

	if maxTotalGB <= 0 || baseDir == "" {
		return nil
	}
	limitBytes := int64(maxTotalGB) * 1024 * 1024 * 1024

	type logFileItem struct {
		path    string
		size    int64
		modTime time.Time
	}
	var files []logFileItem
	var totalBytes int64

	_ = filepath.WalkDir(baseDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(d.Name()), ".log") {
			return nil
		}
		info, statErr := d.Info()
		if statErr != nil {
			return nil
		}
		files = append(files, logFileItem{
			path:    path,
			size:    info.Size(),
			modTime: info.ModTime(),
		})
		totalBytes += info.Size()
		return nil
	})

	if totalBytes <= limitBytes || len(files) <= 1 {
		return nil
	}

	sort.Slice(files, func(i, j int) bool {
		return files[i].modTime.Before(files[j].modTime)
	})

	for i := 0; i < len(files)-1 && totalBytes > limitBytes; i++ {
		if err := os.Remove(files[i].path); err == nil {
			totalBytes -= files[i].size
		}
	}
	return nil
}

// sanitizeIPDir 严格校验来源 IP 并转换为安全的目录名，杜绝路径穿越。
func sanitizeIPDir(ipStr string) string {
	cleaned := strings.TrimSpace(ipStr)
	if addr, err := netip.ParseAddr(cleaned); err == nil {
		unmapped := addr.Unmap().String()
		return strings.ReplaceAll(unmapped, ":", "_")
	}
	var b strings.Builder
	for _, r := range cleaned {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	res := strings.Trim(b.String(), ".")
	if res == "" || res == "." || res == ".." {
		return "unknown"
	}
	return res
}
