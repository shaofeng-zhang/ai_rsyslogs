package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"supool_rsyslogs/internal/model"
	"supool_rsyslogs/internal/webview2"
)

func TestMergedEndToEndSyslogArchiveAIAndExport(t *testing.T) {
	tmpDir := t.TempDir()
	dataDir := filepath.Join(tmpDir, "data")
	app := NewApp(false, true, dataDir, webview2.Info{Available: true, Mode: "headless"})
	if err := app.Init(context.Background()); err != nil {
		t.Fatalf("app.Init failed: %v", err)
	}
	defer app.shutdown(context.Background())

	// 分配随机非特权空闲 UDP/TCP 端口验证真实收包链路
	udpProbe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpPort := udpProbe.LocalAddr().(*net.UDPAddr).Port
	_ = udpProbe.Close()

	tcpProbe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpPort := tcpProbe.Addr().(*net.TCPAddr).Port
	_ = tcpProbe.Close()

	cfg := model.DefaultAppSettings()
	cfg.TCPHost = "127.0.0.1"
	cfg.TCPPort = tcpPort
	cfg.UDPHost = "127.0.0.1"
	cfg.UDPPort = udpPort
	cfg.LogDir = filepath.Join(tmpDir, "logs")
	cfg.ArchiveToFile = true

	if err := app.SaveAppSettings(cfg, true); err != nil {
		t.Fatalf("SaveAppSettings failed: %v", err)
	}

	// 发送 UDP 自检包 & TCP 异常告警日志
	if err := app.SendTestSyslog("udp", "SUPOOL UDP test packet"); err != nil {
		t.Fatalf("SendTestSyslog UDP failed: %v", err)
	}
	tcpConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort), 2*time.Second)
	if err != nil {
		t.Fatalf("TCP dial failed: %v", err)
	}
	_, _ = tcpConn.Write([]byte("<38>Dec 28 03:20:00 web-01 sshd[900]: Failed password for root from 10.1.2.3 port 4421 ssh2\n"))
	_, _ = tcpConn.Write([]byte("<10>Dec 28 03:20:02 web-01 kernel: Out of memory: Killed process 2048 (java)\n"))
	_ = tcpConn.Close()

	deadline := time.Now().Add(3 * time.Second)
	var pageRes model.LogPageResult
	for time.Now().Before(deadline) {
		pageRes, _ = app.QueryLogs(model.LogQuery{Severity: -1, MaxSev: -1, Page: 1, PageSize: 20})
		if pageRes.Total >= 3 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if pageRes.Total < 3 {
		t.Fatalf("expected >= 3 stored logs from UDP+TCP, got %d", pageRes.Total)
	}

	// 验证按来源 IP 分目录归档文件已生成且可安全读取
	archives := app.ListArchiveFiles()
	if len(archives) == 0 {
		t.Fatalf("expected archived log files to be created")
	}
	if _, data, err := app.ReadArchiveFile(archives[0].RelPath); err != nil || !strings.Contains(string(data), "Failed password") {
		t.Fatalf("expected archive content, err=%v", err)
	}

	// 通过 REST API 验证 AI 离线分析、历史报告查询、CSV/DOCX 导出与数据库热备份
	webSrv := newWebServer(app, nil)
	ids := make([]int64, 0, len(pageRes.Items))
	for _, it := range pageRes.Items {
		ids = append(ids, it.ID)
	}

	reqBody, _ := json.Marshal(model.AIAnalysisRequest{
		LogIDs:   ids,
		Question: "分析安全攻击与内存异常",
		Mode:     "offline",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/ai/analyze", bytes.NewReader(reqBody))
	rr := httptest.NewRecorder()
	webSrv.handleAIAnalyze(rr, req)

	var aiResp struct {
		OK     bool                 `json:"ok"`
		Report model.AIReportRecord `json:"report"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &aiResp); err != nil || !aiResp.OK {
		t.Fatalf("handleAIAnalyze failed: %s", rr.Body.String())
	}
	if aiResp.Report.RiskLevel != "HIGH" || len(aiResp.Report.Findings) < 2 {
		t.Fatalf("expected HIGH risk with >=2 findings, got: %+v", aiResp.Report)
	}

	// 验证 Word (.docx) 导出返回合法 ZIP 魔数 PK
	docxReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/logs/export?format=docx&ids=%d", ids[0]), nil)
	docxRR := httptest.NewRecorder()
	webSrv.handleLogsExport(docxRR, docxReq)
	if docxRR.Code != http.StatusOK || !bytes.HasPrefix(docxRR.Body.Bytes(), []byte("PK")) {
		t.Fatalf("expected valid docx zip stream, code=%d len=%d", docxRR.Code, docxRR.Body.Len())
	}

	// 验证 CSV 批量导入 SSH 主机
	imported, skipped, err := app.ImportSSHTasksCSVText("生产组,web-01,10.0.0.11,22,root,password,secret123,/var/log,60,1,否,测试节点")
	if err != nil || imported != 1 || len(skipped) != 0 {
		t.Fatalf("ImportSSHTasksCSVText failed: imported=%d skipped=%v err=%v", imported, skipped, err)
	}

	// 验证数据库热备份
	backupBytes, backupName, err := app.BackupDatabaseBytes()
	if err != nil || len(backupBytes) == 0 || !strings.HasSuffix(backupName, ".db") {
		t.Fatalf("BackupDatabaseBytes failed: err=%v name=%s len=%d", err, backupName, len(backupBytes))
	}
}
