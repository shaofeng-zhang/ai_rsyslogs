package collector

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"supool_rsyslogs/internal/access"
	"supool_rsyslogs/internal/model"
	"supool_rsyslogs/internal/parser"
	"supool_rsyslogs/internal/storage"
)

const (
	maxConcurrentTCPConns = 128
	tcpReadIdleTimeout    = 30 * time.Second
	ingestQueueCapacity   = 4096
)

// StatusSnapshot 汇总本地 TCP/UDP Rsyslog 接收服务的实时状态。
type StatusSnapshot struct {
	Running       bool
	TCPRunning    bool
	TCPAddr       string
	TCPError      string
	UDPRunning    bool
	UDPAddr       string
	UDPError      string
	StartedAt     string
	ReceivedCount int64
}

// Server 管理 TCP 与 UDP 日志接收监听、访问控制、一键测试发包与异步落盘。
type Server struct {
	store      *storage.Store
	fileWriter *storage.FileLogWriter
	acl        *access.Controller

	mu         sync.RWMutex
	tcpLn      net.Listener
	udpConn    *net.UDPConn
	tcpAddr    string
	udpAddr    string
	tcpRunning bool
	udpRunning bool
	tcpErr     string
	udpErr     string
	startedAt  string
	received   atomic.Int64

	cancel  context.CancelFunc
	wg      sync.WaitGroup
	queue   chan model.LogEntry
	tcpSema chan struct{}
}

// NewServer 创建 TCP/UDP 日志收集服务。
func NewServer(store *storage.Store, fileWriter *storage.FileLogWriter, acl *access.Controller) *Server {
	return &Server{
		store:      store,
		fileWriter: fileWriter,
		acl:        acl,
		queue:      make(chan model.LogEntry, ingestQueueCapacity),
		tcpSema:    make(chan struct{}, maxConcurrentTCPConns),
	}
}

// Start 根据当前配置启动 TCP/UDP 监听以及日志落盘工作协程。
func (s *Server) Start(cfg model.AppSettings) error {
	s.Stop()

	if !cfg.TCPEnabled && !cfg.UDPEnabled {
		return errors.New("请至少启用 TCP 或 UDP 监听协议")
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	s.cancel = cancel
	s.tcpErr = ""
	s.udpErr = ""
	s.tcpAddr = ""
	s.udpAddr = ""
	s.tcpRunning = false
	s.udpRunning = false
	s.mu.Unlock()

	if s.acl.IsAllowAll() {
		s.store.RecordAudit("ACL", "未配置允许访问的客户端白名单：当前默认允许全部 IPv4 客户端写入日志（IPv6 需显式启用）。")
	}

	s.wg.Add(1)
	go s.ingestWorker(ctx)

	if cfg.TCPEnabled {
		addr := net.JoinHostPort(cfg.TCPHost, strconv.Itoa(cfg.TCPPort))
		network := "tcp4"
		if cfg.EnableIPv6 {
			network = "tcp"
		}
		ln, err := net.Listen(network, addr)
		if err != nil {
			s.mu.Lock()
			s.tcpErr = formatBindError("TCP", cfg.TCPPort, err)
			s.mu.Unlock()
		} else {
			s.mu.Lock()
			s.tcpLn = ln
			s.tcpAddr = ln.Addr().String()
			s.tcpRunning = true
			s.mu.Unlock()
			s.wg.Add(1)
			go s.serveTCP(ctx, ln)
		}
	}

	if cfg.UDPEnabled {
		addr := net.JoinHostPort(cfg.UDPHost, strconv.Itoa(cfg.UDPPort))
		network := "udp4"
		if cfg.EnableIPv6 {
			network = "udp"
		}
		udpAddr, err := net.ResolveUDPAddr(network, addr)
		if err != nil {
			s.mu.Lock()
			s.udpErr = fmt.Sprintf("UDP 地址解析 %s 失败: %v", addr, err)
			s.mu.Unlock()
		} else {
			conn, err := net.ListenUDP(network, udpAddr)
			if err != nil {
				s.mu.Lock()
				s.udpErr = formatBindError("UDP", cfg.UDPPort, err)
				s.mu.Unlock()
			} else {
				s.mu.Lock()
				s.udpConn = conn
				s.udpAddr = conn.LocalAddr().String()
				s.udpRunning = true
				s.mu.Unlock()
				s.wg.Add(1)
				go s.serveUDP(ctx, conn)
			}
		}
	}

	s.mu.Lock()
	running := s.tcpRunning || s.udpRunning
	if running {
		s.startedAt = model.NowLocalTime()
	}
	tcpErr, udpErr := s.tcpErr, s.udpErr
	s.mu.Unlock()

	if !running {
		var errs []string
		if udpErr != "" {
			errs = append(errs, udpErr)
		}
		if tcpErr != "" {
			errs = append(errs, tcpErr)
		}
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "；"))
		}
		return errors.New("本地 Rsyslog 服务启动失败")
	}
	return nil
}

func formatBindError(proto string, port int, err error) string {
	msg := err.Error()
	low := strings.ToLower(msg)
	if port < 1024 && (strings.Contains(low, "permission denied") || strings.Contains(low, "access is denied")) {
		return fmt.Sprintf("%s %d 端口绑定权限不足（特权端口需管理员/root 权限，或在系统设置中改为 1514 等非特权端口）: %s", proto, port, msg)
	}
	return fmt.Sprintf("%s %d 监听失败: %s", proto, port, msg)
}

// Stop 优雅停止 TCP/UDP 监听并等待工作协程退出。
func (s *Server) Stop() {
	s.mu.Lock()
	cancel := s.cancel
	tcpLn := s.tcpLn
	udpConn := s.udpConn
	s.cancel = nil
	s.tcpLn = nil
	s.udpConn = nil
	s.tcpRunning = false
	s.udpRunning = false
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
	s.wg.Wait()
}

// Status 返回当前 TCP 与 UDP 服务的完整运行状态快照。
func (s *Server) Status() StatusSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return StatusSnapshot{
		Running:       s.tcpRunning || s.udpRunning,
		TCPRunning:    s.tcpRunning,
		TCPAddr:       s.tcpAddr,
		TCPError:      s.tcpErr,
		UDPRunning:    s.udpRunning,
		UDPAddr:       s.udpAddr,
		UDPError:      s.udpErr,
		StartedAt:     s.startedAt,
		ReceivedCount: s.received.Load(),
	}
}

// SendTestSyslog 向当前已启动的本地 UDP 或 TCP 监听端口发送测试 Syslog 数据包，用于自检 514 接收链路。
func (s *Server) SendTestSyslog(protocol string, message string) error {
	st := s.Status()
	if !st.Running {
		return errors.New("本地 Rsyslog 服务尚未启动")
	}
	if strings.TrimSpace(message) == "" {
		message = "SUPOOL_Rsyslogs 514 端口本地日志服务自检消息"
	}
	nowRFC := time.Now().Format(time.Stamp)
	payload := fmt.Sprintf("<134>%s localhost supool-selftest[514]: %s\n", nowRFC, message)

	proto := strings.ToLower(strings.TrimSpace(protocol))
	if proto == "tcp" || (!st.UDPRunning && st.TCPRunning) {
		if !st.TCPRunning {
			return errors.New("TCP 监听未启动")
		}
		target := replaceAnyHostWithLoopback(st.TCPAddr)
		conn, err := net.DialTimeout("tcp", target, 3*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		_, err = conn.Write([]byte(payload))
		return err
	}
	if !st.UDPRunning {
		return errors.New("UDP 监听未启动")
	}
	target := replaceAnyHostWithLoopback(st.UDPAddr)
	conn, err := net.DialTimeout("udp", target, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(payload))
	return err
}

func replaceAnyHostWithLoopback(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

func (s *Server) serveTCP(ctx context.Context, ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}

		select {
		case s.tcpSema <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { <-s.tcpSema }()
			s.handleTCPConn(ctx, c)
		}(conn)
	}
}

func (s *Server) handleTCPConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	sourceIP, sourcePort := splitAddr(conn.RemoteAddr())
	allowed, _ := s.acl.Allow(sourceIP)
	if !allowed {
		return
	}

	reader := bufio.NewReaderSize(conn, model.MaxLogPacketSizeBytes)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		_ = conn.SetReadDeadline(time.Now().Add(tcpReadIdleTimeout))
		line, err := readBoundedLine(reader, model.MaxLogPacketSizeBytes)
		if len(line) > 0 {
			s.enqueueRawLog("TCP", sourceIP, sourcePort, line)
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return
			}
			return
		}
	}
}

func readBoundedLine(r *bufio.Reader, maxBytes int) (string, error) {
	var buf []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if len(frag) > 0 && len(buf) < maxBytes {
			remain := maxBytes - len(buf)
			if len(frag) > remain {
				buf = append(buf, frag[:remain]...)
			} else {
				buf = append(buf, frag...)
			}
		}
		if err != nil {
			return sanitizeControlChars(string(buf)), err
		}
		if !isPrefix {
			return sanitizeControlChars(string(buf)), nil
		}
	}
}

func (s *Server) serveUDP(ctx context.Context, conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, model.MaxLogPacketSizeBytes)

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n <= 0 || remoteAddr == nil {
			continue
		}

		sourceIP := remoteAddr.IP.String()
		sourcePort := remoteAddr.Port
		allowed, _ := s.acl.Allow(sourceIP)
		if !allowed {
			continue
		}

		payload := sanitizeControlChars(string(buf[:n]))
		lines := strings.Split(strings.ReplaceAll(payload, "\r\n", "\n"), "\n")
		for _, line := range lines {
			if strings.TrimSpace(line) == "" {
				continue
			}
			s.enqueueRawLog("UDP", sourceIP, sourcePort, line)
		}
	}
}

func (s *Server) enqueueRawLog(protocol string, sourceIP string, sourcePort int, rawLine string) {
	parsed := parser.Parse(rawLine, sourceIP, strings.ToLower(protocol)+"-syslog")
	nowStr := model.NowLocalTime()
	logTime := parsed.LogTime
	if logTime == "" {
		logTime = nowStr
	}
	entry := model.LogEntry{
		ReceivedAt:     nowStr,
		LogTime:        logTime,
		SourceIP:       sourceIP,
		SourcePort:     sourcePort,
		Protocol:       protocol,
		Host:           parsed.Host,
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
	}

	select {
	case s.queue <- entry:
	default:
	}
}

func (s *Server) ingestWorker(ctx context.Context) {
	defer s.wg.Done()
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case entry := <-s.queue:
					s.persistEntry(entry)
				default:
					return
				}
			}
		case entry := <-s.queue:
			s.persistEntry(entry)
		}
	}
}

func (s *Server) persistEntry(entry model.LogEntry) {
	if _, inserted, err := s.store.InsertLog(entry); err == nil && inserted {
		s.received.Add(1)
	}
	_ = s.fileWriter.Write(entry)
}

func splitAddr(addr net.Addr) (string, int) {
	if addr == nil {
		return "unknown", 0
	}
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String(), 0
	}
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func sanitizeControlChars(s string) string {
	return strings.ReplaceAll(s, "\x00", "")
}
