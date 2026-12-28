package parser

import (
	"strings"
	"testing"
)

func TestParseFormatsRFC3164RFC5424ISOAndJSON(t *testing.T) {
	// JSON 日志
	p1 := Parse(`{"level":"err","host":"api-01","service":"gateway","message":"timeout"}`, "127.0.0.1", "tcp")
	if p1.Level != "ERROR" || p1.Host != "api-01" || p1.LogSource != "gateway" {
		t.Fatalf("unexpected JSON parse result: %+v", p1)
	}

	// RFC3164 Syslog
	p2 := Parse(`<34>Dec 28 03:15:01 web-01 sshd[1234]: Failed password for invalid user admin from 192.168.1.99 port 55221 ssh2`, "192.168.1.10", "udp")
	if p2.Facility != 4 || p2.FacName != "auth" || p2.Severity != 2 || p2.SevName != "CRIT" || p2.Level != "ERROR" {
		t.Fatalf("unexpected RFC3164 PRI parse: %+v", p2)
	}
	if p2.Host != "web-01" || p2.LogSource != "sshd" || p2.PID != "1234" {
		t.Fatalf("unexpected RFC3164 fields: %+v", p2)
	}

	// RFC5424 Syslog
	p3 := Parse(`<165>1 2026-12-28T03:15:02Z db-01 postgres 8821 ID47 - Out of memory: Killed process 8821 (postgres)`, "10.0.0.5", "tcp")
	if p3.Host != "db-01" || p3.LogSource != "postgres" || p3.PID != "8821" || p3.Severity != 5 {
		t.Fatalf("unexpected RFC5424 fields: %+v", p3)
	}
	if !strings.Contains(p3.Message, "Out of memory") {
		t.Fatalf("unexpected RFC5424 message: %q", p3.Message)
	}

	// 现代 ISO 时间戳 rsyslog 格式
	p4 := Parse(`2026-12-28T09:12:00+08:00 app-02 kernel: Out of memory: Killed process 9001`, "10.0.0.6", "ssh-pull")
	if p4.Host != "app-02" || p4.LogSource != "kernel" || p4.Level != "ERROR" {
		t.Fatalf("unexpected ISO rsyslog parse: %+v", p4)
	}

	// 无法识别级别时保留原文且固定为 UNKNOWN
	p5 := Parse(`just some unstructured message without severity`, "10.0.0.5", "tcp")
	if p5.Level != "UNKNOWN" || p5.Message != "just some unstructured message without severity" {
		t.Fatalf("unexpected UNKNOWN fallback result: %+v", p5)
	}
}
