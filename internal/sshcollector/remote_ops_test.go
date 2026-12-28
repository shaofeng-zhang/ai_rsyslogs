package sshcollector

import (
	"strings"
	"testing"
)

func TestRemoteInspectParserAndForwardScript(t *testing.T) {
	raw := `===RSYSLOG_SVC===
rsyslog=active
journald=active
rsyslog_remote=*.* @@192.168.1.100:514;
var_log_size=128M
===RECENT_LOG===
Dec 28 03:00:01 node1 systemd[1]: Started Session 12.
===END===`
	rs, jd, rules, size, prev, ok := ParseRemoteInspectOutput(raw)
	if rs != "active" || jd != "active" || rules != "*.* @@192.168.1.100:514" || size != "128M" || !ok || prev == "" {
		t.Fatalf("unexpected remote parse result: rs=%s jd=%s rules=%s size=%s ok=%v prev=%q", rs, jd, rules, size, ok, prev)
	}

	script, err := BuildConfigureForwardScript("192.168.1.100", 514, "tcp")
	if err != nil || !strings.Contains(script, "*.* @@192.168.1.100:514") || !strings.Contains(script, "99-supool-rsyslogs-forward.conf") {
		t.Fatalf("unexpected forward script: err=%v script=%s", err, script)
	}
	if _, err := BuildConfigureForwardScript("bad host; rm -rf /", 514, "tcp"); err == nil {
		t.Fatalf("expected invalid target host to be rejected")
	}

	normDirs, err := NormalizeAndValidateRemoteDir("/var/log; /var/log/nginx/")
	if err != nil || normDirs != "/var/log\n/var/log/nginx" {
		t.Fatalf("unexpected normalized dirs: %q err=%v", normDirs, err)
	}
	if _, err := NormalizeAndValidateRemoteDir("/var/log/../etc"); err == nil {
		t.Fatalf("expected path traversal dir to be rejected")
	}
}
