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

	// 验证非 root 用户默认启用免密 sudo 读取日志命令构造
	testDirCmd := BuildTestDirReadableCmd("/var/log")
	if !strings.Contains(testDirCmd, `SUDO="sudo -n"`) || !strings.Contains(testDirCmd, `$SUDO test -r`) {
		t.Fatalf("expected passwordless sudo readability check in BuildTestDirReadableCmd: %s", testDirCmd)
	}
	discCmd := BuildDiscoverLogFilesCmd("/var/log", 3, 200)
	if !strings.Contains(discCmd, `SUDO="sudo -n"`) || !strings.Contains(discCmd, `$SUDO find`) {
		t.Fatalf("expected passwordless sudo find in BuildDiscoverLogFilesCmd: %s", discCmd)
	}
	readPlain := BuildReadRemoteFileCmd("/var/log/secure", false, 100, 4096)
	if !strings.Contains(readPlain, `$SUDO tail -c +101`) {
		t.Fatalf("expected passwordless sudo tail in BuildReadRemoteFileCmd: %s", readPlain)
	}
	readGz := BuildReadRemoteFileCmd("/var/log/messages-20261230.gz", true, 0, 4096)
	if !strings.Contains(readGz, `$SUDO gzip -dc`) {
		t.Fatalf("expected passwordless sudo gzip in BuildReadRemoteFileCmd: %s", readGz)
	}
	pullAuth := BuildPullLogsScript("auth", 50)
	if !strings.Contains(pullAuth, `$SUDO test -r /var/log/secure`) || !strings.Contains(pullAuth, `SUDO="sudo -n"`) {
		t.Fatalf("expected passwordless sudo test -r in BuildPullLogsScript: %s", pullAuth)
	}
}
