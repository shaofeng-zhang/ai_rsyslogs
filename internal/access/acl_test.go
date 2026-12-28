package access

import "testing"

func TestControllerAllowAllAndCIDR(t *testing.T) {
	ctrl, err := NewController(nil, false)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !ctrl.IsAllowAll() {
		t.Fatalf("expected IsAllowAll() to be true when list is empty")
	}
	if ok, _ := ctrl.Allow("192.168.1.50"); !ok {
		t.Fatalf("expected IPv4 to be allowed in allow-all mode")
	}
	if ok, _ := ctrl.Allow("2001:db8::1"); ok {
		t.Fatalf("expected IPv6 to be rejected when enableIPv6 is false")
	}

	if err := ctrl.Update([]string{"192.168.1.10", "10.0.0.0/24"}, false); err != nil {
		t.Fatalf("unexpected update err: %v", err)
	}
	if ctrl.IsAllowAll() {
		t.Fatalf("expected IsAllowAll() to be false")
	}
	if ok, _ := ctrl.Allow("192.168.1.10"); !ok {
		t.Fatalf("expected exact IP to be allowed")
	}
	if ok, _ := ctrl.Allow("10.0.0.25"); !ok {
		t.Fatalf("expected CIDR IP to be allowed")
	}
	if ok, _ := ctrl.Allow("172.16.0.1"); ok {
		t.Fatalf("expected non-whitelisted IP to be rejected")
	}

	if err := ctrl.Update([]string{"2001:db8::/32"}, true); err != nil {
		t.Fatalf("expected IPv6 CIDR to succeed when enabled: %v", err)
	}
	if ok, _ := ctrl.Allow("2001:db8::99"); !ok {
		t.Fatalf("expected IPv6 within CIDR to be allowed")
	}
}
