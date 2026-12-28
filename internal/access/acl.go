package access

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

// Controller 管理允许写入日志的客户端 IP 与 CIDR 网段访问控制。
type Controller struct {
	mu         sync.RWMutex
	allowAll   bool
	enableIPv6 bool
	exactAddrs map[netip.Addr]struct{}
	prefixes   []netip.Prefix
	rawEntries []string
}

// NewController 根据配置列表和 IPv6 开关创建访问控制器。
func NewController(entries []string, enableIPv6 bool) (*Controller, error) {
	c := &Controller{}
	if err := c.Update(entries, enableIPv6); err != nil {
		return nil, err
	}
	return c, nil
}

// Update 校验并原子更新允许列表与 IPv6 策略。
func (c *Controller) Update(entries []string, enableIPv6 bool) error {
	exact := make(map[netip.Addr]struct{})
	var prefixes []netip.Prefix
	var cleaned []string

	for _, raw := range entries {
		item := strings.TrimSpace(raw)
		if item == "" || strings.HasPrefix(item, "#") {
			continue
		}
		if strings.Contains(item, "/") {
			pfx, err := netip.ParsePrefix(item)
			if err != nil {
				return fmt.Errorf("无效的 CIDR 网段 %q: %w", item, err)
			}
			addr := pfx.Addr().Unmap()
			if addr.Is6() && !enableIPv6 {
				return fmt.Errorf("网段 %q 为 IPv6，请先在设置中显式启用 IPv6 支持", item)
			}
			prefixes = append(prefixes, pfx.Masked())
			cleaned = append(cleaned, pfx.Masked().String())
		} else {
			addr, err := netip.ParseAddr(item)
			if err != nil {
				return fmt.Errorf("无效的客户端 IP 地址 %q: %w", item, err)
			}
			addr = addr.Unmap()
			if addr.Is6() && !enableIPv6 {
				return fmt.Errorf("地址 %q 为 IPv6，请先在设置中显式启用 IPv6 支持", item)
			}
			exact[addr] = struct{}{}
			cleaned = append(cleaned, addr.String())
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.exactAddrs = exact
	c.prefixes = prefixes
	c.enableIPv6 = enableIPv6
	c.allowAll = len(cleaned) == 0
	c.rawEntries = cleaned
	return nil
}

// IsAllowAll 返回当前是否处于“未配置白名单 -> 默认允许全部客户端”模式。
func (c *Controller) IsAllowAll() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.allowAll
}

// Allow 检查来源 IP 字符串是否被允许写入日志，返回是否允许以及拒绝原因。
func (c *Controller) Allow(ipStr string) (bool, string) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false, fmt.Sprintf("非法来源 IP: %s", ipStr)
	}
	addr = addr.Unmap()

	c.mu.RLock()
	defer c.mu.RUnlock()

	if addr.Is6() && !c.enableIPv6 {
		return false, "IPv6 访问未启用，已拒绝该 IPv6 客户端"
	}

	if c.allowAll {
		return true, ""
	}

	if _, ok := c.exactAddrs[addr]; ok {
		return true, ""
	}
	for _, pfx := range c.prefixes {
		if pfx.Contains(addr) {
			return true, ""
		}
	}
	return false, "来源 IP 不在允许访问的客户端白名单中"
}
