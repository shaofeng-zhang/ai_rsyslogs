//go:build !windows

package autostart

// Apply 非 Windows 平台占位实现。
func Apply(enabled bool, minimized bool) error {
	return nil
}

// IsEnabled 非 Windows 平台返回 false。
func IsEnabled() bool {
	return false
}
