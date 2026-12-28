//go:build windows

package autostart

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	valueName  = "SUPOOL_Rsyslogs"
)

// Apply 根据开关更新 Windows 当前用户的开机自启动注册表项。
func Apply(enabled bool, minimized bool) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("打开 Windows 启动项注册表失败: %w", err)
	}
	defer key.Close()

	if !enabled {
		err := key.DeleteValue(valueName)
		if err != nil && err != registry.ErrNotExist {
			return fmt.Errorf("移除 Windows 开机自启动项失败: %w", err)
		}
		return nil
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("获取程序可执行文件路径失败: %w", err)
	}
	cmd := fmt.Sprintf(`"%s"`, exePath)
	if minimized {
		cmd += " --minimized"
	}

	if err := key.SetStringValue(valueName, cmd); err != nil {
		return fmt.Errorf("写入 Windows 开机自启动项失败: %w", err)
	}
	return nil
}

// IsEnabled 查询当前 Windows 注册表中是否已启用开机自启动。
func IsEnabled() bool {
	key, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()

	val, _, err := key.GetStringValue(valueName)
	if err != nil {
		return false
	}
	return strings.TrimSpace(val) != ""
}
