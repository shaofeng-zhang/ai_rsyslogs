//go:build !windows

package tray

// Callbacks 定义托盘回调集合（非 Windows 平台占位）。
type Callbacks struct {
	OnShow            func()
	OnHide            func()
	IsAutoStart       func() bool
	OnToggleAutoStart func()
	OnQuit            func()
}

type Manager struct{}

func NewManager(cb Callbacks) *Manager { return &Manager{} }
func (m *Manager) Start(tooltip string) {}
func (m *Manager) Notify(title, body string) {}
func (m *Manager) Stop() {}
