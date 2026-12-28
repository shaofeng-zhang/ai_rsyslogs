//go:build !windows

package webview2

// Info 描述 WebView2 运行环境信息（非 Windows 平台占位）。
type Info struct {
	Available   bool   `json:"available"`
	Mode        string `json:"mode"`
	Version     string `json:"version"`
	BrowserPath string `json:"browserPath"`
	Source      string `json:"source"`
}

func Detect(customPath string) Info {
	return Info{Available: true, Mode: "native", Version: "non-windows", Source: "non-windows"}
}

func EnsureReady(customPath string) (Info, bool) {
	return Detect(customPath), true
}
