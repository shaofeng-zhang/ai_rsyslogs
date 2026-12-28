package main

import (
	"context"
	"embed"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"supool_rsyslogs/internal/model"
	"supool_rsyslogs/internal/webview2"
)

//go:embed all:frontend/dist
var assets embed.FS

type cliOptions struct {
	startMinimized bool
	headless       bool
	listenAddr     string
	dataDir        string
	webview2Path   string
}

func parseCLIArgs(args []string) cliOptions {
	opts := cliOptions{
		listenAddr: "127.0.0.1:8514",
	}
	for i := 1; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		low := strings.ToLower(arg)
		switch {
		case low == "--minimized" || low == "-minimized":
			opts.startMinimized = true
		case low == "--headless" || low == "-headless":
			opts.headless = true
		case low == "-listen" || low == "--listen":
			if i+1 < len(args) {
				opts.listenAddr = strings.TrimSpace(args[i+1])
				i++
			}
		case strings.HasPrefix(low, "-listen="):
			opts.listenAddr = strings.TrimSpace(arg[len("-listen="):])
		case strings.HasPrefix(low, "--listen="):
			opts.listenAddr = strings.TrimSpace(arg[len("--listen="):])
		case low == "-data" || low == "--data":
			if i+1 < len(args) {
				opts.dataDir = strings.TrimSpace(args[i+1])
				i++
			}
		case strings.HasPrefix(low, "-data="):
			opts.dataDir = strings.TrimSpace(arg[len("-data="):])
		case strings.HasPrefix(low, "--data="):
			opts.dataDir = strings.TrimSpace(arg[len("--data="):])
		case low == "-webview2-path" || low == "--webview2-path":
			if i+1 < len(args) {
				opts.webview2Path = strings.TrimSpace(args[i+1])
				i++
			}
		case strings.HasPrefix(low, "-webview2-path="):
			opts.webview2Path = strings.TrimSpace(arg[len("-webview2-path="):])
		case strings.HasPrefix(low, "--webview2-path="):
			opts.webview2Path = strings.TrimSpace(arg[len("--webview2-path="):])
		}
	}
	return opts
}

func main() {
	opts := parseCLIArgs(os.Args)

	distFS, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		log.Fatalf("加载内嵌前端资源失败: %v", err)
	}

	if opts.headless {
		runHeadless(opts, distFS)
		return
	}

	wv2Info, ok := webview2.EnsureReady(opts.webview2Path)
	if !ok {
		os.Exit(1)
	}

	application := NewApp(opts.startMinimized, false, opts.dataDir, wv2Info)
	webSrv := newWebServer(application, distFS)
	mux := webSrv.newMux()

	err = wails.Run(&options.App{
		Title:       model.AppChineseName + " - " + model.AppEnglishName,
		Width:       1380,
		Height:      880,
		MinWidth:    1060,
		MinHeight:   680,
		StartHidden: opts.startMinimized,
		AssetServer: &assetserver.Options{
			Assets:  distFS,
			Handler: mux,
		},
		BackgroundColour: &options.RGBA{R: 15, G: 23, B: 42, A: 255},
		OnStartup:        application.startup,
		OnBeforeClose:    application.beforeClose,
		OnShutdown:       application.shutdown,
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "com.supool.rsyslogs.v2",
			OnSecondInstanceLaunch: func(_ options.SecondInstanceData) {
				application.ShowWindow()
			},
		},
		Bind: []interface{}{
			application,
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			DisableWindowIcon:    false,
			WebviewBrowserPath:   wv2Info.BrowserPath,
		},
	})
	if err != nil {
		log.Fatalf("启动 %s (%s) 桌面窗口失败: %v", model.AppChineseName, model.AppEnglishName, err)
	}
}

func runHeadless(opts cliOptions, distFS fs.FS) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	wv2Info := webview2.Info{Available: true, Mode: "headless", Source: "Headless Web Server"}
	application := NewApp(false, true, opts.dataDir, wv2Info)
	if err := application.Init(ctx); err != nil {
		log.Fatalf("初始化 %s (%s) 失败: %v", model.AppChineseName, model.AppEnglishName, err)
	}

	webSrv := newWebServer(application, distFS)
	httpSrv := &http.Server{
		Addr:    opts.listenAddr,
		Handler: webSrv.newMux(),
	}
	application.onHeadlessQuit = func() {
		application.shutdown(context.Background())
		_ = httpSrv.Shutdown(context.Background())
	}

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		log.Printf("收到退出信号，正在优雅关闭 %s...", model.AppEnglishName)
		application.shutdown(context.Background())
		_ = httpSrv.Shutdown(context.Background())
	}()

	log.Printf("%s (%s) 无界面 Web 服务已启动：http://%s", model.AppChineseName, model.AppEnglishName, opts.listenAddr)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Web 服务异常退出: %v", err)
	}
}
