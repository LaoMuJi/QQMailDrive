package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

func main() {
	printBanner()

	// 0. 优先独占绑定本地监听端口，防止重复启动实例误清理运行中实例的 temp/ 临时缓存
	addr := fmt.Sprintf("127.0.0.1:%d", DefaultPort)
	ln, lnErr := net.Listen("tcp", addr)
	if lnErr != nil {
		fmt.Printf("端口 %d 已占用，直接打开页面 (%v)\n", DefaultPort, lnErr)
		openBrowser("http://" + addr)
		return
	}

	// 1. 自检并清理本地 temp 临时目录
	cleanTempDir()

	// 2. 加载本地配置文件（若丢失则自动静默重建）
	if err := LoadConfig(); err != nil {
		fmt.Printf("配置初始化: %v\n", err)
	}

	// 3. 初始化 IMAP 客户端与存储引擎
	imapClient := NewIMAPClient(GlobalConfig.IMAPServer, GlobalConfig.Email, GlobalConfig.IMAPAuthCode)
	GlobalEngine = NewStorageEngine(imapClient)

	// 4. 先启动本地 Web 服务器（端口已在步骤 0 绑定，立即开始响应，避免初始化期间已有页面与二维码刷新卡死）
	server := NewWebServer(DefaultPort, GlobalEngine)
	go func() {
		if err := server.Serve(ln); err != nil {
			fmt.Printf("Web 服务已停止: %v\n", err)
		}
	}()
	url := fmt.Sprintf("http://127.0.0.1:%d", DefaultPort)
	fmt.Printf("服务已启动: %s\n", url)

	// 5. 初始化云端连接与主索引（耗时对账放到后台异步执行，绝不阻塞 Web 服务与首屏打开）
	if !GlobalConfig.IsConfigured() {
		fmt.Println("未配置邮箱，请在浏览器中完成初始化。")
		// 首次使用未配置时，绝不标记为异常退出
		SetCleanExitStatus(true)
	} else {
		if err := imapClient.Connect(); err != nil {
			fmt.Printf("IMAP 连接失败: %v\n", err)
		} else {
			fmt.Printf("IMAP 已连接: %s\n", GlobalConfig.Email)

			cloudCfg, cloudSess, _ := GlobalEngine.LoadCloudConfigAndSession()
			if cloudSess != nil && GlobalWebmailClient != nil {
				// 立即并行恢复 HTTP 会话（约 0.5s），与下方主索引拉取同时完成
				GlobalWebmailClient.SetChecking(true)
				go func(sess *PersistedWebmailSession, expectedEpoch int64) {
					if GlobalEngine != nil && GlobalEngine.AccountEpoch() == expectedEpoch {
						GlobalWebmailClient.RestoreSessionData(sess)
					} else {
						GlobalWebmailClient.SetChecking(false)
					}
				}(cloudSess, GlobalEngine.AccountEpoch())
			}

			if cloudCfg != nil {
				ApplyCloudConfig(cloudCfg)
				fmt.Printf("已同步云端配置 (分片 %dB, 下载并发 %d, 目录 %s)\n",
					GlobalConfig.ChunkSizeBytes, GlobalConfig.ChunkDownloadConcurrency, GlobalConfig.DownloadDir)
			} else {
				go func() {
					time.Sleep(1500 * time.Millisecond)
					cfgCopy := GetConfigSnapshot()
					_ = GlobalEngine.SaveCloudConfig(cfgCopy)
				}()
			}

			if err := imapClient.EnsureAndSelectFolder(GlobalConfig.StorageFolder); err != nil {
				fmt.Printf("选择目录 [%s] 失败: %v\n", GlobalConfig.StorageFolder, err)
			} else {
				_, _ = GlobalEngine.InitOrLoadCloudIndex()
				GlobalEngine.indexLock.RLock()
				fileCnt := len(GlobalEngine.masterIndex.Files)
				GlobalEngine.indexLock.RUnlock()
				fmt.Printf("空间 [%s] 就绪，共 %d 项\n", ToDisplayFolder(GlobalConfig.StorageFolder), fileCnt)
				SetCleanExitStatus(true)

				// 启动对账错峰 3 秒放到后台独立连接异步执行，避免启动期争抢 QQ 邮箱 IMAP 配额
				go func(expectedEpoch int64) {
					time.Sleep(3 * time.Second)
					if GlobalEngine == nil || GlobalEngine.AccountEpoch() != expectedEpoch {
						return
					}
					isoCli := imapClient.NewIsolatedClient()
					if isoCli == nil || isoCli.Connect() != nil {
						return
					}
					defer isoCli.Close()
					checker := NewConsistencyChecker(GlobalEngine, isoCli)
					if report, err := checker.RunHealthCheck(); err == nil && report != nil && GlobalEngine.AccountEpoch() == expectedEpoch {
						if len(report.OrphanFiles) > 0 {
							fmt.Printf("对账发现 %d 项待补录，正在恢复...\n", len(report.OrphanFiles))
							_ = checker.RepairOrphans(report.OrphanFiles)
						}
					}
				}(GlobalEngine.AccountEpoch())
			}
		}
	}

	// 6. 自动唤醒默认浏览器打开控制面板
	go func() {
		time.Sleep(400 * time.Millisecond)
		openBrowser(url)
	}()

	// 7. 优雅退出信号捕获
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit

	fmt.Println("\n正在退出...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = server.Shutdown(shutdownCtx)
	cancel()
	if GlobalWebmailClient != nil {
		GlobalWebmailClient.WaitForPendingSaves(4 * time.Second)
	}
	if GlobalEngine != nil {
		GlobalEngine.CloseThumbClient()
		_ = GlobalEngine.FlushCloudConfigSync()
		_ = GlobalEngine.FlushMasterIndexSync()
	}
	FlushThumbDB()
	SetCleanExitStatus(true)
	cleanTempDir()
	imapClient.Close()
	fmt.Println("已退出")
}

func printBanner() {
	fmt.Printf("%s %s\n", AppName, AppVersion)
}

func cleanTempDir() {
	tempDir := "temp"
	_ = os.MkdirAll(tempDir, 0755)
	entries, err := os.ReadDir(tempDir)
	if err == nil {
		for _, e := range entries {
			_ = os.RemoveAll(filepath.Join(tempDir, e.Name()))
		}
	}
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}
