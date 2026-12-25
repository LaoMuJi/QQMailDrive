package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/*
var embeddedWebFS embed.FS

type cachedHealthCheck struct {
	report         *HealthCheckReport
	accountEpoch   int64
	targetFolder   string
	masterIndexVer int64
	hasMainScan    bool
	createdAt      time.Time
}

const healthReportCacheTTL = 60 * time.Second

type WebServer struct {
	port            int
	engine          *StorageEngine
	checker         *ConsistencyChecker
	srvMu           sync.Mutex
	httpSrv         *http.Server
	accountSwitchMu sync.Mutex
	healthCacheMu   sync.Mutex
	healthCache     *cachedHealthCheck
}

// boundedStderrBuffer 限制 FFmpeg stderr 内存占用在 4KB 内，防止长时间播放导致内存无限增长
type boundedStderrBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func newBoundedStderrBuffer(max int) *boundedStderrBuffer {
	return &boundedStderrBuffer{max: max}
}

func (b *boundedStderrBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.max {
		b.buf = b.buf[len(b.buf)-b.max:]
	}
	return len(p), nil
}

func (b *boundedStderrBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// safeJoinUnderDir 严格将单级文件名安全拼接到 baseDir 下，阻断一切相对/绝对路径穿越及指向目录自身
func safeJoinUnderDir(baseDir, rawName string) (string, error) {
	safeName := sanitizeShareFileName(rawName)
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	dest := filepath.Join(absBase, safeName)
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(absBase, absDest)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || strings.ContainsRune(rel, os.PathSeparator) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("检测到非法目标路径穿越: %q", rawName)
	}
	return absDest, nil
}

// applyPreviewSecurityHeaders 为预览接口附加防同源脚本执行安全头（PDF 保留内置 iframe 阅读器支持，其余一律沙盒隔离）
func applyPreviewSecurityHeaders(w http.ResponseWriter, contentType string) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if strings.HasPrefix(strings.ToLower(contentType), "application/pdf") {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; object-src 'self'; frame-ancestors 'self'")
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
}

func isAllowedLocalHost(hostHeader string) bool {
	h := strings.TrimSpace(hostHeader)
	if h == "" {
		return false
	}
	host := h
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		host = parsedHost
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func isAllowedLocalOrigin(originHeader string, port int) bool {
	u, err := url.Parse(strings.TrimSpace(originHeader))
	if err != nil {
		return false
	}
	if u.Scheme != "http" {
		return false
	}
	if !isAllowedLocalHost(u.Host) {
		return false
	}
	originPort := u.Port()
	if originPort == "" {
		originPort = "80"
	}
	if port > 0 && originPort != strconv.Itoa(port) {
		return false
	}
	return true
}

// stateChangingAPIPaths 必须通过 POST + 同源 Origin + X-QMD-Client 自定义头访问的写操作路由（方案 B：无感防跨站 CSRF）
var stateChangingAPIPaths = map[string]bool{
	"/api/status/ack_clean_exit": true,
	"/api/tasks/pause_all":       true,
	"/api/tasks/resume_all":      true,
	"/api/tasks/toggle":          true,
	"/api/tasks/clear_completed": true,
	"/api/tasks/cancel":          true,
	"/api/logs/clear":            true,
	"/api/upload":                true,
	"/api/upload_folder_zip":     true,
	"/api/fs/download_local":     true,
	"/api/download":              true,
	"/api/fs/pick_dir":           true,
	"/api/fs/mkdir":              true,
	"/api/fs/rename":             true,
	"/api/fs/move":               true,
	"/api/fs/copy":               true,
	"/api/fs/delete":             true,
	"/api/fs/batch_delete":       true,
	"/api/health/repair":         true,
	"/api/folders/create":        true,
	"/api/folders/rename":        true,
	"/api/folders/delete":        true,
	"/api/folders/switch":        true,
	"/api/share/create":          true,
	"/api/init/check":            true,
	"/api/webmail/qr_check":      true,
	"/api/webmail/set_sid":       true,
	"/api/imap/reconnect":        true,
	"/api/accounts/save":         true,
	"/api/accounts/switch":       true,
	"/api/accounts/delete":       true,
	"/api/exit":                  true,
}

// securityMiddleware 方案 B（无感防跨站 + 防 DNS Rebinding）：
// 1. 严格校验 Host 仅限本机回环地址，彻底阻断 DNS Rebinding 窃取 API 数据；
// 2. 拒绝来自外部网站的 Sec-Fetch-Site: cross-site 请求；
// 3. 所有写操作接口强制 POST + 同源 Origin 校验 + X-QMD-Client 自定义头，彻底阻断跨站简单请求 CSRF；
// 4. 保留书签直接访问 http://127.0.0.1:18080 的无感体验。
func (s *WebServer) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAllowedLocalHost(r.Host) {
			http.Error(w, "Forbidden Host", http.StatusForbidden)
			return
		}

		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		if isAPI {
			if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
				http.Error(w, "Forbidden Cross-Site Request", http.StatusForbidden)
				return
			}
			isWriteRoute := stateChangingAPIPaths[r.URL.Path]
			isMutatingMethod := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions

			if isWriteRoute && r.Method != http.MethodPost {
				http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
				return
			}
			if isWriteRoute || isMutatingMethod {
				if origin := r.Header.Get("Origin"); origin != "" && !isAllowedLocalOrigin(origin, s.port) {
					http.Error(w, "Forbidden Origin", http.StatusForbidden)
					return
				}
				if r.Header.Get("X-QMD-Client") != "1" {
					http.Error(w, "Forbidden Missing Client Header", http.StatusForbidden)
					return
				}
			}
			// 统一限制非文件上传类 POST 接口请求体大小，防止超大 JSON 载荷触发 OOM
			if r.Method == http.MethodPost && r.URL.Path != "/api/upload" && r.URL.Path != "/api/upload_folder_zip" {
				r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
			}
		}

		next.ServeHTTP(w, r)
	})
}

func NewWebServer(port int, engine *StorageEngine) *WebServer {
	return &WebServer{
		port:    port,
		engine:  engine,
		checker: NewConsistencyChecker(engine, engine.imapClient),
	}
}

func (s *WebServer) Handler() http.Handler {
	mux := http.NewServeMux()

	// 静态文件服务 (自适应：优先磁盘 web/ 目录便于热调，无目录时无缝回退至内置嵌入资源，彻底禁用浏览器强缓存)
	var fileHandler http.Handler
	if stat, err := os.Stat("web"); err == nil && stat.IsDir() {
		fileHandler = http.FileServer(http.Dir("web"))
	} else {
		subFS, sErr := fs.Sub(embeddedWebFS, "web")
		if sErr == nil {
			fileHandler = http.FileServer(http.FS(subFS))
		} else {
			fileHandler = http.FileServer(http.Dir("web"))
		}
	}

	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
		fileHandler.ServeHTTP(w, r)
	}))

	// API 路由
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/status/ack_clean_exit", s.handleAckCleanExit)
	mux.HandleFunc("/api/config", s.handleConfig)
	mux.HandleFunc("/api/files", s.handleFiles)
	mux.HandleFunc("/api/tasks", s.handleTasks)
	mux.HandleFunc("/api/tasks/pause_all", s.handleTasksPauseAll)
	mux.HandleFunc("/api/tasks/resume_all", s.handleTasksResumeAll)
	mux.HandleFunc("/api/tasks/toggle", s.handleTasksToggle)
	mux.HandleFunc("/api/tasks/clear_completed", s.handleTasksClearCompleted)
	mux.HandleFunc("/api/tasks/cancel", s.handleTasksCancel)
	mux.HandleFunc("/api/logs", s.handleLogs)
	mux.HandleFunc("/api/logs/clear", s.handleLogsClear)
	mux.HandleFunc("/api/upload", s.handleUpload)
	mux.HandleFunc("/api/upload_folder_zip", s.handleUploadFolderZip)
	mux.HandleFunc("/api/zip/entries", s.handleZipEntries)
	mux.HandleFunc("/api/zip/preview", s.handleZipPreview)
	mux.HandleFunc("/api/preview", s.handlePreview)
	mux.HandleFunc("/api/thumb", s.handleThumbnail)
	mux.HandleFunc("/api/fs/download_local", s.handleDownloadLocal)
	mux.HandleFunc("/api/fs/pick_dir", s.handlePickDir)
	mux.HandleFunc("/api/download", s.handleDownloadLocal)
	mux.HandleFunc("/api/fs/mkdir", s.handleMkdir)
	mux.HandleFunc("/api/fs/rename", s.handleRename)
	mux.HandleFunc("/api/fs/move", s.handleMove)
	mux.HandleFunc("/api/fs/copy", s.handleCopy)
	mux.HandleFunc("/api/fs/delete", s.handleDelete)
	mux.HandleFunc("/api/fs/batch_delete", s.handleBatchDelete)
	mux.HandleFunc("/api/health/check", s.handleHealthCheck)
	mux.HandleFunc("/api/health/repair", s.handleHealthRepair)
	mux.HandleFunc("/api/folders", s.handleFolders)
	mux.HandleFunc("/api/folders/create", s.handleFolderCreate)
	mux.HandleFunc("/api/folders/rename", s.handleFolderRename)
	mux.HandleFunc("/api/folders/delete", s.handleFolderDelete)
	mux.HandleFunc("/api/folders/switch", s.handleFolderSwitch)
	mux.HandleFunc("/api/folders/subdirs", s.handleFolderSubdirs)
	mux.HandleFunc("/api/share/create", s.handleShareCreate)
	mux.HandleFunc("/api/init/check", s.handleInitCheck)
	mux.HandleFunc("/api/webmail/status", s.handleWebmailStatus)
	mux.HandleFunc("/api/webmail/qr", s.handleWebmailQR)
	mux.HandleFunc("/api/webmail/qr_check", s.handleWebmailQRCheck)
	mux.HandleFunc("/api/webmail/set_sid", s.handleWebmailSetSid)
	mux.HandleFunc("/api/imap/reconnect", s.handleImapReconnect)
	mux.HandleFunc("/api/accounts", s.handleAccountsList)
	mux.HandleFunc("/api/accounts/save", s.handleAccountSave)
	mux.HandleFunc("/api/accounts/switch", s.handleAccountSwitch)
	mux.HandleFunc("/api/accounts/delete", s.handleAccountDelete)
	mux.HandleFunc("/api/exit", s.handleExit)

	return s.securityMiddleware(mux)
}

func (s *WebServer) newHTTPServer(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

func (s *WebServer) Start() error {
	addr := fmt.Sprintf("127.0.0.1:%d", s.port)
	srv := s.newHTTPServer(addr)
	s.srvMu.Lock()
	s.httpSrv = srv
	s.srvMu.Unlock()
	return srv.ListenAndServe()
}

func (s *WebServer) Serve(ln net.Listener) error {
	if s.port <= 0 {
		if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
			s.port = tcpAddr.Port
		}
	}
	srv := s.newHTTPServer(ln.Addr().String())
	s.srvMu.Lock()
	s.httpSrv = srv
	s.srvMu.Unlock()
	err := srv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (s *WebServer) Shutdown(ctx context.Context) error {
	s.srvMu.Lock()
	srv := s.httpSrv
	s.srvMu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

func (s *WebServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.engine.indexLock.RLock()
	var totalSize int64
	var fileCount int
	for _, f := range s.engine.masterIndex.Files {
		if !f.IsDir {
			totalSize += f.Size
			fileCount++
		}
	}
	ver := s.engine.masterIndex.Version
	s.engine.indexLock.RUnlock()

	cfgSnap := GetConfigSnapshot()
	isConfigured := cfgSnap.IsConfigured()
	isConnected := s.engine.imapClient != nil && s.engine.imapClient.IsConnected()
	isHttpConnected := GlobalWebmailClient != nil && GlobalWebmailClient.IsSessionValid()
	isHttpChecking := GlobalWebmailClient != nil && GlobalWebmailClient.IsChecking()

	resp := map[string]interface{}{
		"app_name":           AppName,
		"version":            AppVersion,
		"author":             AppAuthor,
		"build_date":         AppBuildDate,
		"is_configured":      isConfigured,
		"connected":          isConnected,
		"imap_connected":     isConnected,
		"http_connected":     isHttpConnected,
		"http_checking":      isHttpChecking,
		"email":              cfgSnap.Email,
		"user_nick":          cfgSnap.UserNick,
		"account_count":      len(cfgSnap.Accounts),
		"folder":             cfgSnap.DisplayFolder(),
		"total_files":        fileCount,
		"total_size":         totalSize,
		"total_size_fmt":     formatBytes(totalSize),
		"index_ver":          ver,
		"cache_rev":          s.engine.GetFolderCacheRev(),
		"need_repair_prompt": false,
	}
	writeJSON(w, resp)
}

func (s *WebServer) handleAckCleanExit(w http.ResponseWriter, r *http.Request) {
	SetCleanExitStatus(true)
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *WebServer) handleExit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, map[string]interface{}{"status": "ok", "message": "正在退出..."})
	go func() {
		time.Sleep(200 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.Shutdown(ctx)
		cancel()
		if GlobalWebmailClient != nil {
			GlobalWebmailClient.WaitForPendingSaves(4 * time.Second)
		}
		if s.engine != nil {
			_ = s.engine.FlushMasterIndexSync()
			if s.engine.imapClient != nil {
				s.engine.imapClient.Close()
			}
		}
		FlushThumbDB()
		SetCleanExitStatus(true)
		cleanTempDir()
		os.Exit(0)
	}()
}

func (s *WebServer) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		cfg := GetConfigSnapshot()
		resp := map[string]interface{}{
			"email":                      cfg.Email,
			"user_nick":                  cfg.UserNick,
			"imap_server":                cfg.IMAPServer,
			"imap_auth_code":             "", // 严禁向浏览器明文回显 16 位授权码（前端留空即沿用已有授权码）
			"has_auth_code":              strings.TrimSpace(cfg.IMAPAuthCode) != "",
			"storage_folder":             ToDisplayFolder(cfg.StorageFolder),
			"canonical_storage_folder":   cfg.StorageFolder,
			"display_folder":             cfg.DisplayFolder(),
			"chunk_size_bytes":           cfg.ChunkSizeBytes,
			"chunk_size_mb":              cfg.ChunkSizeMB,
			"download_dir":               cfg.DownloadDir,
			"computer_id":                GetComputerID(),
			"chunk_download_concurrency": cfg.ChunkDownloadConcurrency,
			"http_download_concurrency":  cfg.HTTPDownloadConcurrency,
			"http_upload_concurrency":    cfg.HTTPUploadConcurrency,
			"request_delay_ms":           cfg.RequestDelayMS,
			"folder_upload_mode":         cfg.FolderUploadMode,
			"thumb_local_cache":          cfg.IsThumbLocalCacheEnabled(),
		}
		writeJSON(w, resp)
		return
	}

	if r.Method == http.MethodPost {
		oldCfg := GetConfigSnapshot()

		// 解码到 oldCfg 的深拷贝之上，避免前端未传递的字段（ThumbSizePX / SMTPServer / CleanExit）被清零！
		newCfg := oldCfg
		newCfg.IMAPAuthCode = "" // 显式区分前端是否提交了新的授权码
		newCfg.StorageFolder = ""
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := json.NewDecoder(r.Body).Decode(&newCfg); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		// 严禁通过 /api/config 请求体覆写或清空本地多账号池（多账号管理必须走 /api/accounts/* 专用接口）
		newCfg.Accounts = append([]AccountProfile(nil), oldCfg.Accounts...)

		// 深拷贝 DownloadDirs，绝不共享 map 引用
		newCfg.DownloadDirs = make(map[string]string, len(oldCfg.DownloadDirs))
		for k, v := range oldCfg.DownloadDirs {
			newCfg.DownloadDirs[k] = v
		}

		newCfg.Email = NormalizeAccountEmail(newCfg.Email)
		isEmailChanged := (oldCfg.Email != "" && newCfg.Email != "" && !strings.EqualFold(oldCfg.Email, newCfg.Email))

		// 若前端未重填授权码（空或脱敏占位），优先保留原有授权码或从本地已保存多账号池匹配
		trimmedCode := strings.TrimSpace(newCfg.IMAPAuthCode)
		if trimmedCode == "" || strings.Trim(trimmedCode, "*•") == "" {
			if !isEmailChanged && oldCfg.IMAPAuthCode != "" {
				newCfg.IMAPAuthCode = oldCfg.IMAPAuthCode
			} else if savedAcc, ok := GetSavedAccountByEmail(newCfg.Email); ok && savedAcc.IMAPAuthCode != "" {
				newCfg.IMAPAuthCode = savedAcc.IMAPAuthCode
			} else {
				newCfg.IMAPAuthCode = ""
			}
		}

		if strings.TrimSpace(newCfg.StorageFolder) == "" {
			if !isEmailChanged && strings.TrimSpace(oldCfg.StorageFolder) != "" {
				newCfg.StorageFolder = oldCfg.StorageFolder
			} else {
				newCfg.StorageFolder = "QMD_MailDrive"
			}
		} else {
			newCfg.StorageFolder = ToCanonicalFolder(newCfg.StorageFolder)
		}
		if strings.TrimSpace(oldCfg.StorageFolder) != "" {
			oldCfg.StorageFolder = ToCanonicalFolder(oldCfg.StorageFolder)
		}

		NormalizeConfig(&newCfg)

		s.accountSwitchMu.Lock()
		defer s.accountSwitchMu.Unlock()

		// 切号前检查是否存在进行中/已暂停的传输任务，防止中断或恢复后跨号串写
		if isEmailChanged {
			if hasActive, activeCnt := s.engine.HasActiveTransferTasks(); hasActive {
				writeJSON(w, map[string]interface{}{
					"status":  "error",
					"message": fmt.Sprintf("当前有 %d 个进行中或已暂停的传输任务，请先完成或取消后再切换账号", activeCnt),
				})
				return
			}
		}

		credentialsChanged := isEmailChanged ||
			oldCfg.IMAPAuthCode != newCfg.IMAPAuthCode ||
			oldCfg.StorageFolder != newCfg.StorageFolder ||
			oldCfg.IMAPServer != newCfg.IMAPServer ||
			!s.engine.imapClient.IsConnected()

		// 核心凭证变化时，先用临时客户端校验新账号/授权码，失败则不覆盖本地有效 config.json 和现存连接！
		if credentialsChanged {
			probeCli := NewIMAPClient(newCfg.IMAPServer, newCfg.Email, newCfg.IMAPAuthCode)
			if probeErr := probeCli.Connect(); probeErr != nil {
				writeJSON(w, map[string]interface{}{
					"status":  "error",
					"message": fmt.Sprintf("连接失败，请核对 QQ 邮箱与 16 位 IMAP 授权码: %v", probeErr),
				})
				return
			}
			probeCli.Close()
		}

		// 若旧账号存在待落盘防抖索引同步，必须在修改配置和切换凭据之前先落盘至旧账号，严禁串写到新账号
		if credentialsChanged && s.engine.imapClient != nil && s.engine.imapClient.IsConnected() {
			if s.engine.CancelDebounceSync() {
				_ = s.engine.SyncMasterIndexToCloud()
			}
		}

		if err := SaveConfig(newCfg); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if !newCfg.IsThumbLocalCacheEnabled() {
			s.engine.ClearMemThumbs()
		}

		s.engine.LogInfo("SYSTEM", fmt.Sprintf("配置已保存 (IMAP下载=%d, HTTP下载=%d, HTTP上传=%d, 延时=%dms, 空间=%s)", newCfg.ChunkDownloadConcurrency, newCfg.HTTPDownloadConcurrency, newCfg.HTTPUploadConcurrency, newCfg.RequestDelayMS, newCfg.StorageFolder))
		if !credentialsChanged {
			cfgSnap := GetConfigSnapshot()
			if s.engine != nil {
				s.engine.ScheduleSaveCloudConfig(cfgSnap, cloudConfigSyncDelay)
			}

			writeJSON(w, map[string]interface{}{
				"status":        "ok",
				"connected":     true,
				"is_first_time": false,
				"email":         newCfg.Email,
				"folder":        ToDisplayFolder(newCfg.StorageFolder),
			})
			return
		}

		isFirstTime, finalCfg, switchErr := s.reconnectAndLoadAccountLocked(newCfg, isEmailChanged)
		if switchErr != nil {
			writeJSON(w, map[string]interface{}{
				"status":  "error",
				"message": switchErr.Error(),
			})
			return
		}

		writeJSON(w, map[string]interface{}{
			"status":        "ok",
			"connected":     true,
			"is_first_time": isFirstTime,
			"email":         finalCfg.Email,
			"user_nick":     finalCfg.UserNick,
			"folder":        ToDisplayFolder(finalCfg.StorageFolder),
		})
		return
	}

	http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
}

// reconnectAndLoadAccountLocked 统一完成切号清理、重连、同步云端配置与主索引拉取（调用方需持有 accountSwitchMu）
func (s *WebServer) reconnectAndLoadAccountLocked(newCfg Config, isEmailChanged bool) (bool, Config, error) {
	var switchEpoch int64
	if isEmailChanged {
		switchEpoch = s.engine.ResetForAccountSwitch()
		if GlobalWebmailClient != nil {
			GlobalWebmailClient.ClearSessionForAccountSwitch()
		}
		s.engine.LogInfo("WEBMAIL", "账号已切换，已清空旧账号缓存并正在恢复云端会话")
	} else {
		switchEpoch = s.engine.AccountEpoch()
	}

	s.engine.CloseDownloadPool()
	s.engine.imapClient.Close()
	s.engine.imapClient.UpdateCredentials(newCfg.IMAPServer, newCfg.Email, newCfg.IMAPAuthCode)
	if s.engine.smtpClient != nil {
		s.engine.smtpClient.UpdateCredentials(newCfg.SMTPServer, newCfg.Email, newCfg.IMAPAuthCode)
	}
	s.engine.UpdateCipherKey(newCfg.Email)

	if connErr := s.engine.imapClient.Connect(); connErr != nil {
		return false, newCfg, fmt.Errorf("连接失败，请核对 QQ 邮箱与 16 位 IMAP 授权码: %v", connErr)
	}

	var preloadedSession *PersistedWebmailSession
	var restoreDone chan struct{}
	if isEmailChanged {
		cloudCfg, cloudSess, _ := s.engine.LoadCloudConfigAndSession()
		preloadedSession = cloudSess
		if cloudSess != nil && GlobalWebmailClient != nil {
			GlobalWebmailClient.SetChecking(true)
			restoreDone = make(chan struct{})
			go func(sess *PersistedWebmailSession, expectedEpoch int64, done chan struct{}) {
				defer close(done)
				if s.engine != nil && s.engine.AccountEpoch() == expectedEpoch {
					GlobalWebmailClient.RestoreSessionData(sess)
				} else {
					GlobalWebmailClient.SetChecking(false)
				}
			}(cloudSess, switchEpoch, restoreDone)
		}
		if cloudCfg != nil {
			ApplyCloudConfig(cloudCfg)
			newCfg = GetConfigSnapshot()
			s.engine.LogInfo("SYSTEM", fmt.Sprintf("已同步新账号云端配置 (分片=%dB, 下载并发=%d, 延时=%dms)",
				newCfg.ChunkSizeBytes, newCfg.ChunkDownloadConcurrency, newCfg.RequestDelayMS))
		} else {
			cfgSnap := GetConfigSnapshot()
			if s.engine != nil {
				s.engine.ScheduleSaveCloudConfig(cfgSnap, 1500*time.Millisecond)
			}
		}
	} else {
		cfgSnap := GetConfigSnapshot()
		if s.engine != nil {
			s.engine.ScheduleSaveCloudConfig(cfgSnap, 1500*time.Millisecond)
		}
	}

	canonicalFolder := ToCanonicalFolder(newCfg.StorageFolder)
	newCfg.StorageFolder = canonicalFolder
	if err := s.engine.imapClient.EnsureAndSelectFolder(canonicalFolder); err != nil {
		return false, newCfg, fmt.Errorf("在 QQ 邮箱创建隔离空间文件夹 [%s] 失败: %v", ToDisplayFolder(canonicalFolder), err)
	}

	isFirstTime, initErr := s.engine.InitOrLoadCloudIndex()
	if initErr != nil {
		return false, newCfg, fmt.Errorf("初始化网盘空间失败: %v", initErr)
	}

	if restoreDone != nil {
		// 主索引已拉完，最多再轻等 1.5s 让并行探活收尾，确保切号返回瞬间 HTTP 状态已秒切就绪
		select {
		case <-restoreDone:
		case <-time.After(1500 * time.Millisecond):
		}
	} else if !isEmailChanged && preloadedSession == nil {
		go func(expectedEpoch int64) {
			time.Sleep(500 * time.Millisecond)
			if s.engine != nil && s.engine.AccountEpoch() == expectedEpoch && GlobalWebmailClient != nil && !GlobalWebmailClient.IsSessionValid() && !GlobalWebmailClient.IsChecking() {
				cloudSess, err := s.engine.LoadCloudSessionData()
				if err != nil {
					s.engine.LogDebug("WEBMAIL", fmt.Sprintf("重连后恢复云端会话跳过: %v", err))
				} else if cloudSess != nil && cloudSess.Sid != "" && s.engine.AccountEpoch() == expectedEpoch {
					GlobalWebmailClient.RestoreSessionData(cloudSess)
				}
			}
		}(switchEpoch)
	}

	return isFirstTime, GetConfigSnapshot(), nil
}

// pickDefaultStorageFolderFromFolders 从已存在的 QMD 空间中挑选首个常规空间（排除「收到的文件」），若无则默认 QMD_MailDrive
func pickDefaultStorageFolderFromFolders(qmdFolders []string) string {
	var candidates []string
	seen := make(map[string]bool)
	for _, raw := range qmdFolders {
		disp := ToDisplayFolder(raw)
		if disp == "" || seen[disp] {
			continue
		}
		seen[disp] = true
		candidates = append(candidates, disp)
	}
	if len(candidates) == 0 {
		return "QMD_MailDrive"
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		iRec := candidates[i] == "收到的文件"
		jRec := candidates[j] == "收到的文件"
		if iRec != jRec {
			return !iRec
		}
		return strings.ToLower(candidates[i]) < strings.ToLower(candidates[j])
	})
	return ToCanonicalFolder(candidates[0])
}

type accountListItem struct {
	Email         string `json:"email"`
	UserNick      string `json:"user_nick"`
	StorageFolder string `json:"storage_folder"`
	IMAPServer    string `json:"imap_server"`
	HasAuthCode   bool   `json:"has_auth_code"`
	IsCurrent     bool   `json:"is_current"`
}

func buildSanitizedAccountList(cfg Config) []accountListItem {
	items := make([]accountListItem, 0, len(cfg.Accounts))
	curKey := strings.ToLower(strings.TrimSpace(cfg.Email))
	for _, acc := range cfg.Accounts {
		items = append(items, accountListItem{
			Email:         acc.Email,
			UserNick:      acc.UserNick,
			StorageFolder: ToDisplayFolder(acc.StorageFolder),
			IMAPServer:    acc.IMAPServer,
			HasAuthCode:   strings.TrimSpace(acc.IMAPAuthCode) != "",
			IsCurrent:     curKey != "" && strings.ToLower(strings.TrimSpace(acc.Email)) == curKey,
		})
	}
	return items
}

// handleAccountsList 返回本地已保存的多账号列表（严禁回显任何明文授权码）
func (s *WebServer) handleAccountsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	cfg := GetConfigSnapshot()
	writeJSON(w, map[string]interface{}{
		"status":        "ok",
		"current_email": cfg.Email,
		"accounts":      buildSanitizedAccountList(cfg),
	})
}

// handleAccountSave 新增或更新本地多账号配置（先探活校验连通性，支持可选立即切换）
func (s *WebServer) handleAccountSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Email        string `json:"email"`
		IMAPAuthCode string `json:"imap_auth_code"`
		UserNick     string `json:"user_nick"`
		IMAPServer   string `json:"imap_server"`
		SMTPServer   string `json:"smtp_server"`
		SwitchNow    bool   `json:"switch_now"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": "请求参数解析失败"})
		return
	}

	email := NormalizeAccountEmail(req.Email)
	if email == "" {
		writeJSON(w, map[string]interface{}{"status": "error", "message": "请输入 QQ 邮箱账号"})
		return
	}

	authCode := strings.TrimSpace(req.IMAPAuthCode)
	existingAcc, hasExisting := GetSavedAccountByEmail(email)
	if authCode == "" || strings.Trim(authCode, "*•") == "" {
		if hasExisting && existingAcc.IMAPAuthCode != "" {
			authCode = existingAcc.IMAPAuthCode
		} else {
			writeJSON(w, map[string]interface{}{"status": "error", "message": "请输入 16 位 IMAP 授权码"})
			return
		}
	}

	oldCfg := GetConfigSnapshot()
	imapServer := strings.TrimSpace(req.IMAPServer)
	if imapServer == "" {
		if hasExisting && existingAcc.IMAPServer != "" {
			imapServer = existingAcc.IMAPServer
		} else if oldCfg.IMAPServer != "" {
			imapServer = oldCfg.IMAPServer
		} else {
			imapServer = "imap.qq.com:993"
		}
	}
	smtpServer := strings.TrimSpace(req.SMTPServer)
	if smtpServer == "" {
		if hasExisting && existingAcc.SMTPServer != "" {
			smtpServer = existingAcc.SMTPServer
		} else if oldCfg.SMTPServer != "" {
			smtpServer = oldCfg.SMTPServer
		} else {
			smtpServer = "smtp.qq.com:465"
		}
	}

	s.accountSwitchMu.Lock()
	defer s.accountSwitchMu.Unlock()

	oldCfg = GetConfigSnapshot()
	isSameActive := oldCfg.Email != "" && strings.EqualFold(oldCfg.Email, email)
	if req.SwitchNow && !isSameActive {
		if hasActive, activeCnt := s.engine.HasActiveTransferTasks(); hasActive {
			writeJSON(w, map[string]interface{}{
				"status":  "error",
				"message": fmt.Sprintf("当前有 %d 个进行中或已暂停的传输任务，请先完成或取消后再切换账号", activeCnt),
			})
			return
		}
	}

	// 校验新账号/新授权码连通性，同时探测已有隔离空间
	probeCli := NewIMAPClient(imapServer, email, authCode)
	if probeErr := probeCli.Connect(); probeErr != nil {
		writeJSON(w, map[string]interface{}{
			"status":  "error",
			"message": fmt.Sprintf("验证失败，请核对 QQ 邮箱与 16 位 IMAP 授权码: %v", probeErr),
		})
		return
	}
	storageFolder := existingAcc.StorageFolder
	if strings.TrimSpace(storageFolder) == "" {
		if qmdList, listErr := probeCli.ListQMDFolders(); listErr == nil {
			storageFolder = pickDefaultStorageFolderFromFolders(qmdList)
		} else {
			storageFolder = "QMD_MailDrive"
		}
	}
	probeCli.Close()

	savedAcc, saveErr := UpsertAccountProfile(AccountProfile{
		Email:         email,
		IMAPAuthCode:  authCode,
		IMAPServer:    imapServer,
		SMTPServer:    smtpServer,
		UserNick:      req.UserNick,
		StorageFolder: storageFolder,
	})
	if saveErr != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": saveErr.Error()})
		return
	}

	// 如果编辑的是当前活动账号且凭据或昵称有变更，同步更新内存凭据/云端配置
	if isSameActive {
		authChanged := oldCfg.IMAPAuthCode != savedAcc.IMAPAuthCode || oldCfg.IMAPServer != savedAcc.IMAPServer || !s.engine.imapClient.IsConnected()
		if authChanged {
			curCfg := GetConfigSnapshot()
			if _, _, rErr := s.reconnectAndLoadAccountLocked(curCfg, false); rErr != nil {
				writeJSON(w, map[string]interface{}{"status": "error", "message": rErr.Error()})
				return
			}
		} else {
			cfgSnap := GetConfigSnapshot()
			if s.engine != nil {
				s.engine.ScheduleSaveCloudConfig(cfgSnap, cloudConfigSyncDelay)
			}
		}
		finalCfg := GetConfigSnapshot()
		s.engine.LogInfo("SYSTEM", fmt.Sprintf("已更新当前账号信息: %s", finalCfg.Email))
		writeJSON(w, map[string]interface{}{
			"status":   "ok",
			"switched": false,
			"email":    finalCfg.Email,
			"folder":   finalCfg.DisplayFolder(),
			"accounts": buildSanitizedAccountList(finalCfg),
		})
		return
	}

	// 若未要求立即切换，仅保存到账号池即可
	if !req.SwitchNow {
		finalCfg := GetConfigSnapshot()
		s.engine.LogInfo("SYSTEM", fmt.Sprintf("已添加/保存账号: %s", savedAcc.Email))
		writeJSON(w, map[string]interface{}{
			"status":   "ok",
			"switched": false,
			"email":    savedAcc.Email,
			"accounts": buildSanitizedAccountList(finalCfg),
		})
		return
	}

	// 保存并立即切换至该账号
	if s.engine.imapClient != nil && s.engine.imapClient.IsConnected() {
		if s.engine.CancelDebounceSync() {
			_ = s.engine.SyncMasterIndexToCloud()
		}
	}

	targetCfg := GetConfigSnapshot()
	targetCfg.Email = savedAcc.Email
	targetCfg.IMAPAuthCode = savedAcc.IMAPAuthCode
	targetCfg.IMAPServer = savedAcc.IMAPServer
	targetCfg.SMTPServer = savedAcc.SMTPServer
	targetCfg.UserNick = savedAcc.UserNick
	targetCfg.StorageFolder = savedAcc.StorageFolder
	if err := SaveConfig(targetCfg); err != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error()})
		return
	}

	isFirstTime, finalCfg, switchErr := s.reconnectAndLoadAccountLocked(targetCfg, true)
	if switchErr != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": switchErr.Error()})
		return
	}
	s.engine.LogInfo("SYSTEM", fmt.Sprintf("已添加并切换至账号: %s (空间=%s)", finalCfg.Email, finalCfg.DisplayFolder()))
	writeJSON(w, map[string]interface{}{
		"status":        "ok",
		"switched":      true,
		"connected":     true,
		"is_first_time": isFirstTime,
		"email":         finalCfg.Email,
		"user_nick":     finalCfg.UserNick,
		"folder":        finalCfg.DisplayFolder(),
		"accounts":      buildSanitizedAccountList(finalCfg),
	})
}

// handleAccountSwitch 一键切换至本地多账号池中的指定已保存账号
func (s *WebServer) handleAccountSwitch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Email string `json:"email"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": "请求参数解析失败"})
		return
	}

	targetEmail := NormalizeAccountEmail(req.Email)
	if targetEmail == "" {
		writeJSON(w, map[string]interface{}{"status": "error", "message": "目标账号不可为空"})
		return
	}

	s.accountSwitchMu.Lock()
	defer s.accountSwitchMu.Unlock()

	savedAcc, ok := GetSavedAccountByEmail(targetEmail)
	if !ok || strings.TrimSpace(savedAcc.IMAPAuthCode) == "" {
		writeJSON(w, map[string]interface{}{"status": "error", "message": "未找到该账号的已保存凭据，请先在设置中添加"})
		return
	}

	oldCfg := GetConfigSnapshot()
	if oldCfg.Email != "" && strings.EqualFold(oldCfg.Email, savedAcc.Email) && s.engine.imapClient != nil && s.engine.imapClient.IsConnected() {
		writeJSON(w, map[string]interface{}{
			"status":        "ok",
			"connected":     true,
			"is_first_time": false,
			"email":         oldCfg.Email,
			"user_nick":     oldCfg.UserNick,
			"folder":        oldCfg.DisplayFolder(),
			"accounts":      buildSanitizedAccountList(oldCfg),
		})
		return
	}

	if hasActive, activeCnt := s.engine.HasActiveTransferTasks(); hasActive {
		writeJSON(w, map[string]interface{}{
			"status":  "error",
			"message": fmt.Sprintf("当前有 %d 个进行中或已暂停的传输任务，请先完成或取消后再切换账号", activeCnt),
		})
		return
	}

	// 预检目标账号可用性，失败时绝不破坏当前账号连接与配置
	probeCli := NewIMAPClient(savedAcc.IMAPServer, savedAcc.Email, savedAcc.IMAPAuthCode)
	if probeErr := probeCli.Connect(); probeErr != nil {
		writeJSON(w, map[string]interface{}{
			"status":  "error",
			"message": fmt.Sprintf("切换失败，无法连接账号 [%s]: %v", savedAcc.Email, probeErr),
		})
		return
	}
	targetFolder := strings.TrimSpace(savedAcc.StorageFolder)
	if targetFolder == "" {
		if qmdList, listErr := probeCli.ListQMDFolders(); listErr == nil {
			targetFolder = pickDefaultStorageFolderFromFolders(qmdList)
		} else {
			targetFolder = "QMD_MailDrive"
		}
	}
	probeCli.Close()

	// 先落盘旧账号待同步防抖索引
	if s.engine.imapClient != nil && s.engine.imapClient.IsConnected() {
		if s.engine.CancelDebounceSync() {
			_ = s.engine.SyncMasterIndexToCloud()
		}
	}

	targetCfg := oldCfg
	targetCfg.Email = savedAcc.Email
	targetCfg.IMAPAuthCode = savedAcc.IMAPAuthCode
	targetCfg.IMAPServer = savedAcc.IMAPServer
	targetCfg.SMTPServer = savedAcc.SMTPServer
	targetCfg.UserNick = savedAcc.UserNick
	targetCfg.StorageFolder = targetFolder
	if err := SaveConfig(targetCfg); err != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error()})
		return
	}

	isFirstTime, finalCfg, switchErr := s.reconnectAndLoadAccountLocked(targetCfg, true)
	if switchErr != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": switchErr.Error()})
		return
	}

	s.engine.LogInfo("SYSTEM", fmt.Sprintf("一键切换账号完成: %s (空间=%s)", finalCfg.Email, finalCfg.DisplayFolder()))
	writeJSON(w, map[string]interface{}{
		"status":        "ok",
		"connected":     true,
		"is_first_time": isFirstTime,
		"email":         finalCfg.Email,
		"user_nick":     finalCfg.UserNick,
		"folder":        finalCfg.DisplayFolder(),
		"accounts":      buildSanitizedAccountList(finalCfg),
	})
}

// handleAccountDelete 从本地多账号池中删除指定非当前账号
func (s *WebServer) handleAccountDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Email string `json:"email"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": "请求参数解析失败"})
		return
	}

	s.accountSwitchMu.Lock()
	defer s.accountSwitchMu.Unlock()

	removed, err := RemoveAccountProfile(req.Email)
	if err != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error()})
		return
	}
	if !removed {
		writeJSON(w, map[string]interface{}{"status": "error", "message": "未找到对应账号记录"})
		return
	}

	cfg := GetConfigSnapshot()
	s.engine.LogInfo("SYSTEM", fmt.Sprintf("已移除本地保存账号: %s", NormalizeAccountEmail(req.Email)))
	writeJSON(w, map[string]interface{}{
		"status":   "ok",
		"accounts": buildSanitizedAccountList(cfg),
	})
}

// handleFiles 返回文件列表并执行稳定排序（文件夹在先，文件按修改时间倒序），彻底剔除密钥与缩略图 Base64
func (s *WebServer) handleFiles(w http.ResponseWriter, r *http.Request) {
	s.engine.indexLock.RLock()
	list := make([]FileNode, 0, len(s.engine.masterIndex.Files))
	for _, f := range s.engine.masterIndex.Files {
		list = append(list, f)
	}
	s.engine.indexLock.RUnlock()

	// 动态向上递归汇总计算每个文件夹及其所有深层祖先文件夹的真实总大小与文件总数
	dirSizes := make(map[string]int64)
	dirCounts := make(map[string]int)

	for _, f := range list {
		if !f.IsDir {
			parts := strings.Split(strings.Trim(f.VirtualPath, "/"), "/")
			cur := ""
			for i := 0; i < len(parts)-1; i++ {
				cur += "/" + parts[i]
				dirSizes[cur] += f.Size
				dirCounts[cur]++
			}
		}
	}
	for i := range list {
		if list[i].IsDir {
			list[i].Size = dirSizes[list[i].VirtualPath]
			list[i].DirectCount = dirCounts[list[i].VirtualPath]
		}
		// 彻底移除前端绝不需要的加密密钥与巨型 Base64 缩略图字符串
		list[i].CipherKeyBase64 = ""
		list[i].ThumbBase64 = ""
		list[i].Chunks = nil
		if list[i].IsZipFolder {
			list[i].IsMedia = false
		} else if !list[i].IsDir && (list[i].IsMedia || isMediaExt(list[i].Name)) {
			list[i].IsMedia = true
		}
	}

	sort.Slice(list, func(i, j int) bool {
		iFolder := list[i].IsDir || list[i].IsZipFolder
		jFolder := list[j].IsDir || list[j].IsZipFolder
		if iFolder != jFolder {
			return iFolder // 文件夹与 ZIP 文件夹统一排在普通文件前面
		}
		return list[i].ModTime.After(list[j].ModTime) // 默认新修改的文件排在上面
	})

	writeJSON(w, list)
}

// handleTasks 在锁内深拷贝任务快照后释放锁再写 HTTP JSON，杜绝持锁写网络与并发切片读写竞态
func (s *WebServer) handleTasks(w http.ResponseWriter, r *http.Request) {
	s.engine.tasksLock.RLock()
	list := make([]TransferTask, 0, len(s.engine.tasks))
	for _, t := range s.engine.tasks {
		if t == nil {
			continue
		}
		cp := *t
		cp.CompletedChunks = append([]int(nil), t.CompletedChunks...)
		cp.ActiveChunks = append([]int(nil), t.ActiveChunks...)
		cp.RetryingChunks = append([]int(nil), t.RetryingChunks...)
		cp.WritingChunks = append([]int(nil), t.WritingChunks...)
		cp.FailedChunks = append([]int(nil), t.FailedChunks...)
		cp.Logs = append([]string(nil), t.Logs...)
		list = append(list, cp)
	}
	s.engine.tasksLock.RUnlock()

	sort.Slice(list, func(i, j int) bool {
		return list[i].CreatedAt.Before(list[j].CreatedAt)
	})

	writeJSON(w, list)
}

func (s *WebServer) handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", 405)
		return
	}

	cfg := GetConfigSnapshot()
	if !cfg.IsConfigured() {
		s.engine.LogError("UPLOAD", "上传被拒：未配置邮箱或授权码")
		http.Error(w, "请先在设置中填写授权码连入 QQ 邮箱", 400)
		return
	}

	// 自动自愈保障：若主连接当前处于未就绪状态，立即尝试自动恢复重连并接入工作目录
	if s.engine.imapClient == nil || !s.engine.imapClient.IsConnected() {
		s.engine.LogDebug("IMAP", "上传主连接未就绪，正在重连")
		if cErr := s.engine.imapClient.Connect(); cErr != nil {
			s.engine.LogError("UPLOAD", fmt.Sprintf("上传主连接重连失败: %v", cErr))
			http.Error(w, fmt.Sprintf("IMAP 链接恢复受阻，请检查授权码或网络: %v", cErr), 500)
			return
		}
		_ = s.engine.imapClient.EnsureAndSelectFolder(cfg.StorageFolder)
		s.engine.LogDebug("IMAP", fmt.Sprintf("上传主连接已恢复: %s", cfg.StorageFolder))
	}

	// 严格禁止无授权任意本机路径 local_path 直读，改用真正零磁盘临时文件的 MultipartReader 流式管道直传
	mr, err := r.MultipartReader()
	if err != nil {
		s.engine.LogError("UPLOAD", fmt.Sprintf("上传表单解析失败: %v", err))
		http.Error(w, "请使用 multipart/form-data 上传文件", 400)
		return
	}

	vPath := r.URL.Query().Get("virtual_path")
	taskID := r.URL.Query().Get("task_id")
	var thumbBase64 string
	var declaredSize int64
	if szStr := r.URL.Query().Get("file_size"); szStr != "" {
		declaredSize, _ = strconv.ParseInt(szStr, 10, 64)
	}

	for {
		part, pErr := mr.NextPart()
		if pErr == io.EOF {
			break
		}
		if pErr != nil {
			s.engine.LogError("UPLOAD", fmt.Sprintf("读取上传流失败: %v", pErr))
			http.Error(w, "读取上传流失败", 400)
			return
		}
		fieldName := part.FormName()
		switch fieldName {
		case "local_path":
			_ = part.Close()
			http.Error(w, "出于安全策略已禁用任意本地路径直传", http.StatusForbidden)
			return
		case "virtual_path":
			b, _ := io.ReadAll(io.LimitReader(part, 8192))
			_ = part.Close()
			if sVal := strings.TrimSpace(string(b)); sVal != "" {
				vPath = sVal
			}
		case "task_id":
			b, _ := io.ReadAll(io.LimitReader(part, 256))
			_ = part.Close()
			if sVal := strings.TrimSpace(string(b)); sVal != "" {
				taskID = sVal
			}
		case "thumb_base64":
			b, _ := io.ReadAll(io.LimitReader(part, 2*1024*1024))
			_ = part.Close()
			thumbBase64 = string(b)
		case "file_size":
			b, _ := io.ReadAll(io.LimitReader(part, 64))
			_ = part.Close()
			if n, nErr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); nErr == nil && n >= 0 {
				declaredSize = n
			}
		case "file":
			fileName := sanitizeShareFileName(part.FileName())
			if vPath == "" {
				vPath = "/" + fileName
			}
			if taskID == "" {
				taskID = fmt.Sprintf("task_%d", time.Now().UnixNano())
			}
			fileSize := declaredSize
			if fileSize <= 0 && r.ContentLength > 0 {
				// 兼容未显式传 file_size 的客户端（若表单其他字段较小，作为初始估算，<=64MB 会在 UploadStream 精确修正）
				fileSize = r.ContentLength
			}
			chunkSize := cfg.ChunkSizeBytes
			if chunkSize <= 0 {
				chunkSize = 52428799
			}
			rawChunkSize := RawChunkSizeFromTarget(chunkSize)
			totalChunks := int((fileSize + rawChunkSize - 1) / rawChunkSize)
			if totalChunks <= 0 {
				totalChunks = 1
			}
			task := &TransferTask{
				TaskID:      taskID,
				VirtualPath: vPath,
				FileName:    fileName,
				TotalSize:   fileSize,
				Type:        "upload",
				Status:      "running",
				Stage:       StageScanning,
				TotalChunks: totalChunks,
				CreatedAt:   time.Now(),
			}

			s.engine.tasksLock.Lock()
			s.engine.tasks[taskID] = task
			s.engine.tasksLock.Unlock()

			s.engine.LogInfo("UPLOAD", fmt.Sprintf("开始上传: %s (%s -> %s)", fileName, formatBytes(fileSize), vPath))
			upErr := s.engine.UploadStream(task, part, fileName, fileSize, vPath, thumbBase64)
			_ = part.Close()
			if upErr != nil {
				s.engine.tasksLock.RLock()
				curSt := task.Status
				s.engine.tasksLock.RUnlock()
				if curSt == "cancelled" {
					writeJSON(w, map[string]string{"task_id": taskID, "status": "cancelled", "stage_detail": "上传已由用户主动取消"})
					return
				}
				s.engine.LogError("UPLOAD", fmt.Sprintf("上传失败 [%s]: %v", fileName, upErr))
				http.Error(w, "上传失败: "+upErr.Error(), 500)
				return
			}

			s.engine.tasksLock.RLock()
			curSt := task.Status
			curDetail := task.StageDetail
			s.engine.tasksLock.RUnlock()
			if curSt == "cancelled" {
				writeJSON(w, map[string]string{"task_id": taskID, "status": "cancelled", "stage_detail": "上传已由用户主动取消"})
				return
			}

			s.engine.LogInfo("UPLOAD", fmt.Sprintf("上传完成: %s", fileName))
			writeJSON(w, map[string]string{"task_id": taskID, "status": "completed", "stage_detail": curDetail})
			return
		default:
			_ = part.Close()
		}
	}

	http.Error(w, "未收到有效文件数据", 400)
}

// handleUploadFolderZip 接收文件夹流式上传，自适应打包为标准 ZIP（媒体 Store + 文本 Deflate），再复用加密切片通道上传入库
func (s *WebServer) handleUploadFolderZip(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", 405)
		return
	}

	cfg := GetConfigSnapshot()
	if !cfg.IsConfigured() {
		s.engine.LogError("UPLOAD", "ZIP 上传被拒：未配置邮箱或授权码")
		http.Error(w, "请先在设置中填写授权码连入 QQ 邮箱", 400)
		return
	}

	if s.engine.imapClient == nil || !s.engine.imapClient.IsConnected() {
		s.engine.LogDebug("IMAP", "上传主连接未就绪，正在重连")
		if cErr := s.engine.imapClient.Connect(); cErr != nil {
			s.engine.LogError("UPLOAD", fmt.Sprintf("ZIP 上传主连接重连失败: %v", cErr))
			http.Error(w, fmt.Sprintf("IMAP 链接恢复受阻，请检查授权码或网络: %v", cErr), 500)
			return
		}
		_ = s.engine.imapClient.EnsureAndSelectFolder(cfg.StorageFolder)
	}

	mr, err := r.MultipartReader()
	if err != nil {
		s.engine.LogError("UPLOAD", fmt.Sprintf("ZIP 上传表单解析失败: %v", err))
		http.Error(w, "请使用 multipart/form-data 上传文件夹", 400)
		return
	}

	parentPath := strings.TrimSpace(r.URL.Query().Get("parent_path"))
	if parentPath == "" {
		parentPath = "/"
	}
	folderName := strings.TrimSpace(r.URL.Query().Get("folder_name"))
	taskID := strings.TrimSpace(r.URL.Query().Get("task_id"))
	var declaredRawSize int64
	if szStr := r.URL.Query().Get("total_raw_size"); szStr != "" {
		declaredRawSize, _ = strconv.ParseInt(szStr, 10, 64)
	}
	var emptyDirs []string

	// 预读元数据字段，直到遇到第一个 rel_path / file_mtime / file 或 EOF
	var firstPendingRel string
	var firstPendingMTime time.Time
	var firstFilePart io.ReadCloser
	var firstFileName string

	for {
		part, pErr := mr.NextPart()
		if pErr == io.EOF {
			break
		}
		if pErr != nil {
			http.Error(w, "读取文件夹上传流失败: "+pErr.Error(), 400)
			return
		}
		fn := part.FormName()
		switch fn {
		case "parent_path":
			b, _ := io.ReadAll(io.LimitReader(part, 8192))
			_ = part.Close()
			if v := strings.TrimSpace(string(b)); v != "" {
				parentPath = v
			}
		case "folder_name":
			b, _ := io.ReadAll(io.LimitReader(part, 1024))
			_ = part.Close()
			if v := strings.TrimSpace(string(b)); v != "" {
				folderName = v
			}
		case "task_id":
			b, _ := io.ReadAll(io.LimitReader(part, 256))
			_ = part.Close()
			if v := strings.TrimSpace(string(b)); v != "" {
				taskID = v
			}
		case "total_raw_size":
			b, _ := io.ReadAll(io.LimitReader(part, 64))
			_ = part.Close()
			if n, nErr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); nErr == nil && n >= 0 {
				declaredRawSize = n
			}
		case "empty_dirs":
			b, _ := io.ReadAll(io.LimitReader(part, 4*1024*1024))
			_ = part.Close()
			var dirs []string
			if json.Unmarshal(b, &dirs) == nil {
				emptyDirs = append(emptyDirs, dirs...)
			}
		case "rel_path":
			b, _ := io.ReadAll(io.LimitReader(part, 8192))
			_ = part.Close()
			firstPendingRel = strings.TrimSpace(string(b))
			goto startPack
		case "file_mtime":
			b, _ := io.ReadAll(io.LimitReader(part, 64))
			_ = part.Close()
			if ms, mErr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); mErr == nil && ms > 0 {
				firstPendingMTime = time.UnixMilli(ms)
			}
			goto startPack
		case "file":
			firstFilePart = part
			firstFileName = part.FileName()
			goto startPack
		default:
			_ = part.Close()
		}
	}

startPack:
	folderName = sanitizeShareFileName(folderName)
	if folderName == "" || folderName == "unnamed_file" {
		if firstFilePart != nil {
			_ = firstFilePart.Close()
		}
		http.Error(w, "缺少有效的文件夹名称", 400)
		return
	}
	parentPath = strings.ReplaceAll(parentPath, "\\", "/")
	if parentPath != "/" {
		parentPath = "/" + strings.Trim(parentPath, "/")
	}
	var targetVPath string
	if parentPath == "/" {
		targetVPath = "/" + folderName
	} else {
		targetVPath = parentPath + "/" + folderName
	}
	if taskID == "" {
		taskID = fmt.Sprintf("task_zip_%d", time.Now().UnixNano())
	}

	chunkSize := cfg.ChunkSizeBytes
	if chunkSize <= 0 {
		chunkSize = 52428799
	}
	rawChunkSize := RawChunkSizeFromTarget(chunkSize)
	estChunks := int((declaredRawSize + rawChunkSize - 1) / rawChunkSize)
	if estChunks <= 0 {
		estChunks = 1
	}

	task := &TransferTask{
		TaskID:      taskID,
		VirtualPath: targetVPath,
		FileName:    folderName + " (ZIP)",
		TotalSize:   declaredRawSize,
		Type:        "upload",
		Status:      "running",
		Stage:       StageCompress,
		StageDetail: "正在本地自适应打包为 ZIP 归档...",
		TotalChunks: estChunks,
		CreatedAt:   time.Now(),
	}
	s.engine.tasksLock.Lock()
	s.engine.tasks[taskID] = task
	s.engine.tasksLock.Unlock()

	packCtx, packCancel := context.WithCancel(r.Context())
	s.engine.RegisterCancelToken(taskID, packCancel)

	_ = os.MkdirAll("temp", 0755)
	tempZipPath := filepath.Join("temp", fmt.Sprintf("folder_pack_%s_%d.zip", sanitizeShareFileName(taskID), time.Now().UnixNano()))
	defer func() {
		packCancel()
		_ = os.Remove(tempZipPath)
	}()

	select {
	case zipPackSem <- struct{}{}:
	default:
		s.engine.tasksLock.Lock()
		task.StageDetail = "排队等待打包槽位..."
		task.SpeedMBs = 0
		s.engine.tasksLock.Unlock()
		select {
		case zipPackSem <- struct{}{}:
		case <-packCtx.Done():
			if firstFilePart != nil {
				_ = firstFilePart.Close()
			}
			s.engine.RemoveCancelToken(taskID)
			s.engine.tasksLock.Lock()
			if task.Status != "cancelled" {
				task.Status = "cancelled"
			}
			s.engine.tasksLock.Unlock()
			writeJSON(w, map[string]string{"task_id": taskID, "status": "cancelled", "stage_detail": "ZIP 打包已取消"})
			return
		}
		s.engine.tasksLock.Lock()
		task.StageDetail = "正在本地自适应打包为 ZIP 归档..."
		s.engine.tasksLock.Unlock()
	}
	packSemReleased := false
	releasePackSem := func() {
		if !packSemReleased {
			packSemReleased = true
			<-zipPackSem
		}
	}
	defer releasePackSem()

	s.engine.LogInfo("UPLOAD", fmt.Sprintf("开始打包 ZIP: %s (%s -> %s)", folderName, formatBytes(declaredRawSize), targetVPath))

	var prevPart io.ReadCloser
	pendingRel := firstPendingRel
	pendingMTime := firstPendingMTime
	consumedFirstFile := false

	nextFile := func() (*ZipPackInputFile, error) {
		if prevPart != nil {
			_ = prevPart.Close()
			prevPart = nil
		}
		if firstFilePart != nil && !consumedFirstFile {
			consumedFirstFile = true
			prevPart = firstFilePart
			rel := pendingRel
			if rel == "" {
				rel = firstFileName
			}
			mt := pendingMTime
			pendingRel = ""
			pendingMTime = time.Time{}
			return &ZipPackInputFile{RelPath: rel, ModTime: mt, Reader: firstFilePart}, nil
		}

		for {
			part, pErr := mr.NextPart()
			if pErr == io.EOF {
				return nil, io.EOF
			}
			if pErr != nil {
				return nil, pErr
			}
			switch part.FormName() {
			case "rel_path":
				b, _ := io.ReadAll(io.LimitReader(part, 8192))
				_ = part.Close()
				pendingRel = strings.TrimSpace(string(b))
			case "file_mtime":
				b, _ := io.ReadAll(io.LimitReader(part, 64))
				_ = part.Close()
				if ms, mErr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); mErr == nil && ms > 0 {
					pendingMTime = time.UnixMilli(ms)
				}
			case "empty_dirs":
				_ = part.Close()
			case "file":
				prevPart = part
				rel := pendingRel
				if rel == "" {
					rel = part.FileName()
				}
				mt := pendingMTime
				pendingRel = ""
				pendingMTime = time.Time{}
				return &ZipPackInputFile{RelPath: rel, ModTime: mt, Reader: part}, nil
			default:
				_ = part.Close()
			}
		}
	}

	packStart := time.Now()
	zipSize, fileCount, entries, packErr := CreateZipArchiveFromStream(packCtx, tempZipPath, emptyDirs, nextFile, func(written int64) {
		s.engine.tasksLock.Lock()
		if declaredRawSize > 0 {
			pct := float64(written) / float64(declaredRawSize) * 100.0
			if pct > 99.0 {
				pct = 99.0
			}
			task.ProgressPct = pct
			task.Transferred = written
		}
		dur := time.Since(packStart).Seconds()
		if dur > 0 {
			task.SpeedMBs = (float64(written) / (1024 * 1024)) / dur
		}
		task.Stage = StageCompress
		task.StageDetail = fmt.Sprintf("正在自适应打包 ZIP (%s)...", formatBytes(written))
		s.engine.tasksLock.Unlock()
	})
	if prevPart != nil {
		_ = prevPart.Close()
	}
	releasePackSem()

	if packErr != nil {
		s.engine.RemoveCancelToken(taskID)
		s.engine.tasksLock.Lock()
		curSt := task.Status
		if curSt != "cancelled" {
			task.Status = "failed"
			task.Stage = StageFailed
			task.SpeedMBs = 0
			task.ActiveChunks = nil
			task.WritingChunks = nil
			task.RetryingChunks = nil
			task.FailedChunks = []int{1}
			task.Error = packErr.Error()
		}
		s.engine.tasksLock.Unlock()
		if curSt == "cancelled" || packCtx.Err() != nil {
			writeJSON(w, map[string]string{"task_id": taskID, "status": "cancelled", "stage_detail": "ZIP 打包已取消"})
			return
		}
		s.engine.LogError("UPLOAD", fmt.Sprintf("打包 ZIP 失败 [%s]: %v", folderName, packErr))
		http.Error(w, "文件夹打包失败: "+packErr.Error(), 500)
		return
	}

	s.engine.LogInfo("UPLOAD", fmt.Sprintf("ZIP 打包完成: %s (%s, %d 个文件)", folderName, formatBytes(zipSize), fileCount))

	zipFile, err := os.Open(tempZipPath)
	if err != nil {
		s.engine.RemoveCancelToken(taskID)
		s.engine.tasksLock.Lock()
		task.Status = "failed"
		task.Stage = StageFailed
		task.SpeedMBs = 0
		task.ActiveChunks = nil
		task.FailedChunks = []int{1}
		task.Error = "打开临时 ZIP 失败: " + err.Error()
		s.engine.tasksLock.Unlock()
		http.Error(w, "打开临时 ZIP 失败: "+err.Error(), 500)
		return
	}
	defer zipFile.Close()

	// 重置进度交由 UploadStream 真实驱动切片上传
	realChunks := int((zipSize + rawChunkSize - 1) / rawChunkSize)
	if realChunks <= 0 {
		realChunks = 1
	}
	s.engine.tasksLock.Lock()
	task.TotalSize = zipSize
	task.Transferred = 0
	task.ProgressPct = 0
	task.TotalChunks = realChunks
	task.Stage = StageScanning
	task.StageDetail = "ZIP 打包完毕，正在计算校验特征并准备上传..."
	s.engine.tasksLock.Unlock()

	upErr := s.engine.UploadStreamWithOptions(task, zipFile, folderName, zipSize, targetVPath, "", UploadStreamOptions{
		IsZipFolder:        true,
		DirectCount:        fileCount,
		PrebuiltZipEntries: entries,
	})
	if upErr != nil {
		s.engine.tasksLock.RLock()
		curSt := task.Status
		s.engine.tasksLock.RUnlock()
		if curSt == "cancelled" {
			writeJSON(w, map[string]string{"task_id": taskID, "status": "cancelled", "stage_detail": "上传已由用户主动取消"})
			return
		}
		s.engine.LogError("UPLOAD", fmt.Sprintf("ZIP 上传失败 [%s]: %v", folderName, upErr))
		http.Error(w, "上传失败: "+upErr.Error(), 500)
		return
	}

	s.engine.tasksLock.RLock()
	curSt := task.Status
	curDetail := task.StageDetail
	s.engine.tasksLock.RUnlock()
	if curSt == "cancelled" {
		writeJSON(w, map[string]string{"task_id": taskID, "status": "cancelled", "stage_detail": "上传已由用户主动取消"})
		return
	}

	writeJSON(w, map[string]interface{}{
		"task_id":      taskID,
		"status":       "completed",
		"stage_detail": curDetail,
		"zip_size":     zipSize,
		"file_count":   fileCount,
	})
}

// handleZipEntries 读取 ZIP 文件夹内部目录树（方案 B：优先命中本地缓存，否则仅按需拉取末尾切片解析）
func (s *WebServer) handleZipEntries(w http.ResponseWriter, r *http.Request) {
	vPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if vPath == "" {
		http.Error(w, "缺少 path 参数", 400)
		return
	}
	s.engine.indexLock.RLock()
	node, exists := s.engine.masterIndex.Files[vPath]
	s.engine.indexLock.RUnlock()

	if !exists || !node.IsZipFolder {
		http.Error(w, "未找到对应的 ZIP 文件夹", 404)
		return
	}

	entries, err := s.engine.GetZipFolderEntries(node)
	if err != nil {
		s.engine.LogError("PREVIEW", fmt.Sprintf("读取 ZIP 目录失败 [%s]: %v", node.Name, err))
		http.Error(w, "读取 ZIP 目录失败: "+err.Error(), 500)
		return
	}

	writeJSON(w, map[string]interface{}{
		"status":       "ok",
		"zip_path":     node.VirtualPath,
		"zip_name":     node.Name,
		"zip_size":     node.Size,
		"direct_count": node.DirectCount,
		"entries":      entries,
	})
}

// handleZipPreview 方案 B 按需局部拉片预览 ZIP 内部单个文件（支持图片、视频 Range 边下边播、音频、PDF、纯文本/代码）
func (s *WebServer) handleZipPreview(w http.ResponseWriter, r *http.Request) {
	vPath := strings.TrimSpace(r.URL.Query().Get("path"))
	rawInner := strings.TrimSpace(r.URL.Query().Get("inner"))
	if vPath == "" || rawInner == "" {
		http.Error(w, "缺少 path 或 inner 参数", 400)
		return
	}
	cleanInner, err := sanitizeZipEntryRelPath(rawInner)
	if err != nil {
		http.Error(w, "非法内部文件路径: "+err.Error(), 400)
		return
	}

	s.engine.indexLock.RLock()
	node, exists := s.engine.masterIndex.Files[vPath]
	s.engine.indexLock.RUnlock()
	if !exists || !node.IsZipFolder {
		http.Error(w, "未找到对应的 ZIP 文件夹", 404)
		return
	}

	entries, err := s.engine.GetZipFolderEntries(node)
	if err != nil {
		http.Error(w, "读取 ZIP 目录失败: "+err.Error(), 500)
		return
	}

	var target *ZipEntryInfo
	for i := range entries {
		if !entries[i].IsDir && entries[i].Path == cleanInner {
			target = &entries[i]
			break
		}
	}
	if target == nil {
		http.Error(w, "ZIP 文件夹中未找到指定文件", 404)
		return
	}

	readerAt, err := s.engine.OpenChunkedZipReaderAt(node)
	if err != nil {
		http.Error(w, "初始化按需拉片引擎失败: "+err.Error(), 500)
		return
	}

	readSeeker, streamReader, err := OpenZipEntryStream(readerAt, node.Size, *target)
	if err != nil {
		http.Error(w, "打开 ZIP 内部文件失败: "+err.Error(), 500)
		return
	}
	if streamReader != nil {
		defer streamReader.Close()
	}

	contentType := detectPreviewContentType(target.Name)
	applyPreviewSecurityHeaders(w, contentType)

	// 文本/代码预览保护：默认最多传输 2MB，防止超大日志文件卡死浏览器 DOM
	if isTextPreviewExt(target.Name) {
		const maxTextBytes = 2 * 1024 * 1024
		var src io.Reader = readSeeker
		if src == nil {
			src = streamReader
		}
		data, rErr := io.ReadAll(io.LimitReader(src, maxTextBytes+1))
		if rErr != nil {
			http.Error(w, "读取文本内容失败: "+rErr.Error(), 500)
			return
		}
		if len(data) > maxTextBytes {
			data = data[:maxTextBytes]
			w.Header().Set("X-QMD-Truncated", "1")
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)
		return
	}

	// 支持 ZIP 内部视频的 FFmpeg 实时音频转码兼容（如杜比 E-AC-3/AC-3/DTS MKV）
	if r.URL.Query().Get("transcode") == "1" {
		ffmpegBin := findFFmpeg()
		if ffmpegBin != "" {
			var src io.Reader = readSeeker
			if src == nil {
				src = streamReader
			}
			w.Header().Set("Content-Type", "video/mp4")
			applyPreviewSecurityHeaders(w, "video/mp4")
			w.Header().Set("Cache-Control", "no-cache")
			args := []string{
				"-i", "pipe:0",
				"-c:v", "copy",
				"-c:a", "aac",
				"-b:a", "192k",
				"-ac", "2",
				"-movflags", "frag_keyframe+empty_moov+default_base_moof",
				"-f", "mp4",
				"pipe:1",
			}
			cmd := exec.CommandContext(r.Context(), ffmpegBin, args...)
			cmd.Stdin = src
			cmd.Stdout = w
			errBuf := newBoundedStderrBuffer(4096)
			cmd.Stderr = errBuf
			_ = cmd.Run()
			return
		}
	}

	// Store 模式：直接走 http.ServeContent，原生支持 HTTP 206 Range 边下边播与进度条拖拽（只拉局部切片）
	if readSeeker != nil {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Accept-Ranges", "bytes")
		http.ServeContent(w, r, target.Name, target.ModTime, readSeeker)
		return
	}

	// Deflate 模式：若为中小文件且带 Range 请求（例如老 ZIP 里被 Deflate 压过的音视频/PDF），读入内存转 ServeContent 支持 Range；否则流式直出
	if r.Header.Get("Range") != "" && target.Size > 0 && target.Size <= 50*1024*1024 {
		buf, rErr := io.ReadAll(io.LimitReader(streamReader, 50*1024*1024+1))
		if rErr != nil {
			http.Error(w, "解压文件失败: "+rErr.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Accept-Ranges", "bytes")
		http.ServeContent(w, r, target.Name, target.ModTime, bytes.NewReader(buf))
		return
	}

	w.Header().Set("Content-Type", contentType)
	if target.Size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(target.Size, 10))
	}
	_, _ = io.Copy(w, streamReader)
}

// findFFmpeg 智能探测系统中可用的 ffmpeg 执行程序（同级目录优先，其次当前目录与环境变量）
func findFFmpeg() string {
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		p := filepath.Join(dir, "ffmpeg.exe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
		pUnix := filepath.Join(dir, "ffmpeg")
		if _, err := os.Stat(pUnix); err == nil {
			return pUnix
		}
	}
	if _, err := os.Stat("ffmpeg.exe"); err == nil {
		return "ffmpeg.exe"
	}
	if _, err := os.Stat("ffmpeg"); err == nil {
		return "./ffmpeg"
	}
	if p, err := exec.LookPath("ffmpeg"); err == nil {
		return p
	}
	return ""
}

func (s *WebServer) handlePreview(w http.ResponseWriter, r *http.Request) {
	vPath := r.URL.Query().Get("path")
	s.engine.indexLock.RLock()
	node, exists := s.engine.masterIndex.Files[vPath]
	s.engine.indexLock.RUnlock()

	if !exists {
		http.Error(w, "文件或文件夹未找到", 404)
		return
	}

	// 文件夹打包 ZIP 下载支持（使用随机临时文件避免并发覆盖 + 标准 Content-Disposition 转义）
	if node.IsDir {
		zipName := sanitizeShareFileName(node.Name) + ".zip"
		_ = os.MkdirAll("temp", 0755)
		tmpF, tmpErr := os.CreateTemp("temp", "pkg_"+sanitizeShareFileName(node.ID)+"_*.zip")
		if tmpErr != nil {
			http.Error(w, "创建临时打包文件失败: "+tmpErr.Error(), 500)
			return
		}
		tempZipPath := tmpF.Name()
		_ = tmpF.Close()
		defer os.Remove(tempZipPath)

		if err := s.engine.DownloadFolderAsZip(node, tempZipPath); err != nil {
			http.Error(w, "文件夹打包下载失败: "+err.Error(), 500)
			return
		}
		if fi, err := os.Stat(tempZipPath); err == nil {
			w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": zipName}))
		http.ServeFile(w, r, tempZipPath)
		return
	}

	// 确定落地目录：优先保存至用户配置的下载目录，严格防路径穿越
	configLock.RLock()
	downloadDir := strings.TrimSpace(GlobalConfig.DownloadDir)
	configLock.RUnlock()

	safeNodeName := sanitizeShareFileName(node.Name)
	targetFilePath := ""
	if downloadDir != "" {
		if candidate, pErr := safeJoinUnderDir(downloadDir, safeNodeName); pErr == nil {
			if _, doneErr := os.Stat(candidate + ".done"); doneErr == nil {
				// 必须校验体积严格一致，防止不同目录同名文件串读或覆盖下载目录已有文件
				if fi, stErr := os.Stat(candidate); stErr == nil && !fi.IsDir() && fi.Size() == node.Size {
					targetFilePath = candidate
				}
			}
		}
	}
	if targetFilePath == "" {
		_ = os.MkdirAll("temp", 0755)
		candidate, pErr := safeJoinUnderDir("temp", fmt.Sprintf("%s_%s", sanitizeShareFileName(node.ID), safeNodeName))
		if pErr != nil {
			http.Error(w, "非法文件名", 400)
			return
		}
		targetFilePath = candidate
	}

	partFilePath := targetFilePath + ".part"

	targetDone := targetFilePath + ".done"
	partDone := partFilePath + ".done"

	_, doneTargetErr := os.Stat(targetDone)
	_, donePartErr := os.Stat(partDone)
	fiTarget, statTargetErr := os.Stat(targetFilePath)
	fiPart, statPartErr := os.Stat(partFilePath)

	transcodeParam := r.URL.Query().Get("transcode")

	// 动态双轨文件解析：优先已完成的正式文件，平滑兼容下载中的 .part 临时文件
	getValidMediaFilePath := func() string {
		if fi, err := os.Stat(targetFilePath); err == nil && fi.Size() > 0 {
			return targetFilePath
		}
		if fi, err := os.Stat(partFilePath); err == nil && fi.Size() > 0 {
			return partFilePath
		}
		return targetFilePath
	}

	// 极其关键：因为 .part 文件在启动时就执行了 Truncate(node.Size) 磁盘空间预分配，
	// 所以 fiPart.Size() 从第 0 秒起就等于 node.Size！绝不能用 Size == node.Size 判定完成，
	// 必须严格且唯一检验 .done 完成印记文件，否则会导致后续所有跳转误以为文件已 100% 下载完毕而跳过插队！
	isComplete := false
	if statTargetErr == nil && doneTargetErr == nil && (node.Size == 0 || fiTarget.Size() == node.Size) {
		isComplete = true
	} else if statPartErr == nil && donePartErr == nil && (node.Size == 0 || fiPart.Size() == node.Size) {
		isComplete = true
	}

	taskID := "task_prev_" + node.ID
	chunkSize := node.ChunkSizeBytes
	if chunkSize <= 0 {
		chunkSize = GetConfigSnapshot().ChunkSizeBytes
	}
	if chunkSize <= 0 {
		chunkSize = 52428799
	}
	rawChunkSize := RawChunkSizeFromTarget(chunkSize)
	totChunks := node.TotalChunks
	if totChunks <= 0 {
		totChunks = int((node.Size + rawChunkSize - 1) / rawChunkSize)
	}
	if totChunks <= 0 {
		totChunks = 1
	}
	allCompleted := make([]int, totChunks)
	for i := 0; i < totChunks; i++ {
		allCompleted[i] = i + 1
	}

	if isComplete {
		// 文件本地已预载/下载完毕，立即向任务列表挂载或对齐已完成状态，界面展示“✔ 已下载完毕”与 100% 进度
		s.engine.tasksLock.Lock()
		task, taskExists := s.engine.tasks[taskID]
		if !taskExists {
			task = &TransferTask{
				TaskID:      taskID,
				VirtualPath: vPath,
				FileName:    node.Name,
				TotalSize:   node.Size,
				Type:        "preview",
				CreatedAt:   time.Now(),
			}
			s.engine.tasks[taskID] = task
		}
		task.Status = "completed"
		task.Stage = StageCompleted
		task.StageDetail = "✔ 本地已完全预载/已下载完毕，可直接离线秒播"
		task.Transferred = node.Size
		task.ProgressPct = 100.0
		task.SpeedMBs = 0
		task.TotalChunks = totChunks
		task.CompletedChunks = allCompleted
		task.ActiveChunks = nil
		task.WritingChunks = nil
		s.engine.tasksLock.Unlock()
	} else {
		// 动态定位已有传输任务（严格按 VirtualPath 精确匹配，防止不同目录同名文件互相串绑）
		s.engine.tasksLock.RLock()
		for _, t := range s.engine.tasks {
			if (t.Type == "preview" || t.Type == "download") && t.VirtualPath == vPath && (t.Status == "running" || t.Status == "pending") {
				taskID = t.TaskID
				break
			}
		}
		s.engine.tasksLock.RUnlock()

		s.engine.tasksLock.Lock()
		task, taskExists := s.engine.tasks[taskID]
		needStart := !taskExists || task.Status == "cancelled" || task.Status == "failed"
		if needStart {
			task = &TransferTask{
				TaskID:      taskID,
				VirtualPath: vPath,
				FileName:    node.Name,
				TotalSize:   node.Size,
				Type:        "preview",
				Status:      "running",
				Stage:       StageDownloading,
				StageDetail: "正在拉取流式切片缓冲...",
				CreatedAt:   time.Now(),
			}
			s.engine.tasks[taskID] = task
		}
		s.engine.tasksLock.Unlock()

		if needStart {
			go func() {
				_ = s.engine.DownloadStream(task, node, targetFilePath)
			}()
		}

		// 检查用户是否拖动了播放控制条 (Range Seek 动态插队调度)
		// 注意：开启 FFmpeg 音频转码 (transcodeParam == "1") 时，客户端寻道完全由下方的 ?t= 参数接管；
		// 严禁在此处被浏览器的底层元数据探测 (如读取尾部 cues/moov 的 Range 请求) 误触发游标跳跃！
		rangeHdr := r.Header.Get("Range")
		targetChunk := 0
		if transcodeParam != "1" && strings.HasPrefix(rangeHdr, "bytes=") {
			byteSpec := strings.TrimPrefix(rangeHdr, "bytes=")
			if comma := strings.IndexByte(byteSpec, ','); comma != -1 {
				byteSpec = byteSpec[:comma]
			}
			parts := strings.SplitN(strings.TrimSpace(byteSpec), "-", 2)
			if len(parts) == 2 {
				if parts[0] != "" {
					if startByte, sErr := strconv.ParseInt(parts[0], 10, 64); sErr == nil && startByte > 0 {
						targetChunk = int(startByte/rawChunkSize) + 1
					}
				} else if parts[1] != "" && node.Size > 0 {
					// 兼容后缀范围 Range: bytes=-N（例如播放器探测文件末尾元数据）
					if suffixLen, sErr := strconv.ParseInt(parts[1], 10, 64); sErr == nil && suffixLen > 0 {
						startByte := node.Size - suffixLen
						if startByte < 0 {
							startByte = 0
						}
						targetChunk = int(startByte/rawChunkSize) + 1
					}
				}
			}
		}

		if transcodeParam != "1" && targetChunk > 0 {
			s.engine.tasksLock.RLock()
			completedList := append([]int(nil), task.CompletedChunks...)
			totalC := task.TotalChunks
			cursor := task.PlayCursor
			s.engine.tasksLock.RUnlock()

			if totalC <= 0 && node.Size > 0 && rawChunkSize > 0 {
				totalC = int((node.Size + rawChunkSize - 1) / rawChunkSize)
			}
			lastChunkEstSize := node.Size - int64(totalC-1)*rawChunkSize

			// 改进 1：智能识别底层播放器尾部元数据探测 (Cues/moov)
			// 当目标分片为尾部分片 (Chunk N，或末片<15MB时的倒数第二片 Chunk N-1)，且系统处于起播/初期缓冲阶段时 (首分片或第二分片未完，或播放游标尚未后移)，
			// 属于浏览器底层容器解包探测，绝非用户主动拖拽进度条！
			// 此时严禁调用 PrioritizeTaskChunk，严禁篡改 PlayCursor，严禁触发急救熔断与错峰让位掐断正在高速拉取的第 2 分片！
			isTailMetaProbe := false
			if totalC >= 2 && (targetChunk == totalC || (totalC >= 3 && targetChunk == totalC-1 && lastChunkEstSize < TailMetadataMinChunkSize)) {
				hasC1Done := false
				hasC2Done := false
				for _, c := range completedList {
					if c == 1 {
						hasC1Done = true
					}
					if c == 2 {
						hasC2Done = true
					}
				}
				if !hasC1Done || !hasC2Done || cursor <= 2 {
					isTailMetaProbe = true
				}
			}

			if isTailMetaProbe {
				s.engine.LogDebug("STREAM", fmt.Sprintf("探测媒体尾部分片 #%d", targetChunk))
			} else {
				// 真实用户拖拽寻道：立即锁定播放游标并掐断旧分片！
				s.engine.PrioritizeTaskChunk(taskID, targetChunk)
			}

			isTargetReady := false
			for _, c := range completedList {
				if c == targetChunk {
					isTargetReady = true
					break
				}
			}

			if !isTargetReady {
				// 平滑等待插队分片落盘，客户端断开连接时优雅退出
				waitTimeout := time.After(60 * time.Second)
				checkTicker := time.NewTicker(100 * time.Millisecond)
				defer checkTicker.Stop()

			waitSeekLoop:
				for {
					select {
					case <-r.Context().Done():
						return
					case <-waitTimeout:
						break waitSeekLoop
					case <-checkTicker.C:
						s.engine.tasksLock.RLock()
						cList := task.CompletedChunks
						tStatus := task.Status
						s.engine.tasksLock.RUnlock()

						if tStatus == "failed" || tStatus == "cancelled" {
							break waitSeekLoop
						}
						for _, c := range cList {
							if c == targetChunk {
								break waitSeekLoop
							}
						}
					}
				}
			}
		}

		// 边下边播就绪守卫：图片、文本、音频、PDF 只需首片或完成即放行，视频需首尾元数据切片就绪
		isFastReadyType := false
		ext := strings.ToLower(filepath.Ext(node.Name))
		if ext == ".jpg" || ext == ".jpeg" || ext == ".png" || ext == ".webp" || ext == ".gif" || ext == ".bmp" || ext == ".svg" || ext == ".pdf" || ext == ".mp3" || ext == ".wav" || ext == ".ogg" || ext == ".m4a" || ext == ".flac" || ext == ".aac" || ext == ".opus" || isTextPreviewExt(node.Name) {
			isFastReadyType = true
		}

		timeout := time.After(60 * time.Second)
		ticker := time.NewTicker(150 * time.Millisecond)
		defer ticker.Stop()

	waitLoop:
		for {
			select {
			case <-r.Context().Done():
				return
			case <-timeout:
				break waitLoop
			case <-ticker.C:
				s.engine.tasksLock.RLock()
				curStatus := task.Status
				completedChunks := append([]int(nil), task.CompletedChunks...)
				s.engine.tasksLock.RUnlock()

				if curStatus == "failed" || curStatus == "cancelled" {
					break waitLoop
				}

				if isFastReadyType {
					if curStatus == "completed" || len(completedChunks) > 0 {
						break waitLoop
					}
				} else {
					hasChunk1 := false
					totalC := task.TotalChunks
					lastChunkEstSize := node.Size - int64(totalC-1)*rawChunkSize
					hasChunkLast := (totalC <= 1)
					hasChunkPenultimate := (totalC < 3 || lastChunkEstSize >= TailMetadataMinChunkSize)

					for _, c := range completedChunks {
						if c == 1 {
							hasChunk1 = true
						}
						if totalC > 1 && c == totalC {
							hasChunkLast = true
						}
						if totalC >= 3 && lastChunkEstSize < TailMetadataMinChunkSize && c == totalC-1 {
							hasChunkPenultimate = true
						}
					}
					if (hasChunk1 && hasChunkLast && hasChunkPenultimate) || curStatus == "completed" {
						break waitLoop
					}
				}
			}
		}

		// 严格安全守护：无论何种文件类型，任务失败/取消或目标分片超时未就绪时绝不下发预分配全零 .part 脏数据
		if !isComplete {
			s.engine.tasksLock.RLock()
			cChunks := append([]int(nil), task.CompletedChunks...)
			tStatus := task.Status
			tErr := task.Error
			s.engine.tasksLock.RUnlock()

			if tStatus == "failed" || tStatus == "cancelled" {
				http.Error(w, "分片缓冲异常中断: "+tErr, http.StatusInternalServerError)
				return
			}
			if tStatus != "completed" {
				hasChunk := func(idx int) bool {
					for _, c := range cChunks {
						if c == idx {
							return true
						}
					}
					return false
				}
				if targetChunk > 0 && !hasChunk(targetChunk) {
					w.Header().Set("Retry-After", "1")
					http.Error(w, "目标分片缓冲超时，请稍后重试", http.StatusServiceUnavailable)
					return
				}
				if targetChunk == 0 && !hasChunk(1) {
					w.Header().Set("Retry-After", "1")
					http.Error(w, "首分片缓冲超时，请稍后重试", http.StatusServiceUnavailable)
					return
				}
			}
		}
	}

	// 检查是否开启了 FFmpeg 实时音频转码兼容模式 (针对浏览器无法原生解码杜比 E-AC-3/AC-3/DTS 的 MKV 视频)
	ffmpegBin := findFFmpeg()
	if transcodeParam == "1" && ffmpegBin != "" {
		startSecVal := 0.0
		if tSec := strings.TrimSpace(r.URL.Query().Get("t")); tSec != "" {
			if parsedT, tErr := strconv.ParseFloat(tSec, 64); tErr == nil && !math.IsNaN(parsedT) && !math.IsInf(parsedT, 0) && parsedT >= 0 && parsedT <= 86400*7 {
				startSecVal = parsedT
			}
		}
		startTimeSec := strconv.FormatFloat(startSecVal, 'f', 3, 64)

		// 关键联动：当转码请求指定了时间戳 t (如 t=8706)，必须精准换算对应分片并触发云端紧急插队落盘！
		if !isComplete {
			startSecF := startSecVal
			durSecF, _ := strconv.ParseFloat(r.URL.Query().Get("dur"), 64)
			if durSecF <= 0 {
				durSecF = 7200 // 兜底 2 小时
			}

			configLock.RLock()
			chunkSize := GlobalConfig.ChunkSizeBytes
			configLock.RUnlock()
			if node.ChunkSizeBytes > 0 {
				chunkSize = node.ChunkSizeBytes
			}
			if chunkSize <= 0 {
				chunkSize = 52428799
			}
			rawChunkSize := RawChunkSizeFromTarget(chunkSize)

			targetChunk := 1
			if startSecF > 0 && durSecF > 0 && node.Size > 0 {
				ratio := startSecF / durSecF
				if ratio > 1.0 {
					ratio = 1.0
				}
				targetByte := int64(ratio * float64(node.Size))
				targetChunk = int(targetByte/rawChunkSize) + 1
				if targetChunk < 1 {
					targetChunk = 1
				}
			}

			taskID := "task_prev_" + node.ID
			s.engine.tasksLock.RLock()
			for _, t := range s.engine.tasks {
				if (t.Type == "preview" || t.Type == "download") && t.VirtualPath == vPath && (t.Status == "running" || t.Status == "pending" || t.Status == "completed") {
					taskID = t.TaskID
					break
				}
			}
			task, taskExists := s.engine.tasks[taskID]
			var cList []int
			totalChks := 0
			if taskExists && task != nil {
				cList = append([]int(nil), task.CompletedChunks...)
				totalChks = task.TotalChunks
				if task.TotalChunks > 0 && targetChunk > task.TotalChunks {
					targetChunk = task.TotalChunks
				}
			}
			s.engine.tasksLock.RUnlock()

			// 核心原则：无论目标分片当前是否已在本地落盘，只要用户发起了寻道/起播请求，
			// 都必须【无条件立即更新播放游标】并触发寻道打断，
			// 确保后台下载调度器把工作重心牢牢锁定在用户当前观影点 targetChunk 及后续分片上，
			// 绝不允许下载游标停留在旧时间点、源源不断偷跑下载几十个历史无用切片导致播放卡死！
			s.engine.PrioritizeTaskChunk(taskID, targetChunk)

			hasTargetInit := false
			hasNextInit := false
			for _, c := range cList {
				if c == targetChunk {
					hasTargetInit = true
				}
				if c == targetChunk+1 {
					hasNextInit = true
				}
			}
			// 严格防跳尾缓冲判定：目标分片与其紧随的下一分片必须同时落盘 (或已是全片末尾分片)，
			// 才能视为真正就绪；若只下完了 targetChunk 而 targetChunk+1 还是 0x00 空洞，
			// 必须进入等待队列等待 targetChunk+1 (通常仅需 5~8 秒)，绝不能让 FFmpeg 撞见空洞跳至片尾！
			targetReady := hasTargetInit && (hasNextInit || (totalChks > 0 && targetChunk >= totalChks))

			if !targetReady {
				s.engine.LogDebug("STREAM", fmt.Sprintf("寻道至 %ss (分片 #%d)，等待缓冲", startTimeSec, targetChunk))

				waitTimeout := time.After(90 * time.Second)
				checkTicker := time.NewTicker(100 * time.Millisecond)
				defer checkTicker.Stop()
				var targetFinishedAt time.Time

			waitTranscodeSeek:
				for {
					select {
					case <-r.Context().Done():
						return
					case <-waitTimeout:
						// 超时前做最终原子核验：如果目标分片已在磁盘上，放行启动起播
						s.engine.tasksLock.RLock()
						if t, ok := s.engine.tasks[taskID]; ok && t != nil {
							for _, c := range t.CompletedChunks {
								if c == targetChunk {
									targetReady = true
									break
								}
							}
						}
						s.engine.tasksLock.RUnlock()
						break waitTranscodeSeek
					case <-checkTicker.C:
						s.engine.tasksLock.RLock()
						var curCList []int
						tStatus := ""
						curTotal := 0
						if t, ok := s.engine.tasks[taskID]; ok && t != nil {
							curCList = append([]int(nil), t.CompletedChunks...)
							tStatus = t.Status
							curTotal = t.TotalChunks
						}
						s.engine.tasksLock.RUnlock()
						if tStatus == "failed" || tStatus == "cancelled" {
							break waitTranscodeSeek
						}
						hasTargetNow := false
						hasNextNow := false
						for _, c := range curCList {
							if c == targetChunk {
								hasTargetNow = true
							}
							if c == targetChunk+1 {
								hasNextNow = true
							}
						}
						// 核心防跳尾原则：
						// 1. 目标起播分片 targetChunk 必须落盘
						// 2. 紧随其后的下一分片 targetChunk + 1 也必须落盘 (或已是全片末尾分片)，
						//    确保 FFmpeg 拥有至少连续两个分片 (100MB+) 的充足连续缓冲，
						//    绝对严禁在读完单片后撞见 0x00 空洞直接导致 FFmpeg EBML 解复用器跳跃至尾部！
						// 3. 兜底保护：若目标分片就绪后超过 15 秒下一分片仍未就绪，允许放行
						if hasTargetNow {
							if targetFinishedAt.IsZero() {
								targetFinishedAt = time.Now()
							}
							if hasNextNow || (curTotal > 0 && targetChunk >= curTotal) || time.Since(targetFinishedAt) > 15*time.Second {
								targetReady = true
								break waitTranscodeSeek
							}
						}
					}
				}

				// 极其关键：若目标分片仍未就绪，绝对严禁让 FFmpeg 启动去读空洞！
				if !targetReady {
					s.engine.tasksLock.RLock()
					tStatus := ""
					if t, ok := s.engine.tasks[taskID]; ok && t != nil {
						tStatus = t.Status
					}
					s.engine.tasksLock.RUnlock()

					if tStatus == "cancelled" {
						s.engine.LogDebug("STREAM", fmt.Sprintf("预览已关闭，退出分片 #%d 等待", targetChunk))
						return
					}
					s.engine.LogWarn("STREAM", fmt.Sprintf("寻道缓冲超时: 分片 #%d 未就绪", targetChunk))
					http.Error(w, "流式寻道缓冲超时，请稍后重试", http.StatusGatewayTimeout)
					return
				}
			} else {
				s.engine.LogDebug("STREAM", fmt.Sprintf("寻道至 %ss (分片 #%d) 缓冲就绪", startTimeSec, targetChunk))
			}
		}

		w.Header().Set("Content-Type", "video/mp4")
		w.Header().Set("Cache-Control", "no-cache")

		realInputPath := getValidMediaFilePath()
		args := []string{
			"-ss", startTimeSec,
			"-re",
			"-i", realInputPath,
			"-c:v", "copy",
			"-c:a", "aac",
			"-b:a", "192k",
			"-ac", "2",
			"-movflags", "frag_keyframe+empty_moov+default_base_moof",
			"-f", "mp4",
			"pipe:1",
		}

		// 绑定 r.Context()，客户端关窗或寻道立即终止 FFmpeg 子进程，杜绝僵尸进程与 Windows 文件锁残留
		cmd := exec.CommandContext(r.Context(), ffmpegBin, args...)
		cmd.Stdout = w
		errBuf := newBoundedStderrBuffer(4096)
		cmd.Stderr = errBuf

		s.engine.LogDebug("PREVIEW", fmt.Sprintf("FFmpeg 音频转码: %s (%ss)", node.Name, startTimeSec))
		if runErr := cmd.Run(); runErr != nil {
			if r.Context().Err() != nil {
				s.engine.LogDebug("PREVIEW", "客户端断开，停止音频转码")
				return
			}
			errStr := strings.TrimSpace(errBuf.String())
			if len(errStr) > 300 {
				errStr = errStr[len(errStr)-300:]
			}
			s.engine.LogWarn("PREVIEW", fmt.Sprintf("FFmpeg 异常退出: %v (%s)", runErr, errStr))
		}
		return
	}

	actualServePath := getValidMediaFilePath()
	file, err := os.Open(actualServePath)
	if err != nil {
		altPath := targetFilePath
		if actualServePath == targetFilePath {
			altPath = partFilePath
		}
		if file, err = os.Open(altPath); err != nil {
			http.Error(w, "无法读取预览文件流: "+err.Error(), 500)
			return
		}
	}
	defer file.Close()

	fi, err := file.Stat()
	if err != nil {
		http.Error(w, "无法获取预览文件状态: "+err.Error(), 500)
		return
	}

	// 统一识别标准 MIME 类型（支持图片、视频、音频、PDF、纯文本/代码，强制防同源脚本执行）
	contentType := detectPreviewContentType(node.Name)
	applyPreviewSecurityHeaders(w, contentType)

	// 纯文本/代码上限保护（最大 2MB，防止超大文本拖垮浏览器）
	if isTextPreviewExt(node.Name) {
		const maxTextBytes = 2 * 1024 * 1024
		data, rErr := io.ReadAll(io.LimitReader(file, maxTextBytes+1))
		if rErr != nil {
			http.Error(w, "读取文本内容失败: "+rErr.Error(), 500)
			return
		}
		if len(data) > maxTextBytes {
			data = data[:maxTextBytes]
			w.Header().Set("X-QMD-Truncated", "1")
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)
		return
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Accept-Ranges", "bytes")

	// 使用 http.ServeContent 原生支持 HTTP 206 边下边播与视频进度条任意拖拽 (Seek)
	http.ServeContent(w, r, node.Name, fi.ModTime(), file)
}

func (s *WebServer) handleMkdir(w http.ResponseWriter, r *http.Request) {
	vPath := r.FormValue("path")
	if vPath == "" {
		http.Error(w, "Path cannot be empty", 400)
		return
	}
	targetFolder := r.FormValue("target_folder")
	configLock.RLock()
	currentFolder := GlobalConfig.StorageFolder
	configLock.RUnlock()

	vPath = strings.ReplaceAll(vPath, "\\", "/")
	vPath = "/" + strings.Trim(vPath, "/")
	parts := strings.Split(vPath, "/")
	name := parts[len(parts)-1]

	// 若指定了目标隔离空间且不等于当前空间，通过统一事务方法安全写入目标空间主索引
	if targetFolder != "" && targetFolder != ToDisplayFolder(currentFolder) && ToCanonicalFolder(targetFolder) != currentFolder {
		targetCanonical := ToCanonicalFolder(targetFolder)
		if _, err := s.engine.UpdateRemoteFolderIndex(targetCanonical, func(targetIdx *MasterIndex) error {
			if existing, ok := targetIdx.Files[vPath]; ok && !existing.IsDir {
				return fmt.Errorf("目标路径已存在同名文件或压缩文件夹: %s", name)
			}
			// 自动补齐父级目录（若父级被非目录占用则拒绝）
			segs := strings.Split(strings.Trim(vPath, "/"), "/")
			curDir := ""
			for i := 0; i < len(segs)-1; i++ {
				curDir += "/" + segs[i]
				if existing, ok := targetIdx.Files[curDir]; ok {
					if !existing.IsDir {
						return fmt.Errorf("父路径已存在同名文件或压缩文件夹: %s", curDir)
					}
					continue
				}
				targetIdx.Files[curDir] = FileNode{
					ID:          fmt.Sprintf("dir_%d_%d", time.Now().UnixNano(), i),
					Name:        segs[i],
					VirtualPath: curDir,
					IsDir:       true,
					StorageType: StorageTypeDir,
					ModTime:     time.Now(),
				}
			}
			if _, ok := targetIdx.Files[vPath]; !ok {
				targetIdx.Files[vPath] = FileNode{
					ID:          fmt.Sprintf("dir_%d", time.Now().UnixNano()),
					Name:        name,
					VirtualPath: vPath,
					IsDir:       true,
					StorageType: StorageTypeDir,
					ModTime:     time.Now(),
				}
			}
			return nil
		}); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, map[string]string{"status": "ok"})
		return
	}

	s.engine.indexLock.Lock()
	if existing, ok := s.engine.masterIndex.Files[vPath]; ok {
		if !existing.IsDir {
			s.engine.indexLock.Unlock()
			http.Error(w, fmt.Sprintf("目标路径已存在同名文件或压缩文件夹: %s", name), http.StatusConflict)
			return
		}
		s.engine.indexLock.Unlock()
		writeJSON(w, map[string]string{"status": "ok"})
		return
	}
	// 检查父级目录不得与已有文件或 ZIP 文件夹冲突
	segs := strings.Split(strings.Trim(vPath, "/"), "/")
	curDir := ""
	for i := 0; i < len(segs)-1; i++ {
		curDir += "/" + segs[i]
		if existing, ok := s.engine.masterIndex.Files[curDir]; ok && !existing.IsDir {
			s.engine.indexLock.Unlock()
			http.Error(w, fmt.Sprintf("父路径已存在同名文件或压缩文件夹: %s", curDir), http.StatusConflict)
			return
		}
	}
	s.engine.masterIndex.Files[vPath] = FileNode{
		ID:          fmt.Sprintf("dir_%d", time.Now().UnixNano()),
		Name:        name,
		VirtualPath: vPath,
		IsDir:       true,
		StorageType: StorageTypeDir,
		ModTime:     time.Now(),
	}
	s.engine.masterIndex.Version++
	s.engine.indexLock.Unlock()

	s.engine.LogInfo("INDEX", fmt.Sprintf("新建文件夹: %s", vPath))
	if err := s.engine.SyncMasterIndexToCloud(); err != nil {
		s.engine.LogError("INDEX", fmt.Sprintf("新建文件夹同步索引失败: %v", err))
	}
	writeJSON(w, map[string]string{"status": "ok"})
}


func (s *WebServer) handleCopy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", 405)
		return
	}
	var req struct {
		Paths        []string `json:"paths"`
		TargetDir    string   `json:"target_dir"`
		TargetFolder string   `json:"target_folder,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}

	req.TargetDir = strings.ReplaceAll(req.TargetDir, "\\", "/")
	for i := range req.Paths {
		req.Paths[i] = strings.ReplaceAll(req.Paths[i], "\\", "/")
	}

	configLock.RLock()
	currentFolderCanonical := GlobalConfig.StorageFolder
	currentFolderDisplay := ToDisplayFolder(currentFolderCanonical)
	configLock.RUnlock()

	// 1. 跨隔离空间批量物理复制（单次报头扫描 + 单次批量 COPY + 单次目标索引提交）
	if strings.TrimSpace(req.TargetFolder) != "" &&
		req.TargetFolder != currentFolderDisplay &&
		ToCanonicalFolder(req.TargetFolder) != currentFolderCanonical {

		if err := s.engine.CopyFilesToFolder(req.Paths, req.TargetFolder, req.TargetDir); err != nil {
			s.engine.LogError("SYSTEM", fmt.Sprintf("跨空间批量复制失败 -> [%s]: %v", req.TargetFolder, err))
			writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error()})
			return
		}
		s.engine.LogInfo("SYSTEM", fmt.Sprintf("已跨空间复制 %d 项至 [%s]:%s", len(req.Paths), req.TargetFolder, req.TargetDir))
		writeJSON(w, map[string]string{"status": "ok"})
		return
	}

	// 2. 本空间内部快速复制 (CoW 零网络流量)
	if err := s.engine.CopyItems(req.Paths, req.TargetDir); err != nil {
		s.engine.LogError("SYSTEM", fmt.Sprintf("复制至 [%s] 失败: %v", req.TargetDir, err))
		http.Error(w, err.Error(), 500)
		return
	}
	s.engine.LogInfo("SYSTEM", fmt.Sprintf("已复制 %d 项至 %s", len(req.Paths), req.TargetDir))
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *WebServer) handleMove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", 405)
		return
	}
	var req struct {
		Paths        []string `json:"paths"`
		TargetDir    string   `json:"target_dir"`
		TargetFolder string   `json:"target_folder,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}

	req.TargetDir = strings.ReplaceAll(req.TargetDir, "\\", "/")
	for i := range req.Paths {
		req.Paths[i] = strings.ReplaceAll(req.Paths[i], "\\", "/")
	}

	configLock.RLock()
	currentFolderCanonical := GlobalConfig.StorageFolder
	currentFolderDisplay := ToDisplayFolder(currentFolderCanonical)
	configLock.RUnlock()

	// 1. 跨隔离空间批量物理迁移（单次报头扫描 + 单次批量 COPY + 单次双端索引提交）
	if strings.TrimSpace(req.TargetFolder) != "" &&
		req.TargetFolder != currentFolderDisplay &&
		ToCanonicalFolder(req.TargetFolder) != currentFolderCanonical {

		if err := s.engine.MoveFilesToFolder(req.Paths, req.TargetFolder, req.TargetDir); err != nil {
			s.engine.LogError("SYSTEM", fmt.Sprintf("跨空间批量移动失败 -> [%s]: %v", req.TargetFolder, err))
			writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error()})
			return
		}
		s.engine.LogInfo("SYSTEM", fmt.Sprintf("已跨空间移动 %d 项至 [%s]", len(req.Paths), req.TargetFolder))
		writeJSON(w, map[string]string{"status": "ok"})
		return
	}

	// 2. 本空间内部普通移动
	if err := s.engine.MoveItems(req.Paths, req.TargetDir); err != nil {
		s.engine.LogError("SYSTEM", fmt.Sprintf("移动至 [%s] 失败: %v", req.TargetDir, err))
		http.Error(w, err.Error(), 500)
		return
	}
	s.engine.LogInfo("SYSTEM", fmt.Sprintf("已移动 %d 项至 %s", len(req.Paths), req.TargetDir))
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *WebServer) handleRename(w http.ResponseWriter, r *http.Request) {
	oldPath := strings.ReplaceAll(r.FormValue("old_path"), "\\", "/")
	newPath := strings.ReplaceAll(r.FormValue("new_path"), "\\", "/")

	if err := s.engine.RenameFileNode(oldPath, newPath); err != nil {
		s.engine.LogError("SYSTEM", fmt.Sprintf("重命名失败 %s -> %s: %v", oldPath, newPath, err))
		http.Error(w, err.Error(), 500)
		return
	}
	s.engine.LogInfo("SYSTEM", fmt.Sprintf("已重命名: %s -> %s", oldPath, newPath))
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *WebServer) handleDelete(w http.ResponseWriter, r *http.Request) {
	path := r.FormValue("path")

	if err := s.engine.DeleteFileFromStorage(path); err != nil {
		s.engine.LogError("SYSTEM", fmt.Sprintf("删除失败 [%s]: %v", path, err))
		http.Error(w, err.Error(), 500)
		return
	}
	s.engine.LogInfo("SYSTEM", fmt.Sprintf("已删除: %s", path))
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *WebServer) handleBatchDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", 405)
		return
	}

	var req struct {
		Paths []string `json:"paths"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}

	for i := range req.Paths {
		req.Paths[i] = strings.ReplaceAll(req.Paths[i], "\\", "/")
	}

	if err := s.engine.DeleteMultipleItems(req.Paths); err != nil {
		s.engine.LogError("SYSTEM", fmt.Sprintf("批量删除 %d 项失败: %v", len(req.Paths), err))
		http.Error(w, err.Error(), 500)
		return
	}
	s.engine.LogInfo("SYSTEM", fmt.Sprintf("已删除 %d 项", len(req.Paths)))
	writeJSON(w, map[string]string{"status": "ok"})
}

func cloneHealthCheckReport(src *HealthCheckReport) *HealthCheckReport {
	if src == nil {
		return nil
	}
	cp := *src
	if len(src.OrphanFiles) > 0 {
		cp.OrphanFiles = append([]FileNode(nil), src.OrphanFiles...)
	}
	if len(src.OrphanChunkSeqs) > 0 {
		cp.OrphanChunkSeqs = append([]uint32(nil), src.OrphanChunkSeqs...)
	}
	if len(src.OrphanChunkUIDs) > 0 {
		cp.OrphanChunkUIDs = append([]uint32(nil), src.OrphanChunkUIDs...)
	}
	if len(src.OrphanDraftUIDs) > 0 {
		cp.OrphanDraftUIDs = append([]uint32(nil), src.OrphanDraftUIDs...)
	}
	if len(src.OrphanInboxUIDs) > 0 {
		cp.OrphanInboxUIDs = append([]uint32(nil), src.OrphanInboxUIDs...)
	}
	if len(src.IncompleteFiles) > 0 {
		cp.IncompleteFiles = append([]string(nil), src.IncompleteFiles...)
	}
	if len(src.GhostEntries) > 0 {
		cp.GhostEntries = append([]string(nil), src.GhostEntries...)
	}
	return &cp
}

func (s *WebServer) currentHealthContext() (epoch int64, folder string, idxVer int64) {
	if s.engine != nil {
		epoch = s.engine.AccountEpoch()
		s.engine.indexLock.RLock()
		idxVer = s.engine.masterIndex.Version
		s.engine.indexLock.RUnlock()
	}
	configLock.RLock()
	folder = GlobalConfig.StorageFolder
	configLock.RUnlock()
	return epoch, folder, idxVer
}

func (s *WebServer) setCachedHealthReport(rep *HealthCheckReport) {
	if rep == nil {
		return
	}
	epoch, folder, idxVer := s.currentHealthContext()
	if rep.TargetFolder != "" {
		folder = rep.TargetFolder
	}
	s.healthCacheMu.Lock()
	s.healthCache = &cachedHealthCheck{
		report:         cloneHealthCheckReport(rep),
		accountEpoch:   epoch,
		targetFolder:   folder,
		masterIndexVer: idxVer,
		hasMainScan:    true,
		createdAt:      time.Now(),
	}
	s.healthCacheMu.Unlock()
}

func (s *WebServer) mergeExternalResidualsIntoCache(ext *ExternalResidualsReport) {
	if ext == nil {
		return
	}
	epoch, folder, idxVer := s.currentHealthContext()
	s.healthCacheMu.Lock()
	defer s.healthCacheMu.Unlock()
	if s.healthCache != nil &&
		s.healthCache.report != nil &&
		s.healthCache.accountEpoch == epoch &&
		s.healthCache.targetFolder == folder &&
		s.healthCache.masterIndexVer == idxVer &&
		time.Since(s.healthCache.createdAt) <= healthReportCacheTTL {
		s.healthCache.report.DraftsFolder = ext.DraftsFolder
		s.healthCache.report.OrphanDraftUIDs = append([]uint32(nil), ext.OrphanDraftUIDs...)
		s.healthCache.report.OrphanDraftsCount = ext.OrphanDraftsCount
		s.healthCache.report.OrphanInboxUIDs = append([]uint32(nil), ext.OrphanInboxUIDs...)
		s.healthCache.report.OrphanInboxCount = ext.OrphanInboxCount
		s.healthCache.createdAt = time.Now()
		return
	}
	// 若无有效主扫描缓存，记录外部残留结果但标记 hasMainScan=false，修复时仍会补扫主空间
	s.healthCache = &cachedHealthCheck{
		report: &HealthCheckReport{
			MasterIndexVer:    idxVer,
			TargetFolder:      folder,
			DraftsFolder:      ext.DraftsFolder,
			OrphanDraftUIDs:   append([]uint32(nil), ext.OrphanDraftUIDs...),
			OrphanDraftsCount: ext.OrphanDraftsCount,
			OrphanInboxUIDs:   append([]uint32(nil), ext.OrphanInboxUIDs...),
			OrphanInboxCount:  ext.OrphanInboxCount,
			Message:           ext.Message,
		},
		accountEpoch:   epoch,
		targetFolder:   folder,
		masterIndexVer: idxVer,
		hasMainScan:    false,
		createdAt:      time.Now(),
	}
}

func (s *WebServer) getValidCachedHealthReport() *HealthCheckReport {
	rep, _ := s.getValidCachedHealthReportWithFlag()
	return rep
}

func (s *WebServer) getValidCachedHealthReportWithFlag() (*HealthCheckReport, bool) {
	epoch, folder, idxVer := s.currentHealthContext()
	s.healthCacheMu.Lock()
	defer s.healthCacheMu.Unlock()
	if s.healthCache == nil || s.healthCache.report == nil {
		return nil, false
	}
	if s.healthCache.accountEpoch != epoch ||
		s.healthCache.targetFolder != folder ||
		s.healthCache.masterIndexVer != idxVer ||
		time.Since(s.healthCache.createdAt) > healthReportCacheTTL {
		s.healthCache = nil
		return nil, false
	}
	return cloneHealthCheckReport(s.healthCache.report), s.healthCache.hasMainScan
}

func (s *WebServer) invalidateHealthReportCache() {
	s.healthCacheMu.Lock()
	s.healthCache = nil
	s.healthCacheMu.Unlock()
}

func (s *WebServer) handleHealthCheck(w http.ResponseWriter, r *http.Request) {
	if s.engine == nil || s.engine.imapClient == nil || !s.engine.imapClient.IsConnected() {
		writeJSON(w, map[string]interface{}{
			"error": "邮箱尚未连入，请先在设置中填写授权码完成初始化",
		})
		return
	}

	scope := strings.TrimSpace(r.URL.Query().Get("scope"))
	if scope == "residuals" {
		ext, err := s.checker.ScanExternalResiduals()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		s.mergeExternalResidualsIntoCache(ext)
		writeJSON(w, ext)
		return
	}

	includeResiduals := r.URL.Query().Get("include_residuals") == "1"
	report, err := s.checker.RunHealthCheckWithOptions(HealthCheckOptions{
		IncludeResiduals: includeResiduals,
	})
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.setCachedHealthReport(report)
	writeJSON(w, report)
}

func (s *WebServer) handleHealthRepair(w http.ResponseWriter, r *http.Request) {
	s.engine.LogInfo("INDEX", "开始存储对账修复")

	rep, hasMainScan := s.getValidCachedHealthReportWithFlag()
	if rep != nil && hasMainScan {
		s.engine.LogDebug("INDEX", "复用短时对账扫描快照执行修复，免除二次全量扫描")
	} else {
		cachedResiduals := rep
		var err error
		rep, err = s.checker.RunHealthCheck()
		if err != nil {
			s.engine.LogError("INDEX", "对账扫描失败: "+err.Error())
			writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error()})
			return
		}
		if cachedResiduals != nil {
			rep.DraftsFolder = cachedResiduals.DraftsFolder
			rep.OrphanDraftUIDs = append([]uint32(nil), cachedResiduals.OrphanDraftUIDs...)
			rep.OrphanDraftsCount = cachedResiduals.OrphanDraftsCount
			rep.OrphanInboxUIDs = append([]uint32(nil), cachedResiduals.OrphanInboxUIDs...)
			rep.OrphanInboxCount = cachedResiduals.OrphanInboxCount
		}
	}
	defer s.invalidateHealthReportCache()

	repairedCount := len(rep.OrphanFiles)
	ghostCount := len(rep.GhostEntries)
	orphanChunksCount := len(rep.OrphanChunkUIDs)
	if orphanChunksCount == 0 {
		orphanChunksCount = len(rep.OrphanChunkSeqs)
	}
	orphanDraftsCount := 0
	orphanInboxCount := 0

	if repairedCount > 0 || ghostCount > 0 {
		if repairedCount > 0 {
			s.engine.LogInfo("INDEX", fmt.Sprintf("补录 %d 项孤儿文件", repairedCount))
		}
		if ghostCount > 0 {
			s.engine.LogInfo("INDEX", fmt.Sprintf("清理 %d 项失效索引", ghostCount))
		}
		if err := s.checker.RepairOrphansAndGhosts(rep.OrphanFiles, rep.GhostEntries); err != nil {
			s.engine.LogWarn("INDEX", "索引更新提示: "+err.Error())
		}
	}

	if orphanChunksCount > 0 {
		s.engine.LogInfo("INDEX", fmt.Sprintf("清理 %d 封残留分片", orphanChunksCount))
		var pErr error
		if len(rep.OrphanChunkUIDs) > 0 {
			pErr = s.checker.RepairPurgeOrphanChunkUIDs(rep.TargetFolder, rep.OrphanChunkUIDs)
		} else {
			pErr = s.checker.RepairPurgeOrphanChunks(rep.OrphanChunkSeqs)
		}
		if pErr != nil {
			s.engine.LogWarn("INDEX", "清理残留分片提示: "+pErr.Error())
		}
	}

	var inboxUIDs []uint32
	if len(rep.OrphanInboxUIDs) > 0 && !isInboxFolder(rep.TargetFolder) {
		inboxUIDs = rep.OrphanInboxUIDs
	}
	if (len(rep.OrphanDraftUIDs) > 0 && rep.DraftsFolder != "") || len(inboxUIDs) > 0 {
		dPurged, iPurged, extErr := s.checker.RepairPurgeExternalResiduals(rep.DraftsFolder, rep.OrphanDraftUIDs, inboxUIDs)
		orphanDraftsCount = dPurged
		orphanInboxCount = iPurged
		if extErr != nil {
			s.engine.LogWarn("INDEX", "清理外部残留提示: "+extErr.Error())
		}
	}

	s.engine.LogInfo("INDEX", fmt.Sprintf("对账修复完成：补录 %d 项，清理失效 %d 项，删除残留分片 %d 封，清理残留草稿 %d 封，清理收件箱残留 %d 封", repairedCount, ghostCount, orphanChunksCount, orphanDraftsCount, orphanInboxCount))
	writeJSON(w, map[string]interface{}{
		"status":               "ok",
		"task_id":              "health_repair",
		"repaired_count":       repairedCount,
		"ghost_count":          ghostCount,
		"orphan_chunks_purged": orphanChunksCount,
		"orphan_drafts_purged": orphanDraftsCount,
		"orphan_inbox_purged":  orphanInboxCount,
		"scanned_mails":        rep.TotalMailsScanned,
	})
}

func writeJSON(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(data)
}

func (s *WebServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	level := LogLevel(strings.ToUpper(r.URL.Query().Get("level")))
	module := r.URL.Query().Get("module")
	limitStr := r.URL.Query().Get("limit")
	limit := 20000
	if limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
			limit = l
		}
	}
	if r.URL.Query().Get("format") == "json" {
		logs := s.engine.GetStructuredLogs(level, module, limit)
		writeJSON(w, logs)
		return
	}
	logs := s.engine.GetGlobalLogs()
	writeJSON(w, logs)
}

func (s *WebServer) handleLogsClear(w http.ResponseWriter, r *http.Request) {
	s.engine.ClearLogs()
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *WebServer) handleTasksPauseAll(w http.ResponseWriter, r *http.Request) {
	s.engine.tasksLock.Lock()
	for _, t := range s.engine.tasks {
		if t.Status == "running" {
			t.Status = "paused"
		}
	}
	s.engine.tasksLock.Unlock()
	s.engine.LogInfo("TRANSFER", "全部暂停传输任务")
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *WebServer) handleTasksResumeAll(w http.ResponseWriter, r *http.Request) {
	s.engine.tasksLock.Lock()
	for _, t := range s.engine.tasks {
		if t.Status == "paused" {
			t.Status = "running"
		}
	}
	s.engine.tasksLock.Unlock()
	s.engine.LogInfo("TRANSFER", "全部恢复已暂停任务")
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *WebServer) handleTasksToggle(w http.ResponseWriter, r *http.Request) {
	taskID := r.URL.Query().Get("task_id")
	var logMsg string
	s.engine.tasksLock.Lock()
	if t, ok := s.engine.tasks[taskID]; ok {
		if t.Status == "running" {
			t.Status = "paused"
			logMsg = fmt.Sprintf("已暂停任务: %s", t.FileName)
		} else if t.Status == "paused" {
			t.Status = "running"
			logMsg = fmt.Sprintf("已恢复任务: %s", t.FileName)
		}
	}
	s.engine.tasksLock.Unlock()
	if logMsg != "" {
		s.engine.LogInfo("TRANSFER", logMsg)
	}
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *WebServer) handleTasksClearCompleted(w http.ResponseWriter, r *http.Request) {
	singleID := r.URL.Query().Get("task_id")
	if singleID != "" {
		s.engine.tasksLock.Lock()
		if t, ok := s.engine.tasks[singleID]; ok && t != nil {
			// 仅允许清理已终态任务，禁止清除进行中/已暂停任务以绕过活跃任务保护
			if t.Status == "completed" || t.Status == "failed" || t.Status == "cancelled" {
				delete(s.engine.tasks, singleID)
			}
		}
		s.engine.tasksLock.Unlock()
		writeJSON(w, map[string]string{"status": "ok"})
		return
	}

	clearType := r.URL.Query().Get("type")
	s.engine.tasksLock.Lock()
	for id, t := range s.engine.tasks {
		if clearType == "completed" {
			if t.Status == "completed" {
				delete(s.engine.tasks, id)
			}
		} else if clearType == "failed" {
			if t.Status == "failed" || t.Status == "cancelled" {
				delete(s.engine.tasks, id)
			}
		} else {
			// 包含 type=all, 彻底清空所有已完成、失败、已取消
			if t.Status == "completed" || t.Status == "failed" || t.Status == "cancelled" {
				delete(s.engine.tasks, id)
			}
		}
	}
	s.engine.tasksLock.Unlock()
	logDesc := "已完成与失败"
	if clearType == "completed" {
		logDesc = "已完成"
	} else if clearType == "failed" {
		logDesc = "失败/异常"
	} else if clearType == "all" || clearType == "all_ended" {
		logDesc = "所有终态"
	}
	s.engine.LogInfo("SYSTEM", fmt.Sprintf("已清空%s任务记录", logDesc))
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *WebServer) handleTasksCancel(w http.ResponseWriter, r *http.Request) {
	taskID := r.URL.Query().Get("task_id")
	if taskID == "" {
		http.Error(w, "task_id required", 400)
		return
	}
	reason := r.URL.Query().Get("reason")
	if reason == "" {
		reason = "user_click"
	}

	s.engine.CancelTaskWithReason(taskID, reason)
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *WebServer) handlePickDir(w http.ResponseWriter, r *http.Request) {
	if runtime.GOOS == "windows" {
		// 采用 Base64 编码穿透 Windows PowerShell 控制台默认 GBK 代码页，彻底杜绝中文路径乱码
		cmd := exec.Command("powershell", "-NoProfile", "-Command",
			`[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Add-Type -AssemblyName System.Windows.Forms; $f = New-Object Windows.Forms.FolderBrowserDialog; $f.Description = '请选择 QQMailDrive 本地下载保存目录'; if($f.ShowDialog() -eq 'OK'){ [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($f.SelectedPath)) }`)
		out, err := cmd.Output()
		if err == nil {
			raw := strings.TrimSpace(string(out))
			if raw != "" {
				path := raw
				if decoded, bErr := base64.StdEncoding.DecodeString(raw); bErr == nil && len(decoded) > 0 {
					path = string(decoded)
				}
				writeJSON(w, map[string]interface{}{"status": "ok", "path": path})
				return
			}
			writeJSON(w, map[string]interface{}{"status": "cancelled"})
			return
		}
	} else if runtime.GOOS == "darwin" {
		cmd := exec.Command("osascript", "-e", `POSIX path of (choose folder with prompt "请选择下载保存目录")`)
		out, err := cmd.Output()
		if err == nil {
			path := strings.TrimSpace(string(out))
			if path != "" {
				writeJSON(w, map[string]interface{}{"status": "ok", "path": path})
				return
			}
			writeJSON(w, map[string]interface{}{"status": "cancelled"})
			return
		}
	}

	writeJSON(w, map[string]interface{}{"status": "unsupported"})
}

func (s *WebServer) handleDownloadLocal(w http.ResponseWriter, r *http.Request) {
	vPath := r.URL.Query().Get("path")
	configLock.RLock()
	downloadDir := GlobalConfig.DownloadDir
	configLock.RUnlock()

	if strings.TrimSpace(downloadDir) == "" {
		downloadDir = "downloads" // 用户未指定时，默认落地到可执行文件所在目录下的 downloads/ 文件夹，防止退出时被 cleanTempDir 清理
	}

	s.engine.indexLock.RLock()
	node, exists := s.engine.masterIndex.Files[vPath]
	s.engine.indexLock.RUnlock()

	if !exists {
		s.engine.LogError("DOWNLOAD", fmt.Sprintf("下载路径不存在: %s", vPath))
		http.Error(w, "文件未找到", 404)
		return
	}

	_ = os.MkdirAll(downloadDir, 0755)
	var destName string
	if node.IsDir || node.IsZipFolder {
		destName = ZipDownloadName(node.Name)
	} else {
		destName = sanitizeShareFileName(node.Name)
	}
	destPath, pathErr := safeJoinUnderDir(downloadDir, destName)
	if pathErr != nil {
		http.Error(w, "非法下载文件名: "+pathErr.Error(), 400)
		return
	}

	// 秒级检测：若本地已存在该文件且有 .done 标记且体积严格一致，直接标记完成，零等待秒开
	if fi, err := os.Stat(destPath); err == nil && !fi.IsDir() && fi.Size() == node.Size {
		if _, doneErr := os.Stat(destPath + ".done"); doneErr == nil {
			taskID := fmt.Sprintf("task_dl_%d", time.Now().UnixNano())
			cSz := node.ChunkSizeBytes
			if cSz <= 0 {
				cSz = GetConfigSnapshot().ChunkSizeBytes
			}
			rawChunkSize := RawChunkSizeFromTarget(cSz)
			totChunks := node.TotalChunks
			if totChunks <= 0 {
				totChunks = int((node.Size + rawChunkSize - 1) / rawChunkSize)
			}
			if totChunks <= 0 {
				totChunks = 1
			}
			allC := make([]int, totChunks)
			for i := 0; i < totChunks; i++ {
				allC[i] = i + 1
			}
			task := &TransferTask{
				TaskID:          taskID,
				VirtualPath:     vPath,
				FileName:        node.Name,
				TotalSize:       node.Size,
				Type:            "download",
				Status:          "completed",
				Stage:           StageCompleted,
				StageDetail:     "✔ 本地已存在完整文件，秒级校验完成",
				Transferred:     node.Size,
				ProgressPct:     100.0,
				SpeedMBs:        0,
				TotalChunks:     totChunks,
				CompletedChunks: allC,
				CreatedAt:       time.Now(),
			}
			s.engine.tasksLock.Lock()
			s.engine.tasks[taskID] = task
			s.engine.tasksLock.Unlock()
			s.engine.LogInfo("DOWNLOAD", fmt.Sprintf("本地文件已存在，跳过下载: %s", destPath))
			writeJSON(w, map[string]interface{}{"status": "ok", "task_id": taskID, "saved_path": destPath, "file_name": node.Name})
			return
		}
	}

	s.engine.LogInfo("DOWNLOAD", fmt.Sprintf("开始下载: %s -> %s", node.Name, destPath))

	prevTaskID := "task_prev_" + node.ID
	var inheritedChunks []int
	s.engine.tasksLock.RLock()
	if pt, ok := s.engine.tasks[prevTaskID]; ok && pt != nil {
		inheritedChunks = append([]int(nil), pt.CompletedChunks...)
	}
	s.engine.tasksLock.RUnlock()

	// 若此前有预览任务在占用该文件，立即平滑交接
	s.engine.CancelTaskWithReason(prevTaskID, "task_superseded")
	time.Sleep(100 * time.Millisecond)

	taskID := fmt.Sprintf("task_dl_%d", time.Now().UnixNano())
	initTotalChunks := node.TotalChunks
	if initTotalChunks <= 0 {
		if node.IsDir {
			initTotalChunks = 1
		} else {
			cSz := node.ChunkSizeBytes
			if cSz <= 0 {
				cSz = GetConfigSnapshot().ChunkSizeBytes
			}
			rawSz := RawChunkSizeFromTarget(cSz)
			initTotalChunks = int((node.Size + rawSz - 1) / rawSz)
			if initTotalChunks <= 0 {
				initTotalChunks = 1
			}
		}
	}
	task := &TransferTask{
		TaskID:          taskID,
		VirtualPath:     vPath,
		FileName:        node.Name,
		TotalSize:       node.Size,
		TotalChunks:     initTotalChunks,
		Type:            "download",
		Status:          "running",
		Stage:           StageDownloading,
		StageDetail:     "正在连接云端邮箱准备拉取切片...",
		CompletedChunks: inheritedChunks,
		CreatedAt:       time.Now(),
	}

	s.engine.tasksLock.Lock()
	s.engine.tasks[taskID] = task
	s.engine.tasksLock.Unlock()

	go func() {
		s.engine.LogInfo("DOWNLOAD", fmt.Sprintf("开始下载: %s -> %s", node.Name, destPath))
		if node.IsDir {
			if err := s.engine.DownloadFolderAsZipWithTask(task, node, destPath); err == nil {
				if s.engine.getTaskStatus(task) != "cancelled" {
					s.engine.tasksLock.Lock()
					task.Stage = StageCompleted
					task.Status = "completed"
					task.ProgressPct = 100.0
					task.SpeedMBs = 0
					s.engine.tasksLock.Unlock()
					s.engine.logTask(task, fmt.Sprintf("文件夹已保存: %s", destPath))
				}
			} else if s.engine.getTaskStatus(task) != "cancelled" {
				s.engine.tasksLock.Lock()
				task.Status = "failed"
				task.Stage = StageFailed
				task.SpeedMBs = 0
				task.ActiveChunks = nil
				task.WritingChunks = nil
				if len(task.FailedChunks) == 0 {
					task.FailedChunks = []int{1}
				}
				task.Error = err.Error()
				s.engine.tasksLock.Unlock()
				s.engine.logTask(task, fmt.Sprintf("文件夹保存失败: %v", err))
			}
		} else {
			if err := s.engine.DownloadStream(task, node, destPath); err != nil && s.engine.getTaskStatus(task) != "cancelled" {
				s.engine.tasksLock.Lock()
				task.Status = "failed"
				task.Stage = StageFailed
				task.SpeedMBs = 0
				task.ActiveChunks = nil
				task.WritingChunks = nil
				task.RetryingChunks = nil
				if len(task.FailedChunks) == 0 {
					if task.CurrentChunk > 0 {
						task.FailedChunks = []int{task.CurrentChunk}
					} else {
						task.FailedChunks = []int{1}
					}
				}
				task.Error = err.Error()
				s.engine.tasksLock.Unlock()
				s.engine.logTask(task, fmt.Sprintf("下载失败: %v", err))
			}
		}
	}()

	writeJSON(w, map[string]interface{}{"status": "ok", "task_id": taskID, "saved_path": destPath, "file_name": node.Name})
}


// ==================== 隔离存储空间管理与编码处理 ====================

// decodeModifiedUTF7 is declared in imap_client.go

// isSystemMailbox 严格判定是否为 QQ 邮箱系统自带或衍生目录（排除系统黑名单）
func isSystemMailbox(name string) bool {
	decoded := decodeModifiedUTF7(name)
	rawLower := strings.ToLower(strings.TrimSpace(name))
	decLower := strings.ToLower(strings.TrimSpace(decoded))
	blacklist := map[string]bool{
		"inbox": true, "sent messages": true, "drafts": true,
		"deleted messages": true, "junk": true, "trash": true,
		"已发送": true, "已删除": true, "草稿箱": true, "垃圾邮件": true,
		"群邮件": true, "广告邮件": true, "其他文件夹": true, "订阅邮件": true,
		"漂流瓶": true, "qq邮件订阅": true, "其他": true,
	}
	if blacklist[rawLower] || blacklist[decLower] {
		return true
	}
	// 关键修复：仅排除“其他文件夹”系统目录本身，绝不排除其下由用户自建的隔离空间（如 其他文件夹/资料备份）！
	if name == "&UXZO1mWHTvZZOQ-" || decoded == "其他文件夹" {
		return true
	}
	return false
}

func (s *WebServer) handleFolders(w http.ResponseWriter, r *http.Request) {
	// 毫秒级极速列出 QMD_ 空间 (免除全盘几十个文件夹的轮询遍历探测)
	qmdList, err := s.engine.imapClient.ListQMDFolders()
	if err != nil {
		writeJSON(w, map[string]interface{}{
			"status":  "error",
			"message": err.Error(),
		})
		return
	}

	configLock.RLock()
	currentCanonical := GlobalConfig.StorageFolder
	configLock.RUnlock()

	type FolderInfo struct {
		Name        string `json:"name"`         // 界面显示纯净名 (绝不显示 QMD_)
		Canonical   string `json:"canonical"`    // 云端真实名称 (QMD_xxx)
		DisplayName string `json:"display_name"` // 纯净名
		IsCurrent   bool   `json:"is_current"`
		HasIndex    bool   `json:"has_index"`
		FileCount   int    `json:"file_count"`
		TotalSize   int64  `json:"total_size"`
		StatsLoaded bool   `json:"stats_loaded"`
	}

	var results []FolderInfo
	seen := make(map[string]bool)

	calcStats := func(files map[string]FileNode) (int, int64) {
		cnt := 0
		var sz int64
		for _, fn := range files {
			if !fn.IsDir {
				cnt++
				sz += fn.Size
			}
		}
		return cnt, sz
	}

	for _, raw := range qmdList {
		canonical := decodeModifiedUTF7(raw)
		display := ToDisplayFolder(canonical)
		if seen[display] || display == "" {
			continue
		}
		seen[display] = true
		isCur := (canonical == currentCanonical || display == ToDisplayFolder(currentCanonical))
		fCnt := 0
		var fSz int64
		statsOK := false
		if isCur {
			s.engine.indexLock.RLock()
			fCnt, fSz = calcStats(s.engine.masterIndex.Files)
			s.engine.indexLock.RUnlock()
			statsOK = true
		} else if cachedIdx, ok := s.engine.GetCachedFolderIndex(canonical); ok {
			fCnt, fSz = calcStats(cachedIdx.Files)
			statsOK = true
		}
		results = append(results, FolderInfo{
			Name:        display,
			Canonical:   canonical,
			DisplayName: display,
			IsCurrent:   isCur,
			HasIndex:    true,
			FileCount:   fCnt,
			TotalSize:   fSz,
			StatsLoaded: statsOK,
		})
	}

	// 其余隔离空间按名称自然升序排列，「收到的文件」永远置底
	sort.SliceStable(results, func(i, j int) bool {
		isRecI := (results[i].DisplayName == "收到的文件" || results[i].Name == "收到的文件")
		isRecJ := (results[j].DisplayName == "收到的文件" || results[j].Name == "收到的文件")
		if isRecI != isRecJ {
			return !isRecI
		}
		return strings.ToLower(results[i].DisplayName) < strings.ToLower(results[j].DisplayName)
	})

	// 兜底保障：若列表为空，默认加入 MailDrive
	if len(results) == 0 {
		results = append(results, FolderInfo{
			Name:        "MailDrive",
			Canonical:   "QMD_MailDrive",
			DisplayName: "MailDrive",
			IsCurrent:   true,
			HasIndex:    true,
		})
	}

	writeJSON(w, map[string]interface{}{
		"status":         "ok",
		"current_folder": GlobalConfig.DisplayFolder(),
		"folders":        results,
	})
}

func (s *WebServer) handleFolderRename(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OldFolder string `json:"old_folder"`
		NewFolder string `json:"new_folder"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "参数解析失败", 400)
		return
	}
	if strings.TrimSpace(req.OldFolder) == "" || strings.TrimSpace(req.NewFolder) == "" {
		http.Error(w, "原目录名和新目录名不能为空", 400)
		return
	}
	if ToDisplayFolder(req.OldFolder) == "收到的文件" || ToDisplayFolder(req.NewFolder) == "收到的文件" {
		writeJSON(w, map[string]interface{}{"status": "error", "message": "「收到的文件」为系统分享专属目录，禁止重命名！"})
		return
	}
	oldCanonical := ToCanonicalFolder(req.OldFolder)
	newCanonical := ToCanonicalFolder(req.NewFolder)

	if err := s.engine.imapClient.RenameFolder(oldCanonical, newCanonical); err != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error()})
		return
	}

	configLock.Lock()
	if GlobalConfig.StorageFolder == oldCanonical {
		GlobalConfig.StorageFolder = newCanonical
		SyncActiveAccountProfileLocked()
		_ = SaveConfigInternal()
	}
	configLock.Unlock()
	if GetConfigSnapshot().StorageFolder == newCanonical {
		cfgSnap := GetConfigSnapshot()
		if s.engine != nil {
			s.engine.ScheduleSaveCloudConfig(cfgSnap, cloudConfigSyncDelay)
		}
	}

	s.engine.RenameCachedFolderIndex(oldCanonical, newCanonical)
	s.engine.LogInfo("SYSTEM", fmt.Sprintf("空间已重命名: %s -> %s", ToDisplayFolder(oldCanonical), ToDisplayFolder(newCanonical)))
	writeJSON(w, map[string]interface{}{"status": "ok", "new_folder": ToDisplayFolder(newCanonical)})
}

func (s *WebServer) handleFolderDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Folder string `json:"folder"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "参数解析失败", 400)
		return
	}

	targetRaw := strings.TrimSpace(req.Folder)
	if targetRaw == "" {
		http.Error(w, "目标空间名称不能为空", 400)
		return
	}
	targetDisplay := ToDisplayFolder(targetRaw)
	if targetDisplay == "" {
		targetDisplay = targetRaw
	}
	if targetDisplay == "收到的文件" {
		writeJSON(w, map[string]interface{}{"status": "error", "message": "「收到的文件」为系统分享专属目录，禁止删除！"})
		return
	}
	canonicalTarget := ToCanonicalFolder(targetDisplay)

	// 1. 获取当前所有 QMD_ 隔离空间列表 (排除专属分享目录)
	qmdList, err := s.engine.imapClient.ListQMDFolders()
	if err != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error()})
		return
	}

	var validDisplayList []string
	seen := make(map[string]bool)
	for _, raw := range qmdList {
		disp := ToDisplayFolder(raw)
		if disp != "" && disp != "收到的文件" && !seen[disp] {
			seen[disp] = true
			validDisplayList = append(validDisplayList, disp)
		}
	}

	if len(validDisplayList) <= 1 {
		writeJSON(w, map[string]interface{}{
			"status":  "error",
			"message": "禁止删除：当前仅剩最后一个隔离空间，网盘必须至少保留一个空间！",
		})
		return
	}

	configLock.RLock()
	currentCanonical := GlobalConfig.StorageFolder
	currentActiveDisplay := ToDisplayFolder(currentCanonical)
	configLock.RUnlock()

	// 明确判定是否删除的是当前正在使用的活动空间
	isDeletingCurrentActive := (currentActiveDisplay == targetDisplay || currentCanonical == canonicalTarget)

	// 预先锁定删除后的首选备用空间 (从剩余空间中选第一个非目标空间)
	fallbackDisplay := ""
	for _, d := range validDisplayList {
		if d != targetDisplay && ToCanonicalFolder(d) != canonicalTarget {
			fallbackDisplay = d
			break
		}
	}
	if fallbackDisplay == "" {
		fallbackDisplay = "MailDrive"
	}
	fallbackCanonical := ToCanonicalFolder(fallbackDisplay)

	s.accountSwitchMu.Lock()
	defer s.accountSwitchMu.Unlock()

	if isDeletingCurrentActive {
		if hasActive, activeCnt := s.engine.HasActiveTransferTasks(); hasActive {
			writeJSON(w, map[string]interface{}{
				"status":  "error",
				"message": fmt.Sprintf("当前有 %d 个进行中或已暂停的传输任务，请先完成或取消后再删除当前活动空间", activeCnt),
			})
			return
		}
	}

	// 2. 执行云端清空与物理删除 (先定位云端真实路径，释放选中锁后 DELETE)
	actualMailbox := s.engine.imapClient.FindActualMailboxName(canonicalTarget)
	if err := s.engine.imapClient.DeleteFolder(actualMailbox); err != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error()})
		return
	}

	s.engine.DeleteCachedFolderIndex(canonicalTarget)
	// 3. 严格执行方式 1 逻辑分流处理：
	if isDeletingCurrentActive {
		// 场景 A：删除了当前活动空间 -> 自动跳转至预先锁定的第一个备用非占用空间
		s.engine.CancelDebounceSync()
		s.engine.CloseDownloadPool()

		// 先重置内存主索引为空，避免后续加载备用空间失败时将已删除空间的文件误写回备用空间
		s.engine.indexLock.Lock()
		s.engine.masterIndex = MasterIndex{
			Version:      0,
			NextSeq:      "0000000001",
			LastUpdated:  time.Now(),
			Files:        make(map[string]FileNode),
			ThumbVolumes: make(map[string]ThumbVolumeInfo),
			ActiveThumb:  "01",
		}
		s.engine.indexLock.Unlock()

		configLock.Lock()
		GlobalConfig.StorageFolder = fallbackCanonical
		SyncActiveAccountProfileLocked()
		_ = SaveConfigInternal()
		configLock.Unlock()
		if s.engine != nil {
			s.engine.ScheduleSaveCloudConfig(GetConfigSnapshot(), cloudConfigSyncDelay)
		}

		if selErr := s.engine.imapClient.EnsureAndSelectFolder(fallbackCanonical); selErr != nil {
			s.engine.LogWarn("SYSTEM", fmt.Sprintf("切换备用空间 [%s] 选区失败: %v", fallbackDisplay, selErr))
		} else if _, idxErr := s.engine.InitOrLoadCloudIndex(); idxErr != nil {
			s.engine.LogWarn("SYSTEM", fmt.Sprintf("加载备用空间 [%s] 索引失败: %v", fallbackDisplay, idxErr))
		}

		s.engine.LogInfo("SYSTEM", fmt.Sprintf("已删除活动空间 [%s]，切换至 [%s]", targetDisplay, fallbackDisplay))
		writeJSON(w, map[string]interface{}{
			"status":         "ok",
			"switched":       true,
			"deleted_folder": targetDisplay,
			"current_folder": fallbackDisplay,
		})
		return
	}

	// 场景 B：删除的是闲置非活动空间 -> 保持当前活动空间完好不动！
	_ = s.engine.imapClient.EnsureAndSelectFolder(currentCanonical)
	s.engine.LogInfo("SYSTEM", fmt.Sprintf("已删除空间 [%s]", targetDisplay))
	writeJSON(w, map[string]interface{}{
		"status":         "ok",
		"switched":       false,
		"deleted_folder": targetDisplay,
		"current_folder": currentActiveDisplay,
	})
}

func (s *WebServer) handleShareCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Paths   []string `json:"paths"`
		ToEmail string   `json:"to_email"`
		Mode    string   `json:"mode"`
		Sid     string   `json:"sid"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Paths) == 0 || strings.TrimSpace(req.ToEmail) == "" {
		http.Error(w, "分享参数不完整", 400)
		return
	}

	if req.Sid != "" {
		GlobalWebmailClient.SetManualSession(req.Sid)
	}

	if !GlobalWebmailClient.IsSessionValid() {
		writeJSON(w, map[string]interface{}{
			"status":  "error",
			"message": "云端秒转未就绪：当前未登录 Webmail。请先在分享弹窗中点击【手动填 sid】输入一次当前网页版的 sid，系统将自动加密同步至「收到的文件」并启动极速直发！",
		})
		return
	}

	taskID := fmt.Sprintf("task_share_%d", time.Now().UnixNano())
	shareFileName := filepath.Base(req.Paths[0])
	if len(req.Paths) > 1 {
		shareFileName = fmt.Sprintf("%s 等 %d 个文件", filepath.Base(req.Paths[0]), len(req.Paths))
	}
	task := &TransferTask{
		TaskID:      taskID,
		VirtualPath: req.Paths[0],
		FileName:    shareFileName,
		Type:        "share",
		Status:      "running",
		Stage:       StageSharing,
		StageDetail: fmt.Sprintf("准备发送至 %s...", req.ToEmail),
		TargetEmail: req.ToEmail,
		CreatedAt:   time.Now(),
	}

	s.engine.tasksLock.Lock()
	s.engine.tasks[taskID] = task
	s.engine.tasksLock.Unlock()

	go func() {
		_ = s.engine.ShareFilesCloudFast(task, req.Paths, req.ToEmail, GlobalWebmailClient)
	}()

	writeJSON(w, map[string]interface{}{
		"status":  "ok",
		"mode":    "cloud_fast",
		"task_id": taskID,
	})
}

func (s *WebServer) handleWebmailStatus(w http.ResponseWriter, r *http.Request) {
	sess := GlobalWebmailClient.GetSession()
	justRestored := false
	if sess.Sid == "" && s.engine != nil && GlobalWebmailClient.GetInvalidSid() == "" {
		// 若内存会话未就绪且尚未确认失效，按需主动从云端「收到的文件」尝试静默恢复漫游会话
		cloudSess, err := s.engine.LoadCloudSessionData()
		if err != nil {
			s.engine.LogDebug("WEBMAIL", fmt.Sprintf("状态检测恢复云端会话跳过: %v", err))
		} else if cloudSess != nil && cloudSess.Sid != "" {
			if GlobalWebmailClient.RestoreSessionData(cloudSess) {
				justRestored = true
			}
			sess = GlobalWebmailClient.GetSession()
		}
	}

	isValid := justRestored
	if !justRestored && sess.Sid != "" && sess.Sid != "getUrlParam" && len(sess.Sid) >= 15 {
		// 权威探活：直接向腾讯官方目录 CGI 发起探活，严格区分“明确失效”与“临时网络异常”
		status, _, _ := GlobalWebmailClient.CheckSidStatus(sess.Sid)
		if status == SidCheckValid {
			isValid = true
			// 双重防串号复核：核实当前 sid 绑定的邮箱是否确实归属于当前网盘账号
			scannedEmail, _, userErr := GlobalWebmailClient.GetWebmailUserInfo(sess.Sid)
			if userErr == nil && scannedEmail != "" {
				targetEmail := strings.ToLower(strings.TrimSpace(GlobalConfig.Email))
				actualEmail := strings.ToLower(strings.TrimSpace(scannedEmail))
				if targetEmail != "" && !strings.EqualFold(targetEmail, actualEmail) {
					GlobalWebmailClient.LogError("Webmail 账号不匹配 (%s != %s)，已清除会话", scannedEmail, GlobalConfig.Email)
					GlobalWebmailClient.ClearSession()
					isValid = false
				}
			}
		} else if status == SidCheckExpired {
			// 仅当腾讯明确返回未登录/过期时，才清空内存会话并自动清理云端过期凭证
			GlobalWebmailClient.ClearSession()
			if s.engine != nil {
				go s.engine.DeleteCloudSession()
			}
		}
		// 若为 SidCheckTransient（网络超时/5xx/频控），不清理云端 [QMD:SESSION]，避免误删有效会话
	}
	writeJSON(w, map[string]interface{}{
		"status":     "ok",
		"is_valid":   isValid,
		"sid":        maskSidForLog(sess.Sid), // 脱敏返回，防止明文 sid 暴露
		"expires_at": sess.ExpiresAt,
	})
}

func (s *WebServer) handleWebmailQR(w http.ResponseWriter, r *http.Request) {
	ctx, err := GlobalWebmailClient.GetQQLoginQRCode()
	if err != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{
		"status":     "ok",
		"type":       "qq",
		"qr_b64":     ctx.QRCodeB64,
		"qrsig":      ctx.QRSig,
		"created_at": ctx.CreatedAt,
	})
}

func (s *WebServer) handleWebmailQRCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		QRSig string `json:"qrsig"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.QRSig == "" {
		http.Error(w, "参数错误", 400)
		return
	}

	code, sid, msg, err := GlobalWebmailClient.CheckQRLoginStatus(req.QRSig)
	if err != nil && code != 66 && code != 67 && code != 65 {
		errMsg := msg
		if errMsg == "" {
			errMsg = err.Error()
		}
		writeJSON(w, map[string]interface{}{
			"status":  "error",
			"code":    code,
			"message": errMsg,
		})
		return
	}
	writeJSON(w, map[string]interface{}{
		"status":  "ok",
		"code":    code,
		"sid":     maskSidForLog(sid),
		"message": msg,
	})
}

func (s *WebServer) handleWebmailSetSid(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Sid string `json:"sid"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Sid) == "" {
		http.Error(w, "sid 不可为空", 400)
		return
	}
	clean := strings.TrimSpace(req.Sid)
	if clean == "getUrlParam" || len(clean) < 15 {
		http.Error(w, "无效的 sid！sid 必须是从浏览器地址栏复制的 24 位真实令牌 (如 zV9xRYwuYnYu1mxqAB9OMAAA)，不可为 getUrlParam 或过短字符", 400)
		return
	}
	GlobalWebmailClient.SetManualSession(clean)
	writeJSON(w, map[string]interface{}{"status": "ok", "message": "sid 设置成功"})
}

func (s *WebServer) handleImapReconnect(w http.ResponseWriter, r *http.Request) {
	if s.engine == nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": "存储引擎未就绪", "connected": false})
		return
	}
	if s.engine.imapClient == nil {
		s.engine.imapClient = NewIMAPClient(GlobalConfig.IMAPServer, GlobalConfig.Email, GlobalConfig.IMAPAuthCode)
		s.engine.imapClient.Logger = s.engine.LogWithLevel
	}
	s.engine.LogInfo("IMAP", "正在重连 IMAP")
	if err := s.engine.imapClient.Connect(); err != nil {
		s.engine.LogError("IMAP", fmt.Sprintf("IMAP 重连失败: %v", err))
		writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error(), "connected": false})
		return
	}
	folder := GlobalConfig.StorageFolder
	if folder == "" {
		folder = "QMD_收到的文件"
	}
	_ = s.engine.imapClient.EnsureAndSelectFolder(folder)
	s.engine.LogInfo("IMAP", "IMAP 重连成功")
	writeJSON(w, map[string]interface{}{"status": "ok", "connected": true})
}

// handleInitCheck 用于首次运行引导的第一层检测：验证账号授权码并探测老用户网盘空间
func (s *WebServer) handleInitCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Email        string `json:"email"`
		IMAPAuthCode string `json:"imap_auth_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": "请求参数解析失败"})
		return
	}

	email := strings.TrimSpace(req.Email)
	if email != "" && !strings.Contains(email, "@") {
		email += "@qq.com"
	}
	authCode := strings.TrimSpace(req.IMAPAuthCode)

	if email == "" || authCode == "" {
		writeJSON(w, map[string]interface{}{"status": "error", "message": "邮箱账号与 16 位 IMAP 授权码不可为空"})
		return
	}

	// 建立独立临时探测客户端进行快速验证与云端探测
	imapServer := GlobalConfig.IMAPServer
	if imapServer == "" {
		imapServer = "imap.qq.com:993"
	}
	tempClient := NewIMAPClient(imapServer, email, authCode)
	if err := tempClient.Connect(); err != nil {
		writeJSON(w, map[string]interface{}{
			"status":  "error",
			"message": fmt.Sprintf("QQ 邮箱验证失败，请检查账号与 16 位授权码: %v", err),
		})
		return
	}
	defer tempClient.Close()

	qmdFolders, err := tempClient.ListQMDFolders()
	if err != nil {
		writeJSON(w, map[string]interface{}{
			"status":  "error",
			"message": fmt.Sprintf("获取云端网盘空间失败: %v", err),
		})
		return
	}

	type FolderInfo struct {
		Name        string `json:"name"`
		DisplayName string `json:"display_name"`
		HasIndex    bool   `json:"has_index"`
	}

	var existingFolders []FolderInfo
	seen := make(map[string]bool)
	for _, m := range qmdFolders {
		// 绝对严格：只有名字带有 QMD_ 前缀的才算网盘空间！
		display := ToDisplayFolder(m)
		// 允许包含「收到的文件」专属空间供老用户按需选择挂载进入
		if display == "" || seen[display] {
			continue
		}
		seen[display] = true
		existingFolders = append(existingFolders, FolderInfo{
			Name:        display,
			DisplayName: display,
			HasIndex:    true,
		})
	}

	// 确保「收到的文件」永远排在列表最底部
	sort.SliceStable(existingFolders, func(i, j int) bool {
		isRecI := (existingFolders[i].DisplayName == "收到的文件" || existingFolders[i].Name == "收到的文件")
		isRecJ := (existingFolders[j].DisplayName == "收到的文件" || existingFolders[j].Name == "收到的文件")
		if isRecI && !isRecJ {
			return false
		}
		if !isRecI && isRecJ {
			return true
		}
		return false
	})

	isOldUser := len(existingFolders) > 0

	writeJSON(w, map[string]interface{}{
		"status":           "ok",
		"is_old_user":      isOldUser,
		"existing_folders": existingFolders,
		"default_folder":   "MailDrive",
	})
}

func (s *WebServer) handleFolderCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Folder string `json:"folder"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Folder) == "" {
		http.Error(w, "文件夹名称不可为空", 400)
		return
	}
	displayFolder := strings.TrimSpace(req.Folder)
	if displayFolder == "收到的文件" {
		writeJSON(w, map[string]interface{}{"status": "error", "message": "「收到的文件」为系统分享专属目录，不可创建为常规网盘空间！"})
		return
	}
	canonicalFolder := ToCanonicalFolder(displayFolder)

	// 1. 在 QQ 邮箱云端确保并建立该新文件夹 (带 QMD_ 前缀)
	if err := s.engine.imapClient.EnsureAndSelectFolder(canonicalFolder); err != nil {
		writeJSON(w, map[string]interface{}{
			"status":  "error",
			"message": fmt.Sprintf("在 QQ 邮箱创建隔离空间失败: %v", err),
		})
		return
	}

	// 2. 切回原本当前正在使用的存储空间，保持当前空间绝对不切换！
	configLock.RLock()
	currentFolder := GlobalConfig.StorageFolder
	configLock.RUnlock()
	_ = s.engine.imapClient.EnsureAndSelectFolder(currentFolder)

	s.engine.SetCachedFolderIndex(canonicalFolder, MasterIndex{
		Version:      1,
		NextSeq:      "0000000001",
		LastUpdated:  time.Now(),
		Files:        make(map[string]FileNode),
		ThumbVolumes: make(map[string]ThumbVolumeInfo),
		ActiveThumb:  "01",
	})
	s.engine.LogInfo("SYSTEM", fmt.Sprintf("已新建空间: [%s]", displayFolder))
	writeJSON(w, map[string]interface{}{
		"status": "ok",
		"folder": ToDisplayFolder(canonicalFolder),
	})
}

func (s *WebServer) handleFolderSwitch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Folder       string `json:"folder"`
		ForceRefresh bool   `json:"force_refresh"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Folder) == "" {
		http.Error(w, "目标文件夹不可为空", 400)
		return
	}
	displayFolder := strings.TrimSpace(req.Folder)
	canonicalFolder := ToCanonicalFolder(displayFolder)

	s.accountSwitchMu.Lock()
	defer s.accountSwitchMu.Unlock()

	// 空间切换前：更新旧空间内存缓存；若有进行中/暂停传输任务，禁止切换至其他空间防止分片跨空间分裂
	configLock.RLock()
	oldFolder := GlobalConfig.StorageFolder
	configLock.RUnlock()
	if oldFolder != canonicalFolder {
		if hasActive, activeCnt := s.engine.HasActiveTransferTasks(); hasActive {
			writeJSON(w, map[string]interface{}{
				"status":  "error",
				"message": fmt.Sprintf("当前有 %d 个进行中或已暂停的传输任务，请先完成或取消后再切换空间", activeCnt),
			})
			return
		}

		s.engine.indexLock.RLock()
		s.engine.SetCachedFolderIndex(oldFolder, s.engine.masterIndex)
		oldIdxCopy := cloneMasterIndex(s.engine.masterIndex)
		s.engine.indexLock.RUnlock()

		if s.engine.CancelDebounceSync() {
			go func(folder string, idx MasterIndex) {
				_ = s.engine.SyncSpecifiedIndexToCloud(folder, idx)
			}(oldFolder, oldIdxCopy)
		}
	}

	// 1. 若内存已预加载该空间索引且未要求强制刷新，直接 0ms 内存瞬切，并立即关闭旧目录下载连接池、同步落盘配置
	if !req.ForceRefresh {
		if cachedIdx, ok := s.engine.GetCachedFolderIndex(canonicalFolder); ok {
			s.engine.CloseDownloadPool()

			configLock.Lock()
			GlobalConfig.StorageFolder = canonicalFolder
			configLock.Unlock()

			s.engine.indexLock.Lock()
			s.engine.masterIndex = cachedIdx
			s.engine.indexLock.Unlock()

			cfgSnap := GetConfigSnapshot()
			shouldSyncCloudCfg := oldFolder != canonicalFolder && ToDisplayFolder(canonicalFolder) != "收到的文件"
			expectedEpoch := s.engine.AccountEpoch()
			go func(targetCanonical string, c Config, syncCloud bool, epoch int64) {
				if s.engine.AccountEpoch() != epoch || GetConfigSnapshot().StorageFolder != targetCanonical {
					return
				}
				_ = s.engine.imapClient.SelectFolderOnly(targetCanonical)
				configLock.Lock()
				if s.engine.AccountEpoch() == epoch && GlobalConfig.StorageFolder == targetCanonical {
					SyncActiveAccountProfileLocked()
					_ = SaveConfigInternal()
				}
				configLock.Unlock()
				if syncCloud && s.engine != nil && s.engine.AccountEpoch() == epoch {
					s.engine.ScheduleSaveCloudConfig(c, cloudConfigSyncDelay)
				}
			}(canonicalFolder, cfgSnap, shouldSyncCloudCfg, expectedEpoch)

			s.engine.LogInfo("INDEX", fmt.Sprintf("切换空间 [%s] (缓存, %d 项)", displayFolder, len(cachedIdx.Files)))
			writeJSON(w, map[string]interface{}{
				"status": "ok",
				"folder": ToDisplayFolder(canonicalFolder),
				"cached": true,
			})
			return
		}
	}

	// 2. 未命中缓存或强制刷新时，同步选定目录并拉取云端主索引（加载失败立即回滚，绝不留旧空间索引指向新空间）
	if err := s.engine.imapClient.SelectFolderOnly(canonicalFolder); err != nil {
		writeJSON(w, map[string]interface{}{
			"status":  "error",
			"message": fmt.Sprintf("无法连接进入目标空间 [%s]: %v", displayFolder, err),
		})
		return
	}

	s.engine.indexLock.RLock()
	prevIdxSnapshot := cloneMasterIndex(s.engine.masterIndex)
	s.engine.indexLock.RUnlock()

	s.engine.CloseDownloadPool()

	configLock.Lock()
	GlobalConfig.StorageFolder = canonicalFolder
	configLock.Unlock()

	if _, loadErr := s.engine.InitOrLoadCloudIndex(); loadErr != nil {
		// 回滚活动空间与内存主索引，防止后续操作将旧空间索引覆盖写入目标空间
		configLock.Lock()
		GlobalConfig.StorageFolder = oldFolder
		configLock.Unlock()

		s.engine.indexLock.Lock()
		s.engine.masterIndex = prevIdxSnapshot
		s.engine.indexLock.Unlock()

		if oldFolder != "" {
			_ = s.engine.imapClient.SelectFolderOnly(oldFolder)
		}
		writeJSON(w, map[string]interface{}{
			"status":  "error",
			"message": fmt.Sprintf("加载目标空间 [%s] 主索引失败，已保持原空间不变: %v", displayFolder, loadErr),
		})
		return
	}

	configLock.Lock()
	SyncActiveAccountProfileLocked()
	_ = SaveConfigInternal()
	configLock.Unlock()
	if oldFolder != canonicalFolder && ToDisplayFolder(canonicalFolder) != "收到的文件" && s.engine != nil {
		s.engine.ScheduleSaveCloudConfig(GetConfigSnapshot(), cloudConfigSyncDelay)
	}

	s.engine.LogInfo("INDEX", fmt.Sprintf("已切换至空间 [%s]", displayFolder))
	writeJSON(w, map[string]interface{}{
		"status": "ok",
		"folder": ToDisplayFolder(canonicalFolder),
	})
}

// handleFolderSubdirs 快速只读抓取指定隔离空间的子目录树，用于跨空间移动弹窗展开深层目录
func (s *WebServer) handleFolderSubdirs(w http.ResponseWriter, r *http.Request) {
	folder := r.URL.Query().Get("folder")
	if strings.TrimSpace(folder) == "" {
		http.Error(w, "缺少文件夹参数", 400)
		return
	}

	type SubDirNode struct {
		Name        string `json:"name"`
		VirtualPath string `json:"virtual_path"`
	}

	// 优先命中内存缓存，移动/复制选择隔离文件夹时 0ms 秒开
	if cachedIdx, ok := s.engine.GetCachedFolderIndex(folder); ok {
		var dirNodes []SubDirNode
		dirNodes = append(dirNodes, SubDirNode{Name: "全部文件 (根目录)", VirtualPath: "/"})
		for _, f := range cachedIdx.Files {
			if f.IsDir && f.VirtualPath != "/" {
				dirNodes = append(dirNodes, SubDirNode{
					Name:        f.Name,
					VirtualPath: f.VirtualPath,
				})
			}
		}
		sort.Slice(dirNodes, func(i, j int) bool {
			return dirNodes[i].VirtualPath < dirNodes[j].VirtualPath
		})
		writeJSON(w, map[string]interface{}{
			"status":    "ok",
			"folder":    ToDisplayFolder(ToCanonicalFolder(folder)),
			"dir_nodes": dirNodes,
			"cached":    true,
		})
		return
	}

	// 临时客户端连接（严格只读，使用 SelectFolderOnly 绝不自动 CREATE 远端目录）
	cfgSnap := GetConfigSnapshot()
	tempClient := NewIMAPClient(cfgSnap.IMAPServer, cfgSnap.Email, cfgSnap.IMAPAuthCode)
	if err := tempClient.Connect(); err != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error()})
		return
	}
	defer tempClient.Close()

	// 准确定位目标隔离空间的真实云端名称 (自动兼容 其他文件夹/QMD_xxx)
	actualBox := tempClient.FindActualMailboxName(folder)
	if err := tempClient.SelectFolderOnly(actualBox); err != nil {
		writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error()})
		return
	}

	headers, _ := tempClient.FetchAllHeadersFast()
	var bestIdx uint32
	var bestVer int64 = -1
	for _, th := range headers {
		if strings.HasPrefix(th.Subject, "[QMD:INDEX]|") {
			parts := strings.Split(th.Subject, "|")
			if len(parts) >= 2 && strings.HasPrefix(parts[1], "v") {
				var v int64
				fmt.Sscanf(parts[1][1:], "%d", &v)
				if v > bestVer {
					bestVer = v
					bestIdx = th.SeqNum
				}
			}
		}
	}

	var dirNodes []SubDirNode
	dirNodes = append(dirNodes, SubDirNode{Name: "全部文件 (根目录)", VirtualPath: "/"})

	// 严格只解析该目标空间自身的索引，绝不串入当前空间的数据！
	if bestIdx > 0 {
		if raw, err := tempClient.FetchRawMessageBody(bestIdx); err == nil {
			enc := extractAttachmentFromMIME(raw)
			if plain, dErr := s.engine.DecryptData(enc); dErr == nil {
				var targetIdx MasterIndex
				if json.Unmarshal(plain, &targetIdx) == nil && targetIdx.Files != nil {
					s.engine.SetCachedFolderIndex(actualBox, targetIdx)
					for _, f := range targetIdx.Files {
						if f.IsDir && f.VirtualPath != "/" {
							dirNodes = append(dirNodes, SubDirNode{
								Name:        f.Name,
								VirtualPath: f.VirtualPath,
							})
						}
					}
				}
			}
		}
	}

	sort.Slice(dirNodes, func(i, j int) bool {
		return dirNodes[i].VirtualPath < dirNodes[j].VirtualPath
	})

	writeJSON(w, map[string]interface{}{
		"status":   "ok",
		"folder":   ToDisplayFolder(actualBox),
		"dir_nodes": dirNodes,
	})
}

func (s *WebServer) handleThumbnail(w http.ResponseWriter, r *http.Request) {
	vPath := r.URL.Query().Get("path")
	if vPath == "" {
		http.Error(w, "缺少路径参数", 400)
		return
	}
	s.engine.indexLock.RLock()
	node, exists := s.engine.masterIndex.Files[vPath]
	s.engine.indexLock.RUnlock()
	if !exists || node.IsDir {
		http.Error(w, "未找到媒体文件", 404)
		return
	}

	configLock.RLock()
	useLocalThumbDB := GlobalConfig.IsThumbLocalCacheEnabled()
	configLock.RUnlock()
	cacheHeader := "no-store"
	if useLocalThumbDB {
		cacheHeader = "public, max-age=86400"
	}

	res := s.engine.FetchThumbnailForNode(&node)
	if res.StatusCode == http.StatusOK && len(res.Data) > 0 {
		ct, ok := detectAllowedRasterImageMIME(res.Data)
		if !ok {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			http.Error(w, "缩略图格式不受支持", http.StatusUnsupportedMediaType)
			return
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		w.Header().Set("Cache-Control", cacheHeader)
		_, _ = w.Write(res.Data)
		return
	}

	if res.NotFound {
		w.Header().Set("Cache-Control", "public, max-age=86400")
	}
	status := res.StatusCode
	if status == 0 {
		status = http.StatusNotFound
	}
	msg := res.ErrMsg
	if msg == "" {
		msg = "未找到缩略图数据"
	}
	http.Error(w, msg, status)
}
