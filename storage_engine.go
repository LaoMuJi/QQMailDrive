package main

import (
	"context"
	"errors"
	"archive/zip"
	"compress/flate"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/textproto"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	SeqLen     = 10
	MagicBytes          = "QQDRV01" // 7 字节大文件数据切片魔法头
	MagicThumbnailBytes = "QQTHM01" // 7 字节缩略图魔法头 (与大文件切片绝对物理隔离)
)

var syncIndexMu sync.Mutex
var uploadSem = make(chan struct{}, 1)  // 串行防风控信号量：平滑顺序上传，杜绝 QQ 邮箱高频并发掐断 TCP (EOF)
var zipPackSem = make(chan struct{}, 1) // ZIP 本地打包串行信号量：与 uploadSem 构成二级流水线，允许下一文件夹提前打包但不抢占磁盘/CPU

// getDownloadHashRetryBackoff 下载分片哈希校验失败退避：200ms → 500ms → 1s
func getDownloadHashRetryBackoff(retry int) time.Duration {
	switch retry {
	case 1:
		return 200 * time.Millisecond
	case 2:
		return 500 * time.Millisecond
	default:
		return 1 * time.Second
	}
}

type thumbHeaderCacheEntry struct {
	headers   []MailHeaderSummary
	fetchedAt time.Time
	epoch     int64
}

type thumbInflightCall struct {
	done chan struct{}
	res  ThumbFetchResult
}

// ThumbFetchResult 封装缩略图拉取结果，供 HTTP 处理器统一输出状态码与缓存头
type ThumbFetchResult struct {
	Data       []byte
	StatusCode int
	ErrMsg     string
	NotFound   bool
}

const (
	thumbClientIdleTimeout = 60 * time.Second
	thumbHeadersCacheTTL   = 30 * time.Second
	cloudConfigSyncDelay   = 3 * time.Second
)

// StorageEngine 核心存储与切片加密引擎
type StorageEngine struct {
	imapClient   *IMAPClient
	smtpClient   *SMTPClient
	masterIndex  MasterIndex
	indexLock    sync.RWMutex
	tasks        map[string]*TransferTask
	tasksLock    sync.RWMutex
	cipherKey    []byte // 32字节 AES-256 主密钥
	isProcessing bool
	globalLogs     []string
	structuredLogs []LogEntry
	logsLock       sync.RWMutex
	thumbCache   map[string]string // Key: fileID, Value: thumbBase64 (模式 A 独立缩略图缓存池)
	thumbLock    sync.RWMutex

	// 缩略图专用轻量复用通道（单连接串行复用 + 空闲自动回收 + 目录头短时缓存 + 同文件单飞）
	thumbConnMu       sync.Mutex
	thumbClient       *IMAPClient
	thumbClientRef    atomic.Pointer[IMAPClient]
	thumbClientEpoch  int64
	thumbIdleTimer    *time.Timer
	thumbHeadersCache map[string]thumbHeaderCacheEntry
	thumbReceivedBox  string
	thumbReceivedEp   int64
	thumbInflightMu   sync.Mutex
	thumbInflight     map[string]*thumbInflightCall
	thumbFetchHook    func(node *FileNode) ThumbFetchResult // 仅用于单元测试验证单飞合并

	// 云端配置 [QMD:CONFIG] 防抖合并与单飞互斥
	cloudCfgMu       sync.Mutex
	cloudCfgTimer    *time.Timer
	cloudCfgPending  bool
	cloudCfgSnapshot Config
	cloudCfgEpoch    int64
	cloudCfgSyncMu   sync.Mutex
	cloudCfgSaveHook func(Config) error // 仅用于单元测试验证防抖合并与切号取消

	// 多线程下载常驻连接池 (避免每个分片重复 TLS 握手与腾讯登录风控)
	downloadPool []*IMAPClient
	poolMu       sync.Mutex

	// 任务取消句柄池
	cancelTokens map[string]context.CancelFunc
	cancelMu     sync.Mutex

	// 任务拖拽寻道极速打断回调池
	seekInterrupters map[string]func(int)
	seekMu           sync.Mutex

	// 核心优化 5：主索引防抖提交与合并定时器
	indexDebounceTimer *time.Timer
	debounceMu         sync.Mutex

	// 核心优化 6：全系统最近业务活动时间戳 (用于 30 分钟深度空闲自动缩容)
	lastActivity       time.Time

	// 多隔离空间内存索引缓存（支持毫秒级切换与移动/复制弹窗秒开）
	folderIndexCache map[string]MasterIndex
	folderCacheRev   int64
	folderCacheMu    sync.RWMutex
	accountEpoch     atomic.Int64 // 账号切换代数戳：切号递增，杜绝旧账号异步预热/同步回写污染新账号缓存
	prewarmMu        sync.Mutex
	prewarmActive    bool
	prewarmEpoch     int64
}

var GlobalEngine *StorageEngine

func NewStorageEngine(client *IMAPClient) *StorageEngine {
	hasher := sha256.New()
	hasher.Write([]byte("QQMailDrive-MasterKey-2026-Salt"))
	hasher.Write([]byte(GlobalConfig.Email))
	key := hasher.Sum(nil)

	engine := &StorageEngine{
		imapClient: client,
		tasks:      make(map[string]*TransferTask),
		cipherKey:  key,
		thumbCache:     make(map[string]string),
		cancelTokens:   make(map[string]context.CancelFunc),
		seekInterrupters: make(map[string]func(int)),
		structuredLogs: make([]LogEntry, 0, 5000),
		lastActivity: time.Now(),
		folderIndexCache: make(map[string]MasterIndex),
		smtpClient:   NewSMTPClient(GlobalConfig.SMTPServer, GlobalConfig.Email, GlobalConfig.IMAPAuthCode),
		masterIndex: MasterIndex{
			Version:      0,
			NextSeq:      "0000000001",
			LastUpdated:  time.Now(),
			Files:        make(map[string]FileNode),
			ThumbVolumes: make(map[string]ThumbVolumeInfo),
			ActiveThumb:  "01",
		},
	}
	if client != nil {
		client.Logger = engine.LogWithLevel
	}
	engine.StartKeepAlive()
	engine.StartShareAutoReceiver()
	return engine
}

// RegisterCancelToken 注册任务取消句柄
func (e *StorageEngine) RegisterCancelToken(taskID string, cancel context.CancelFunc) {
	e.cancelMu.Lock()
	defer e.cancelMu.Unlock()
	e.cancelTokens[taskID] = cancel
}

// RemoveCancelToken 注销任务取消句柄
func (e *StorageEngine) RemoveCancelToken(taskID string) {
	e.cancelMu.Lock()
	defer e.cancelMu.Unlock()
	delete(e.cancelTokens, taskID)
}

// CancelTask 取消指定传输任务，并全闭环彻底清理本地与云端半成品数据
// RegisterSeekInterrupter 注册任务寻道极速打断器
func (e *StorageEngine) RegisterSeekInterrupter(taskID string, fn func(int)) {
	e.seekMu.Lock()
	defer e.seekMu.Unlock()
	e.seekInterrupters[taskID] = fn
}

// RemoveSeekInterrupter 注销任务寻道极速打断器
func (e *StorageEngine) RemoveSeekInterrupter(taskID string) {
	e.seekMu.Lock()
	defer e.seekMu.Unlock()
	delete(e.seekInterrupters, taskID)
}

// PrioritizeTaskChunk 用户在播放器拖拽进度条时，将指定切片置顶插队拉取，并光速掐断所有旧切片传输
func (e *StorageEngine) PrioritizeTaskChunk(taskID string, chunkIdx int) {
	e.tasksLock.RLock()
	task, ok := e.tasks[taskID]
	e.tasksLock.RUnlock()
	if ok && task != nil && (task.Status == "running" || task.Status == "pending") {
		e.tasksLock.Lock()
		alreadyDone := false
		for _, dc := range task.CompletedChunks {
			if dc == chunkIdx {
				alreadyDone = true
				break
			}
		}
		if !alreadyDone {
			task.PriorityChunk = chunkIdx
			e.LogDebug("STREAM", fmt.Sprintf("优先拉取分片 #%d", chunkIdx))
		} else {
			task.PriorityChunk = 0
		}
		task.PlayCursor = chunkIdx
		e.LogDebug("STREAM", fmt.Sprintf("预缓冲锚点 -> 分片 #%d", chunkIdx))
		e.tasksLock.Unlock()

		// 核心加速：瞬间唤醒插队打断器，直接从底层 TCP 切断所有正在拉取旧分片的连接，腾出通道立刻下载目标分片！
		e.seekMu.Lock()
		interrupter, hasInterrupter := e.seekInterrupters[taskID]
		e.seekMu.Unlock()
		if hasInterrupter && interrupter != nil {
			interrupter(chunkIdx)
		}
	}
}

// CancelTaskWithReason 严格区分用户主动操作、预览浮窗关闭回收与系统内部任务交接
func (e *StorageEngine) CancelTaskWithReason(taskID string, reason string) {
	e.cancelMu.Lock()
	if cancel, ok := e.cancelTokens[taskID]; ok {
		cancel()
		delete(e.cancelTokens, taskID)
	}
	e.cancelMu.Unlock()

	e.tasksLock.Lock()
	task, exists := e.tasks[taskID]
	if exists {
		if task.Status != "completed" {
			task.Status = "cancelled"
			task.StageDetail = "已停止并回收资源"
			task.SpeedMBs = 0
			task.ActiveChunks = nil
			task.WritingChunks = nil
			task.RetryingChunks = nil
		}
		if reason == "reupload" || reason == "user_retry" {
			delete(e.tasks, taskID)
		}
	}
	e.tasksLock.Unlock()

	if exists {
		if reason == "user_click" {
			e.LogInfo("USER", fmt.Sprintf("取消任务: %s", task.FileName))
		} else if reason == "close_preview" {
			e.LogDebug("PREVIEW", fmt.Sprintf("预览已关闭，释放缓冲: %s", task.FileName))
			// 自动归档守护：若边下边播期间文件已 100% 落盘核验，趁着媒体句柄随浮窗关闭彻底释放，自动将 .part 重命名为正式文件
			go func(fn string, tID string) {
				time.Sleep(300 * time.Millisecond)
				var destPath string
				if strings.HasPrefix(tID, "task_prev_") {
					fid := strings.TrimPrefix(tID, "task_prev_")
					destPath = filepath.Join("temp", fmt.Sprintf("%s_%s", fid, fn))
					// 若带 ID 的文件不存在，尝试标准文件名
					if _, err := os.Stat(destPath + ".part.done"); os.IsNotExist(err) {
						altPath := filepath.Join("temp", fn)
						if _, altErr := os.Stat(altPath + ".part.done"); altErr == nil {
							destPath = altPath
						}
					}
				} else {
					downloadDir := strings.TrimSpace(GlobalConfig.DownloadDir)
					if downloadDir == "" {
						downloadDir = "downloads"
					}
					destPath = filepath.Join(downloadDir, fn)
				}
				partPath := destPath + ".part"
				if _, err := os.Stat(partPath + ".done"); err == nil {
					if _, err := os.Stat(destPath); os.IsNotExist(err) {
						if renErr := os.Rename(partPath, destPath); renErr == nil {
							_ = os.Remove(partPath + ".done")
							_ = os.Remove(partPath + ".meta")
							_ = os.WriteFile(destPath+".done", []byte("1"), 0644)
							e.LogInfo("PREVIEW", fmt.Sprintf("播放结束，文件已归档: %s", fn))
						}
					}
				}
			}(task.FileName, task.TaskID)
		} else if reason == "task_superseded" {
			e.LogDebug("STREAM", fmt.Sprintf("预览转本地下载: %s", task.FileName))
		} else {
			e.LogDebug("SYSTEM", fmt.Sprintf("回收任务资源: %s (%s)", task.FileName, reason))
		}
	}
}

func (e *StorageEngine) CancelTask(taskID string) {
	e.CancelTaskWithReason(taskID, "user_click")
}

// NextSeqIncr 10位 Base36 单调递增序列算法 (0000000001 ~ zzzzzzzzzz)
func (e *StorageEngine) NextSeqIncr() string {
	e.indexLock.Lock()
	defer e.indexLock.Unlock()

	cur := e.masterIndex.NextSeq
	if len(cur) != SeqLen {
		cur = "0000000001"
	}

	val, err := strconv.ParseUint(cur, 36, 64)
	if err != nil {
		val = 1
	}
	val++
	nextStr := strconv.FormatUint(val, 36)
	for len(nextStr) < SeqLen {
		nextStr = "0" + nextStr
	}
	e.masterIndex.NextSeq = nextStr
	return cur
}

// GenerateFileKey 生成32字节(256位)真随机AES信封密钥
func (e *StorageEngine) GenerateFileKey() ([]byte, string) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		hasher := sha256.New()
		hasher.Write([]byte(fmt.Sprintf("%d-%s", time.Now().UnixNano(), GlobalConfig.Email)))
		key = hasher.Sum(nil)
	}
	return key, base64.StdEncoding.EncodeToString(key)
}

// EncryptDataWithKey 使用指定AES-256密钥加密 (信封加密模式)

// getCipherKey 线程安全读取当前账号主密钥，消除与 UpdateCipherKey 的并发竞态
func (e *StorageEngine) getCipherKey() []byte {
	if e == nil {
		return nil
	}
	cipherKeyMu.RLock()
	k := e.cipherKey
	cipherKeyMu.RUnlock()
	return k
}

// getTaskStatus 线程安全读取任务状态
func (e *StorageEngine) getTaskStatus(task *TransferTask) string {
	if task == nil {
		return ""
	}
	e.tasksLock.RLock()
	st := task.Status
	e.tasksLock.RUnlock()
	return st
}

// DeriveFileKey 使用用户账号主密钥与整文件 SHA-256 哈希，确定性派生该文件的专属 32 字节 AES-256 密钥
func (e *StorageEngine) DeriveFileKey(fileHash string) []byte {
	key := e.getCipherKey()
	if len(key) != 32 || fileHash == "" {
		return key
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(fileHash))
	return mac.Sum(nil)
}

// EncryptThumbnail 使用文件专属密钥加密缩略图 (单次预分配原位 Seal，零多余大块拷贝)
func (e *StorageEngine) EncryptThumbnail(plaintext, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("无效的AES密钥长度(%d), 需要32字节", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	magicLen := len(MagicThumbnailBytes)
	result := make([]byte, magicLen+nonceSize, magicLen+nonceSize+len(plaintext)+gcm.Overhead())
	copy(result[:magicLen], MagicThumbnailBytes)
	nonce := result[magicLen : magicLen+nonceSize]
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(result, nonce, plaintext, nil), nil
}

// DecryptThumbnail 使用文件专属密钥解密缩略图 (严格校验 QQTHM01 魔法头)
func (e *StorageEngine) DecryptThumbnail(data, key []byte) ([]byte, error) {
	magicLen := len(MagicThumbnailBytes)
	if len(data) < magicLen+12 {
		return nil, fmt.Errorf("缩略图密文数据长度不足")
	}
	if string(data[:magicLen]) != MagicThumbnailBytes {
		return nil, fmt.Errorf("缩略图魔法头不匹配")
	}
	nonce := data[magicLen : magicLen+12]
	ciphertext := data[magicLen+12:]

	if len(key) != 32 {
		return nil, fmt.Errorf("无效的AES密钥长度(%d), 需要32字节", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("缩略图解密校验失败: %w", err)
	}
	return plaintext, nil
}

func (e *StorageEngine) EncryptDataWithKey(plaintext, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("无效的AES密钥长度(%d), 需要32字节", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	magicLen := len(MagicBytes)
	// 单次预分配目标容量并原位 gcm.Seal，每 50MB 分片省去 1 次 50MB 中间切片分配与拷贝
	result := make([]byte, magicLen+nonceSize, magicLen+nonceSize+len(plaintext)+gcm.Overhead())
	copy(result[:magicLen], MagicBytes)
	nonce := result[magicLen : magicLen+nonceSize]
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(result, nonce, plaintext, nil), nil
}

// DecryptDataWithKey 使用指定AES-256密钥解密
func (e *StorageEngine) DecryptDataWithKey(data, key []byte) ([]byte, error) {
	magicLen := len(MagicBytes)
	if len(data) < magicLen+12 {
		return nil, fmt.Errorf("密文数据长度不足")
	}
	if string(data[:magicLen]) != MagicBytes {
		return nil, fmt.Errorf("密文魔法头不匹配")
	}
	nonce := data[magicLen : magicLen+12]
	ciphertext := data[magicLen+12:]

	if len(key) != 32 {
		return nil, fmt.Errorf("无效的AES密钥长度(%d), 需要32字节", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("解密校验失败: %w", err)
	}
	return plaintext, nil
}

// EncryptData 默认使用系统主密钥加密 (用于主索引 master_index.dat 加密)
func (e *StorageEngine) EncryptData(plaintext []byte) ([]byte, error) {
	return e.EncryptDataWithKey(plaintext, e.getCipherKey())
}

// DecryptData 默认使用系统主密钥解密
func (e *StorageEngine) DecryptData(data []byte) ([]byte, error) {
	return e.DecryptDataWithKey(data, e.getCipherKey())
}

// ResolveDecryptionKeys 解析该节点可能的所有候选解密密钥 (支持信封密钥、历史发送方主密钥派生与当前主密钥三重自愈)
func (e *StorageEngine) ResolveDecryptionKeys(node *FileNode) [][]byte {
	var keys [][]byte
	seen := make(map[string]bool)

	addKey := func(k []byte) {
		if len(k) == 32 {
			kHex := hex.EncodeToString(k)
			if !seen[kHex] {
				seen[kHex] = true
				keys = append(keys, k)
			}
		}
	}

	// 1. 显式信封加密密钥 (如接收自好友分享的文件)
	if node.CipherKeyBase64 != "" {
		if k, err := base64.StdEncoding.DecodeString(node.CipherKeyBase64); err == nil {
			addKey(k)
		}
	}

	masterKey := e.getCipherKey()

	// 2. 本地文件派生密钥: HMAC-SHA256(MasterKey, FileSHA256) 与 HMAC-SHA256(MasterKey, FileID) (0存储开销，1微秒实时推导，支持流式大文件孤儿恢复自愈)
	if node.SHA256 != "" && len(masterKey) == 32 {
		addKey(e.DeriveFileKey(node.SHA256))
	}
	if node.ID != "" && len(masterKey) == 32 {
		addKey(e.DeriveFileKey(node.ID))
		if strings.HasPrefix(node.ID, "copy_") {
			if idx := strings.LastIndex(node.ID, "_"); idx != -1 {
				addKey(e.DeriveFileKey(node.ID[idx+1:]))
			}
		}
	}
	for _, c := range node.Chunks {
		if c.SHA256 != "" && len(masterKey) == 32 {
			addKey(e.DeriveFileKey(c.SHA256))
		}
	}

	// 2. 若为分享导入的文件，自动从 SharedFrom 中提取发件人邮箱派生其主密钥 (兼容历史老版本分享)
	if node.SharedFrom != "" {
		senderEmail := node.SharedFrom
		if start := strings.Index(senderEmail, "("); start != -1 {
			if end := strings.Index(senderEmail, ")"); end > start {
				senderEmail = senderEmail[start+1 : end]
			}
		}
		senderEmail = strings.TrimSpace(senderEmail)
		if strings.Contains(senderEmail, "@") {
			hasher := sha256.New()
			hasher.Write([]byte("QQMailDrive-MasterKey-2026-Salt"))
			hasher.Write([]byte(senderEmail))
			addKey(hasher.Sum(nil))
		}
	}

	// 3. 当前登录账号的主密钥
	if len(masterKey) == 32 {
		addKey(masterKey)
	}

	return keys
}

// DecryptNodeData 依次尝试候选密钥解密数据（纯只读不写共享 *FileNode，杜绝多 CPU Worker 并发写 string 竞态）
func (e *StorageEngine) DecryptNodeData(data []byte, node *FileNode) ([]byte, error) {
	keys := e.ResolveDecryptionKeys(node)
	var lastErr error
	for _, k := range keys {
		plain, err := e.DecryptDataWithKey(data, k)
		if err == nil {
			return plain, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("解密失败: 未找到有效密钥")
}


// BuildMIMEMessage 构造单封带伪装附件的标准 MIME 邮件数据
func (e *StorageEngine) BuildMIMEMessage(subject, metaHeader, fileName string, fileData []byte) []byte {
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)

	buf.WriteString("From: " + GlobalConfig.Email + "\r\n")
	buf.WriteString("To: " + GlobalConfig.Email + "\r\n")
	buf.WriteString("Subject: " + subject + "\r\n")
	buf.WriteString("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n")
	buf.WriteString("X-Drive-Meta: " + metaHeader + "\r\n")
	buf.WriteString("MIME-Version: 1.0\r\n")
	buf.WriteString("Content-Type: multipart/mixed; boundary=\"" + writer.Boundary() + "\"\r\n\r\n")

	h := make(textproto.MIMEHeader)
	h.Set("Content-Type", "application/octet-stream; name=\"" + fileName + "\"")
	h.Set("Content-Disposition", "attachment; filename=\"" + fileName + "\"")
	h.Set("Content-Transfer-Encoding", "base64")

	part, err := writer.CreatePart(h)
	if err == nil {
		encoder := base64.NewEncoder(base64.StdEncoding, part)
		_, _ = encoder.Write(fileData)
		_ = encoder.Close()
	}
	_ = writer.Close()

	return buf.Bytes()
}


// 包级静态压缩黑/白名单，避免每分片重复在堆上构建 ~100 项 map；
// 注意：".ts" 同时可能是 TypeScript 源码或 MPEG-TS 视频流，刻意留给 64KB 熵试探自适应判定。
var uncompressibleExts = map[string]bool{
	// 视频
	".mp4": true, ".mkv": true, ".avi": true, ".mov": true, ".wmv": true,
	".flv": true, ".f4v": true, ".webm": true, ".m4v": true,
	".mts": true, ".m2ts": true, ".rmvb": true, ".3gp": true,
	// 音频
	".mp3": true, ".aac": true, ".m4a": true, ".ogg": true, ".opus": true,
	".flac": true, ".alac": true, ".ape": true, ".wma": true,
	// 现代压缩图像
	".jpg": true, ".jpeg": true, ".png": true, ".webp": true, ".avif": true,
	".heic": true, ".heif": true, ".gif": true,
	// 常见归档包与安装包
	".zip": true, ".rar": true, ".7z": true, ".tgz": true,
	".tbz2": true, ".txz": true, ".zst": true, ".bz2": true, ".gz": true, ".xz": true, ".lzma": true,
	".cab": true, ".apk": true, ".ipa": true, ".jar": true, ".war": true,
	".ear": true, ".deb": true, ".rpm": true, ".appimage": true, ".dmg": true,
	// 现代 Office (底层即 Zip)
	".docx": true, ".xlsx": true, ".pptx": true, ".vsdx": true,
	".dotx": true, ".xltx": true, ".potx": true, ".odt": true, ".ods": true,
	".odp": true, ".epub": true,
}

var compressibleExts = map[string]bool{
	// 纯文本与标记
	".txt": true, ".log": true, ".out": true, ".err": true, ".nfo": true,
	".md": true, ".markdown": true, ".html": true, ".htm": true, ".xhtml": true,
	".rtf": true, ".tex": true, ".latex": true, ".rst": true,
	// 配置与数据
	".json": true, ".xml": true, ".yaml": true, ".yml": true, ".toml": true,
	".ini": true, ".conf": true, ".cfg": true, ".env": true, ".properties": true,
	".reg": true, ".plist": true, ".csv": true, ".tsv": true, ".sql": true,
	".ndjson": true, ".jsonl": true,
	// 源码与脚本
	".c": true, ".cpp": true, ".cc": true, ".cxx": true, ".h": true, ".hpp": true,
	".go": true, ".rs": true, ".java": true, ".kt": true, ".cs": true, ".swift": true,
	".py": true, ".rb": true, ".php": true, ".sh": true, ".bash": true, ".ps1": true,
	".bat": true, ".cmd": true, ".js": true, ".jsx": true, ".tsx": true,
	".vue": true, ".svelte": true, ".css": true, ".scss": true, ".less": true,
	".svg": true, ".wasm": true, ".asm": true, ".s": true,
	// 未压缩媒体与镜像
	".bmp": true, ".dib": true, ".wav": true, ".aiff": true,
	".iso": true, ".img": true, ".raw": true, ".db": true, ".sqlite": true,
	".sqlite3": true, ".pdb": true, ".bin": true, ".obj": true,
}

// isDeflateCompressible 规范做法 B：智能自适应检测文件是否值得在内存中压缩
func isDeflateCompressible(fileName string, sampleData []byte) bool {
	ext := strings.ToLower(filepath.Ext(fileName))
	if uncompressibleExts[ext] {
		return false
	}
	if compressibleExts[ext] {
		return true
	}

	// 3. 未知或无扩展名：64KB 样本试探 (仅在内存中执行，0 磁盘开销)
	if len(sampleData) > 0 {
		sampleSize := len(sampleData)
		if sampleSize > 65536 {
			sampleSize = 65536
		}
		var buf bytes.Buffer
		fw, err := flate.NewWriter(&buf, flate.BestSpeed)
		if err == nil {
			_, _ = fw.Write(sampleData[:sampleSize])
			_ = fw.Close()
			// 若压缩后体积低于原样本的 88%，说明有良好压缩收益
			if float64(buf.Len()) < float64(sampleSize)*0.88 {
				return true
			}
		}
	}

	return false
}

// compressDeflateStream 纯内存管道 Deflate 快速压缩 (0 额外磁盘占用)
func compressDeflateStream(data []byte) []byte {
	var buf bytes.Buffer
	fw, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		return data
	}
	_, _ = fw.Write(data)
	_ = fw.Close()

	// 加上单字节魔法头标识已压缩 (0x01: Deflated, 0x00: Raw Store)
	res := make([]byte, 1+buf.Len())
	res[0] = 0x01
	copy(res[1:], buf.Bytes())
	return res
}

// decompressDeflateStream 纯内存管道 Inflate 解压 (0 额外磁盘占用)
func decompressDeflateStream(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return data, nil
	}
	// 检查压缩标识
	flag := data[0]
	rawPayload := data[1:]
	if flag == 0x00 {
		return rawPayload, nil // 原始 Store 模式
	}
	if flag == 0x01 {
		fr := flate.NewReader(bytes.NewReader(rawPayload))
		defer fr.Close()
		var out bytes.Buffer
		if _, err := io.Copy(&out, fr); err != nil {
			return nil, err
		}
		return out.Bytes(), nil
	}
	// 兼容历史未打标版本
	return data, nil
}

// UploadStreamOptions 上传流附加选项（如 ZIP 文件夹归档标记与预生成目录缓存）
type UploadStreamOptions struct {
	IsZipFolder        bool
	DirectCount        int
	PrebuiltZipEntries []ZipEntryInfo
}

func addUniqueSortedInt(slice []int, val int) []int {
	for _, v := range slice {
		if v == val {
			return slice
		}
	}
	res := append(slice, val)
	sort.Ints(res)
	return res
}

func removeIntFromSlice(slice []int, val int) []int {
	if len(slice) == 0 {
		return slice
	}
	res := make([]int, 0, len(slice))
	for _, v := range slice {
		if v != val {
			res = append(res, v)
		}
	}
	return res
}

// UploadStream 纯内存管道切片流式直传 (0 磁盘临时副本，杜绝临时文件名污染，杜绝硬盘磨损)
func (e *StorageEngine) UploadStream(task *TransferTask, reader io.Reader, fileName string, totalSize int64, vPath, thumbBase64 string) error {
	return e.UploadStreamWithOptions(task, reader, fileName, totalSize, vPath, thumbBase64, UploadStreamOptions{})
}

// UploadStreamWithOptions 支持扩展元数据的流式切片直传
func (e *StorageEngine) UploadStreamWithOptions(task *TransferTask, reader io.Reader, fileName string, totalSize int64, vPath, thumbBase64 string, opts UploadStreamOptions) error {
	ctx, cancel := context.WithCancel(context.Background())
	e.RegisterCancelToken(task.TaskID, cancel)
	defer e.RemoveCancelToken(task.TaskID)

	var uploadDone atomic.Bool
	defer func() {
		uploadDone.Store(true)
		cancel()
	}()

	e.LogDebug("UPLOAD", fmt.Sprintf("[%s] 等待上传槽位", fileName))
	select {
	case uploadSem <- struct{}{}:
		e.LogDebug("UPLOAD", fmt.Sprintf("[%s] 已获取上传槽位", fileName))
	default:
		e.tasksLock.Lock()
		if opts.IsZipFolder {
			task.StageDetail = "ZIP 打包完成，等待上一任务上传完毕..."
		} else {
			task.StageDetail = "等待上一任务上传完毕..."
		}
		task.SpeedMBs = 0
		e.tasksLock.Unlock()
		select {
		case uploadSem <- struct{}{}:
			e.LogDebug("UPLOAD", fmt.Sprintf("[%s] 已获取上传槽位", fileName))
		case <-ctx.Done():
			e.LogInfo("UPLOAD", fmt.Sprintf("[%s] 排队中已取消", fileName))
			return nil
		}
	}

	// 获取门闸后再绑定连接中断监听与重置中断标志，防止排队任务取消误杀正在上传的任务连接
	if e.imapClient != nil {
		e.imapClient.ResetInterrupt()
	}
	go func() {
		<-ctx.Done()
		if !uploadDone.Load() && e.imapClient != nil {
			e.imapClient.Interrupt()
		}
	}()

	defer func() {
		select {
		case <-uploadSem:
			e.LogDebug("UPLOAD", fmt.Sprintf("[%s] 已释放上传槽位", fileName))
		default:
		}
		configLock.RLock()
		delay := GlobalConfig.RequestDelayMS
		configLock.RUnlock()
		if delay > 0 {
			time.Sleep(time.Duration(delay) * time.Millisecond)
		}
	}()

	SetCleanExitStatus(false)
	defer func() {
		// 无论单分片、秒传命中、失败还是取消返回，只要不再有其他进行中上传任务，均恢复 CleanExit=true
		e.tasksLock.RLock()
		otherRunning := false
		for _, t := range e.tasks {
			if t != nil && t != task && t.Type == "upload" && t.Status == "running" {
				otherRunning = true
				break
			}
		}
		e.tasksLock.RUnlock()
		if !otherRunning {
			SetCleanExitStatus(true)
		}
	}()
	task.Stage = StageScanning
	task.StageDetail = "正在处理文件数据流并计算特征..."
	e.logTask(task, fmt.Sprintf("开始上传: %s (%s)", fileName, formatBytes(totalSize)))

	task.TotalSize = totalSize
	cfgSnap := GetConfigSnapshot()
	chunkSize := cfgSnap.ChunkSizeBytes
	if chunkSize <= 0 {
		chunkSize = int64(cfgSnap.ChunkSizeMB) * 1024 * 1024
	}
	curStorageFolder := cfgSnap.StorageFolder
	curEmail := cfgSnap.Email
	reqDelayMS := cfgSnap.RequestDelayMS
	if chunkSize <= 0 {
		chunkSize = 52428799
	}

	fileID := fmt.Sprintf("file_%d", time.Now().UnixNano())
	task.FileID = fileID
	task.Type = "upload"

	// 任务中断或取消时，使用独立短连接清理云端残留分片（绝不切换共享主 e.imapClient 选区！）
	cleanOrphanChunks := func() {
		if e.imapClient == nil || fileID == "" {
			return
		}

		go func(folder, fid, fn string) {
			time.Sleep(500 * time.Millisecond)
			cleanCli := e.imapClient.NewIsolatedClient()
			if cleanCli == nil {
				return
			}
			if rErr := cleanCli.Connect(); rErr != nil {
				e.LogError("UPLOAD", fmt.Sprintf("清理连接失败: %v", rErr))
				return
			}
			defer cleanCli.Close()

			cleanFolder := func(targetFolder string) {
				if targetFolder == "" {
					return
				}
				e.LogDebug("UPLOAD", fmt.Sprintf("清理未完成分片: %s [%s] (%s)", fn, targetFolder, fid))
				if err := cleanCli.SelectFolderOnly(targetFolder); err != nil {
					e.LogDebug("UPLOAD", fmt.Sprintf("跳过不可选目录 [%s]: %v", targetFolder, err))
					return
				}

				var uidsToDelete []uint32
				var seqsToDelete []uint32
				headers, hErr := cleanCli.FetchAllHeadersFast()
				if hErr == nil {
					for _, h := range headers {
						if strings.Contains(h.Subject, fid) {
							if h.UID > 0 {
								uidsToDelete = append(uidsToDelete, h.UID)
							} else {
								seqsToDelete = append(seqsToDelete, h.SeqNum)
							}
						}
					}
				} else {
					e.LogWarn("UPLOAD", fmt.Sprintf("清理查询邮件失败 [%s]: %v", targetFolder, hErr))
				}

				if len(uidsToDelete) > 0 {
					if delErr := cleanCli.DeleteAndExpungeByUIDs(targetFolder, uidsToDelete); delErr == nil {
						e.LogInfo("UPLOAD", fmt.Sprintf("已清理 [%s] 中 %d 封未完成分片 (%s)", targetFolder, len(uidsToDelete), fn))
					} else {
						e.LogError("UPLOAD", fmt.Sprintf("清理残留分片失败 (%s): %v", fn, delErr))
					}
				} else if len(seqsToDelete) > 0 {
					if delErr := cleanCli.DeleteAndExpunge(seqsToDelete); delErr == nil {
						e.LogInfo("UPLOAD", fmt.Sprintf("已清理 [%s] 中 %d 封未完成分片 (%s)", targetFolder, len(seqsToDelete), fn))
					} else {
						e.LogError("UPLOAD", fmt.Sprintf("清理残留分片失败 (%s): %v", fn, delErr))
					}
				}
			}

			cleanFolder(folder)
			if !isInboxFolder(folder) {
				cleanFolder("INBOX")
			}
		}(curStorageFolder, fileID, fileName)
	}

	defer func() {
		if task.Status != "completed" {
			cleanOrphanChunks()
		}
	}()

	fileKey, _ := e.GenerateFileKey()
	fullHasher := sha256.New()
	var chunks []ChunkInfo

	// 针对中小型文件 (<= 64MB，含 0 字节文件)，在内存中进行自适应压缩预判 (0 磁盘写入)
	// 若经 Deflate 压缩后总大小未超单个分片包上限 (默认 52428799 字节，约 50MB)，则直接作为单包直传 (仅发 1 封邮件，极大节省流量与邮件配额)
	if totalSize <= 64*1024*1024 {
		allBytes, rErr := io.ReadAll(reader)
		if rErr != nil {
			e.tasksLock.Lock()
			task.Status = "failed"
			task.Stage = StageFailed
			task.SpeedMBs = 0
			task.ActiveChunks = nil
			task.RetryingChunks = nil
			task.FailedChunks = []int{1}
			task.Error = fmt.Sprintf("读取上传文件流失败: %v", rErr)
			e.tasksLock.Unlock()
			return fmt.Errorf("读取上传文件流失败: %w", rErr)
		}
		totalSize = int64(len(allBytes))
		task.TotalSize = totalSize
		{
			shouldCompress := !opts.IsZipFolder && len(allBytes) > 0 && isDeflateCompressible(fileName, allBytes)
			payloadToEncrypt := allBytes
			isCompressed := false
			if shouldCompress {
				compBytes := compressDeflateStream(allBytes)
				if len(compBytes) < len(allBytes) {
					payloadToEncrypt = compBytes
					isCompressed = true
				}
			}
			if !isCompressed {
				rawStore := make([]byte, 1+len(allBytes))
				rawStore[0] = 0x00
				copy(rawStore[1:], allBytes)
				payloadToEncrypt = rawStore
			}

			maxSinglePayload := chunkSize - 35
			if int64(len(payloadToEncrypt)) <= maxSinglePayload {
				e.tasksLock.Lock()
				task.TotalChunks = 1
				task.CurrentChunk = 1
				task.ActiveChunks = []int{1}
				task.RetryingChunks = nil
				task.FailedChunks = nil
				e.tasksLock.Unlock()

				if isCompressed {
					savedPct := (1.0 - float64(len(payloadToEncrypt)-1)/float64(len(allBytes))) * 100.0
					e.LogInfo("UPLOAD", fmt.Sprintf("压缩单包直传: %s (%s -> %s, 省 %.1f%%)", fileName, formatBytes(int64(len(allBytes))), formatBytes(int64(len(payloadToEncrypt))), savedPct))
				}

				partHash := sha256.Sum256(allBytes)
				partHashHex := hex.EncodeToString(partHash[:])
				// 全局秒传与同名冲突处理 (改老保留新)
				if dupNode, _ := e.ResolveSameNameConflict(vPath, partHashHex); dupNode != nil {
					task.CompletedChunks = []int{1}
					task.ActiveChunks = nil
					task.Transferred = totalSize
					task.ProgressPct = 100.0
					task.Stage = StageCompleted
					task.Status = "completed"
					task.StageDetail = "目录下重复文件"
					e.LogInfo("UPLOAD", fmt.Sprintf("哈希秒传: %s (复用 %s)", fileName, dupNode.Name))
					if dupNode.VirtualPath != vPath {
						// 跨路径复用分片
						cloned := *dupNode
						cloned.VirtualPath = vPath
						cloned.Name = fileName
						cloned.ModTime = time.Now()
						if opts.IsZipFolder {
							cloned.IsZipFolder = true
							cloned.DirectCount = opts.DirectCount
							cloned.IsMedia = false
						}
						e.indexLock.Lock()
						e.ensureDirRecursiveLocked(vPath)
						e.masterIndex.Files[vPath] = cloned
						e.masterIndex.Version++
						e.indexLock.Unlock()
						if opts.IsZipFolder && len(opts.PrebuiltZipEntries) > 0 {
							SaveZipEntriesCache(cloned, opts.PrebuiltZipEntries)
						}
						_ = e.SyncMasterIndexToCloud()
					}
					return nil
				}
				modTime := time.Now()
				fileKey = e.DeriveFileKey(partHashHex)

				var encThumb []byte
				if thumbBase64 != "" {
					rawB64 := thumbBase64
					if idx := strings.Index(rawB64, ","); idx != -1 {
						rawB64 = rawB64[idx+1:]
					}
					if b, bErr := base64.StdEncoding.DecodeString(rawB64); bErr == nil && len(b) > 0 {
						if et, eErr := e.EncryptThumbnail(b, fileKey); eErr == nil {
							encThumb = et
						}
						e.SaveCachedThumb(partHashHex, b)
					}
				}

				task.CurrentSeq = fmt.Sprintf("QMD_%s_1_1_%d_%d.7z", partHashHex, totalSize, modTime.Unix())

				encData, err := e.EncryptDataWithKey(payloadToEncrypt, fileKey)
				if err != nil {
					e.tasksLock.Lock()
					task.Status = "failed"
					task.Stage = StageFailed
					task.SpeedMBs = 0
					task.ActiveChunks = nil
					task.RetryingChunks = nil
					task.FailedChunks = []int{1}
					task.Error = "AES 加密失败: " + err.Error()
					e.tasksLock.Unlock()
					e.LogError("UPLOAD", "AES 加密失败: "+err.Error())
					return err
				}

				metaObj := struct {
					Fid         string `json:"fid"`
					Name        string `json:"name"`
					VPath       string `json:"vpath"`
					Size        int64  `json:"size"`
					MTime       int64  `json:"mtime"`
					Idx         int    `json:"idx"`
					Tot         int    `json:"tot"`
					Hash        string `json:"hash"`
					Seq         string `json:"seq"`
					PSz         int    `json:"psz"`
					ZipFolder   bool   `json:"zip_folder,omitempty"`
					DirectCount int    `json:"direct_count,omitempty"`
				}{
					Fid:         fileID,
					Name:        fileName,
					VPath:       vPath,
					Size:        totalSize,
					MTime:       modTime.Unix(),
					Idx:         1,
					Tot:         1,
					Hash:        partHashHex,
					Seq:         task.CurrentSeq,
					PSz:         len(allBytes),
					ZipFolder:   opts.IsZipFolder,
					DirectCount: opts.DirectCount,
				}
				metaJSONBytes, _ := json.Marshal(metaObj)
				metaBase64 := base64.StdEncoding.EncodeToString(metaJSONBytes)

				subject := fmt.Sprintf("[QMD:DATA]|%s|%s|1-1|%s", fileID, partHashHex, partHashHex[:12])
				task.Stage = StageUploading
				estMIMELen := int64(base64.StdEncoding.EncodedLen(len(encData))) + 450
				task.StageDetail = fmt.Sprintf("正在上传 %s", task.CurrentSeq)

				upStart := time.Now()
				var chunkWritten int64
				progressCb := func(sentBytes int) bool {
					if task.Status == "cancelled" || ctx.Err() != nil {
						return false
					}
					chunkWritten += int64(sentBytes)
					curRawAdded := int64(float64(chunkWritten) * float64(len(allBytes)) / float64(estMIMELen))
					if curRawAdded > totalSize {
						curRawAdded = totalSize
					}
					task.Transferred = curRawAdded
					if totalSize > 0 {
						task.ProgressPct = float64(curRawAdded) / float64(totalSize) * 100.0
						if task.ProgressPct > 99.0 {
							task.ProgressPct = 99.0
						}
					}
					curDur := time.Since(upStart).Seconds()
					if curDur > 0 {
						task.SpeedMBs = (float64(chunkWritten) / (1024 * 1024)) / curDur
					}
					return true
				}

				// 核心优化 2：流式写入 Socket，完全免去 67MB 中间内存分配
				if err := e.imapClient.AppendStreamMessageWithProgress(curStorageFolder, subject, metaBase64, task.CurrentSeq, encData, encThumb, progressCb); err != nil {
					if task.Status == "cancelled" || ctx.Err() != nil {
						e.tasksLock.Lock()
						task.Status = "cancelled"
						task.SpeedMBs = 0
						task.ActiveChunks = nil
						task.RetryingChunks = nil
						e.tasksLock.Unlock()
						e.LogInfo("UPLOAD", fmt.Sprintf("已取消上传: %s", fileName))
						return nil
					}
					e.tasksLock.Lock()
					task.Status = "failed"
					task.Stage = StageFailed
					task.SpeedMBs = 0
					task.ActiveChunks = nil
					task.RetryingChunks = nil
					task.FailedChunks = []int{1}
					task.Error = err.Error()
					e.tasksLock.Unlock()
					e.LogError("UPLOAD", "上传写入失败: "+err.Error())
					return err
				}

				e.tasksLock.Lock()
				task.CompletedChunks = []int{1}
				task.ActiveChunks = nil
				task.RetryingChunks = nil
				task.FailedChunks = nil
				task.Transferred = totalSize
				task.ProgressPct = 100.0
				duration := time.Since(upStart).Seconds()
				if duration > 0 {
					task.SpeedMBs = (float64(estMIMELen) / (1024 * 1024)) / duration
				}
				e.tasksLock.Unlock()

				chunks = append(chunks, ChunkInfo{
					Seq:       task.CurrentSeq,
					PartIndex: 1,
					TotalPart: 1,
					Size:      int64(len(allBytes)),
					SHA256:    partHashHex,
				})

				e.LogDebug("UPLOAD", fmt.Sprintf("IMAP 单包完成: %s (%.2fs, %.1f MB/s)", task.CurrentSeq, duration, task.SpeedMBs))

				task.Stage = StageCommitIdx
				task.StageDetail = "更新云端主索引邮件中..."
				fullHashHex := hex.EncodeToString(partHash[:])
				node := FileNode{
					ID:              fileID,
					Name:            fileName,
					VirtualPath:     vPath,
					IsDir:           false,
					IsZipFolder:     opts.IsZipFolder,
					DirectCount:     opts.DirectCount,
					Size:            totalSize,
					ModTime:         modTime,
					SHA256:          fullHashHex,
					StorageType:     StorageTypeChunked,
					Chunks:          nil, // 云端主索引彻底移除 Chunks 数组，极致瘦身
					ChunkSizeBytes:  chunkSize,
					TotalChunks:     1,
					CipherKeyBase64: base64.StdEncoding.EncodeToString(fileKey), // 保证任何场景下精准自愈解密
					IsMedia:         !opts.IsZipFolder && (encThumb != nil || isMediaExt(fileName)),
				}
				if opts.IsZipFolder && len(opts.PrebuiltZipEntries) > 0 {
					SaveZipEntriesCache(node, opts.PrebuiltZipEntries)
				}
				// 缩略图已内嵌至邮件正文，无需独立缩略图邮件
				e.indexLock.Lock()
				e.ensureDirRecursiveLocked(vPath)
				e.masterIndex.Files[vPath] = node
				e.masterIndex.Version++
				e.masterIndex.LastUpdated = time.Now()
				e.indexLock.Unlock()

				// 核心优化 5：主索引防抖提交与合并
				e.SyncMasterIndexDebounced(1500 * time.Millisecond)
				task.Stage = StageCompleted
				task.Status = "completed"
				task.StageDetail = "✔ 上传完毕"
				e.LogInfo("UPLOAD", fmt.Sprintf("上传完成: %s", fileName))
				return nil
			} else {
				reader = bytes.NewReader(allBytes)
			}
		}
	}

	rawChunkSize := RawChunkSizeFromTarget(chunkSize)
	totalChunks := int((totalSize + rawChunkSize - 1) / rawChunkSize)
	if totalChunks == 0 {
		totalChunks = 1
	}
	task.TotalChunks = totalChunks
	startTime := time.Now()
	modTime := time.Now()

	// 极速预扫整文件 64 位 SHA-256 全哈希与派生密钥 (零磁盘开销)
	var preFullHash string
	if seeker, ok := reader.(io.ReadSeeker); ok {
		h := sha256.New()
		if _, err := io.Copy(h, seeker); err == nil {
			preFullHash = hex.EncodeToString(h.Sum(nil))
			_, _ = seeker.Seek(0, io.SeekStart)
		}
	}
	if preFullHash != "" {
		fileKey = e.DeriveFileKey(preFullHash)
	} else if fileID != "" {
		// 不可 Seek 的流式大文件采用基于 fileID 的确定性派生密钥（每文件独立 256 位密钥），
		// 确保即使主索引丢失触发「存储对账」孤儿恢复，仍可由主密钥+fileID 100% 自愈解密！
		fileKey = e.DeriveFileKey(fileID)
	}
	// 大文件同样执行全局秒传与同名冲突归档（避免静默覆写老文件并产生孤儿分片）
	if dupNode, _ := e.ResolveSameNameConflict(vPath, preFullHash); dupNode != nil {
		doneAll := make([]int, totalChunks)
		for i := 0; i < totalChunks; i++ {
			doneAll[i] = i + 1
		}
		task.CompletedChunks = doneAll
		task.ActiveChunks = nil
		task.Transferred = totalSize
		task.ProgressPct = 100.0
		task.Stage = StageCompleted
		task.Status = "completed"
		task.StageDetail = "目录下重复文件"
		e.LogInfo("UPLOAD", fmt.Sprintf("哈希秒传: %s (复用 %s)", fileName, dupNode.Name))
		if dupNode.VirtualPath != vPath {
			cloned := *dupNode
			cloned.VirtualPath = vPath
			cloned.Name = fileName
			cloned.ModTime = time.Now()
			if opts.IsZipFolder {
				cloned.IsZipFolder = true
				cloned.DirectCount = opts.DirectCount
				cloned.IsMedia = false
			}
			e.indexLock.Lock()
			e.ensureDirRecursiveLocked(vPath)
			e.masterIndex.Files[vPath] = cloned
			e.masterIndex.Version++
			e.masterIndex.LastUpdated = time.Now()
			e.indexLock.Unlock()
			if opts.IsZipFolder && len(opts.PrebuiltZipEntries) > 0 {
				SaveZipEntriesCache(cloned, opts.PrebuiltZipEntries)
			}
			_ = e.SyncMasterIndexToCloud()
		}
		return nil
	}

	var encThumb []byte
	if thumbBase64 != "" {
		rawB64 := thumbBase64
		if idx := strings.Index(rawB64, ","); idx != -1 {
			rawB64 = rawB64[idx+1:]
		}
		if b, bErr := base64.StdEncoding.DecodeString(rawB64); bErr == nil && len(b) > 0 {
			if et, eErr := e.EncryptThumbnail(b, fileKey); eErr == nil {
				encThumb = et
			}
			if preFullHash != "" {
				e.SaveCachedThumb(preFullHash, b)
			}
		}
	}

	uploadCtx, uploadCancel := context.WithCancel(ctx)
	defer uploadCancel()

	// 核心架构：IMAP 与 HTTP 双通道真并发流水线 (True Parallel Dual-Channel Concurrent Upload Pipeline)
	// 1. 结构体封装已预处理好的分片（Deflate 压缩 + AES-256-GCM 独立密钥加密）
	type preparedUploadChunk struct {
		partIdx     int
		n           int
		partHashHex string
		seqName     string
		encData     []byte
		metaBase64  string
		subject     string
	}

	// 判断 HTTP 网页协同通道是否可用
	configLock.RLock()
	cfgHTTPUploadConc := GlobalConfig.HTTPUploadConcurrency
	configLock.RUnlock()
	httpAvailable := (cfgHTTPUploadConc > 0) && (GlobalWebmailClient != nil && GlobalWebmailClient.IsSessionValid())
	numHttpWorkers := 0
	if httpAvailable && totalChunks > 1 {
		numHttpWorkers = cfgHTTPUploadConc
		if numHttpWorkers > 8 {
			numHttpWorkers = 8
		}
		if numHttpWorkers > totalChunks-1 {
			numHttpWorkers = totalChunks - 1
		}
	}

	if numHttpWorkers > 0 {
		e.logTask(task, fmt.Sprintf("双通道上传启动 (IMAP + %d 路 HTTP)", numHttpWorkers))
	} else {
		e.logTask(task, "IMAP 单通道上传启动")
	}

	// 专用分发管道与并发控制
	imapFirstChan := make(chan *preparedUploadChunk, 1)              // 首切片直通 IMAP
	sharedDataChan := make(chan *preparedUploadChunk, 2)             // 纯数据分片共享池 (背压容量 2)
	fallbackImapChan := make(chan *preparedUploadChunk, totalChunks) // HTTP 故障无缝转入 IMAP 兜底池
	allDoneChan := make(chan struct{})                               // 全部分片完成唤醒信号

	type httpUploadedRecord struct {
		partIdx    int
		subject    string
		seqName    string
		metaBase64 string
		backupPath string
	}

	var (
		chunkProgressMap  = make(map[int]int64)
		completedMap      = make(map[int]bool)
		chunksMu          sync.Mutex
		completedChunks   []ChunkInfo
		httpSubjsMu       sync.Mutex
		httpUploadedItems []httpUploadedRecord
		producerErr       error
		fatalErr          error
		fatalMu           sync.Mutex
		httpDisabled      atomic.Bool
		httpDraftTouched  atomic.Bool
		syncDraftCleaned  atomic.Bool
	)
	defer func() {
		httpSubjsMu.Lock()
		itemsCopy := append([]httpUploadedRecord(nil), httpUploadedItems...)
		httpSubjsMu.Unlock()
		for _, rec := range itemsCopy {
			if rec.backupPath != "" {
				_ = os.Remove(rec.backupPath)
			}
		}
		if httpDraftTouched.Load() {
			alreadyCleanedOnce := syncDraftCleaned.Load()
			go e.cleanupUploadDraftsAsync(fileID, alreadyCleanedOnce)
		}
	}()

	setFatalErr := func(err error) {
		fatalMu.Lock()
		if fatalErr == nil {
			fatalErr = err
		}
		fatalMu.Unlock()
		uploadCancel()
	}

	getFatalErr := func() error {
		fatalMu.Lock()
		defer fatalMu.Unlock()
		return fatalErr
	}

	recalcUploadProgressLocked := func() {
		var sumRaw int64
		for _, b := range chunkProgressMap {
			sumRaw += b
		}
		if sumRaw > totalSize {
			sumRaw = totalSize
		}
		task.Transferred = sumRaw
		if totalSize > 0 {
			pct := float64(sumRaw) / float64(totalSize) * 100.0
			if pct > 99.0 && len(completedMap) < totalChunks {
				pct = 99.0
			}
			task.ProgressPct = pct
		}
		curElapsed := time.Since(startTime).Seconds()
		task.ElapsedSec = curElapsed
		if curElapsed > 0 {
			task.SpeedMBs = (float64(sumRaw) / (1024 * 1024)) / curElapsed
			if task.SpeedMBs > 0 && totalSize > sumRaw {
				task.RemainSec = float64(totalSize-sumRaw) / (task.SpeedMBs * 1024 * 1024)
			}
		}
	}

	startChunk := func(pIdx int, seqName string) {
		e.tasksLock.Lock()
		task.ActiveChunks = addUniqueSortedInt(task.ActiveChunks, pIdx)
		task.RetryingChunks = removeIntFromSlice(task.RetryingChunks, pIdx)
		task.FailedChunks = removeIntFromSlice(task.FailedChunks, pIdx)
		task.CurrentChunk = pIdx
		task.CurrentSeq = seqName + ".7z"
		task.Stage = StageUploading
		task.StageDetail = fmt.Sprintf("正在并发上传分片 %v", task.ActiveChunks)
		e.tasksLock.Unlock()
	}

	failChunk := func(pIdx int, err error) {
		e.tasksLock.Lock()
		task.ActiveChunks = removeIntFromSlice(task.ActiveChunks, pIdx)
		task.RetryingChunks = removeIntFromSlice(task.RetryingChunks, pIdx)
		task.FailedChunks = addUniqueSortedInt(task.FailedChunks, pIdx)
		task.CurrentChunk = pIdx
		task.Status = "failed"
		task.Stage = StageFailed
		task.SpeedMBs = 0
		if err != nil && task.Error == "" {
			task.Error = err.Error()
		}
		e.tasksLock.Unlock()
	}

	checkPause := func(partIdx int) bool {
		if e.getTaskStatus(task) == "paused" {
			e.tasksLock.Lock()
			task.SpeedMBs = 0
			e.tasksLock.Unlock()
			e.logTask(task, fmt.Sprintf("已暂停 (分片 %d/%d)", partIdx, totalChunks))
			for e.getTaskStatus(task) == "paused" && uploadCtx.Err() == nil {
				time.Sleep(300 * time.Millisecond)
			}
			if e.getTaskStatus(task) == "cancelled" || uploadCtx.Err() != nil {
				e.logTask(task, "任务已取消")
				return false
			}
			e.logTask(task, fmt.Sprintf("已恢复 (分片 %d/%d)", partIdx, totalChunks))
		}
		return e.getTaskStatus(task) != "cancelled" && uploadCtx.Err() == nil
	}

	makeProgressCb := func(partIdx, rawBytes, estSentLen int, workerStart time.Time) func(int) bool {
		var written int64
		return func(sentBytes int) bool {
			if task.Status == "cancelled" || uploadCtx.Err() != nil {
				return false
			}
			written += int64(sentBytes)
			curPartRaw := int64(float64(written) * float64(rawBytes) / float64(estSentLen))
			if curPartRaw > int64(rawBytes) {
				curPartRaw = int64(rawBytes)
			}

			e.tasksLock.Lock()
			chunkProgressMap[partIdx] = curPartRaw
			recalcUploadProgressLocked()
			e.tasksLock.Unlock()
			return true
		}
	}

	finishChunk := func(item *preparedUploadChunk, channelName string, duration float64, speedMBs float64) {
		e.tasksLock.Lock()
		chunkProgressMap[item.partIdx] = int64(item.n)
		task.ActiveChunks = removeIntFromSlice(task.ActiveChunks, item.partIdx)
		task.RetryingChunks = removeIntFromSlice(task.RetryingChunks, item.partIdx)
		task.FailedChunks = removeIntFromSlice(task.FailedChunks, item.partIdx)
		if !completedMap[item.partIdx] {
			completedMap[item.partIdx] = true
			task.CompletedChunks = addUniqueSortedInt(task.CompletedChunks, item.partIdx)
		}
		recalcUploadProgressLocked()
		if len(task.ActiveChunks) > 0 {
			task.StageDetail = fmt.Sprintf("正在并发上传分片 %v", task.ActiveChunks)
		} else if len(task.RetryingChunks) > 0 {
			task.StageDetail = fmt.Sprintf("等待切回 IMAP 重试分片 %v", task.RetryingChunks)
		} else if len(completedMap) == totalChunks {
			task.StageDetail = "所有分片已传输完毕"
		}
		isDone := (len(completedMap) == totalChunks)
		e.tasksLock.Unlock()

		chunksMu.Lock()
		completedChunks = append(completedChunks, ChunkInfo{
			Seq:       item.seqName + ".7z",
			PartIndex: item.partIdx,
			TotalPart: totalChunks,
			Size:      int64(item.n),
			SHA256:    item.partHashHex,
		})
		chunksMu.Unlock()

		e.logTask(task, fmt.Sprintf("[%s] 分片 #%d 完成 (%.2fs, %.1f MB/s)", channelName, item.partIdx, duration, speedMBs))

		if isDone {
			select {
			case <-allDoneChan:
			default:
				close(allDoneChan)
			}
		}
	}

	var wg sync.WaitGroup

	// 1. 生产者后台协程：流式读取原始数据 -> Deflate 压缩预判 -> AES-256 加密 -> 推入分发管道
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(sharedDataChan)
		defer close(imapFirstChan)

		producedChunks := 0
		for pIdx := 1; pIdx <= totalChunks; pIdx++ {
			if uploadCtx.Err() != nil || task.Status == "cancelled" {
				return
			}

			// 预留首字节 0x00 标记位，未压缩场景零拷贝直接送入 AES-GCM，每 50MB 分片再省 1 次 50MB 分配拷贝
			buf := make([]byte, 1+rawChunkSize)
			buf[0] = 0x00
			n, rErr := io.ReadFull(reader, buf[1:])
			if rErr != nil && rErr != io.EOF && rErr != io.ErrUnexpectedEOF {
				producerErr = fmt.Errorf("读取分片 #%d 原始数据流失败: %w", pIdx, rErr)
				setFatalErr(producerErr)
				return
			}
			if n == 0 {
				if producedChunks < totalChunks {
					producerErr = fmt.Errorf("源文件数据流提前截断: 期望 %d 分片，仅读到 %d 分片", totalChunks, producedChunks)
					setFatalErr(producerErr)
				}
				return
			}
			producedChunks++
			pBytes := buf[1 : 1+n]
			fullHasher.Write(pBytes)
			pHash := sha256.Sum256(pBytes)
			pHashHex := hex.EncodeToString(pHash[:])
			currHashKey := preFullHash
			if currHashKey == "" {
				currHashKey = pHashHex
			}
			sName := fmt.Sprintf("QMD_%s_%d_%d_%d_%d", currHashKey, pIdx, totalChunks, totalSize, modTime.Unix())

			shouldComp := !opts.IsZipFolder && isDeflateCompressible(fileName, pBytes)
			payload := buf[:1+n]
			if shouldComp {
				comp := compressDeflateStream(pBytes)
				if len(comp) < len(pBytes) {
					payload = comp
				}
			}

			enc, eErr := e.EncryptDataWithKey(payload, fileKey)
			if eErr != nil {
				producerErr = eErr
				setFatalErr(fmt.Errorf("AES 加密分片 #%d 失败: %w", pIdx, eErr))
				return
			}

			metaObj := struct {
				Fid         string `json:"fid"`
				Name        string `json:"name"`
				VPath       string `json:"vpath"`
				Size        int64  `json:"size"`
				MTime       int64  `json:"mtime"`
				Idx         int    `json:"idx"`
				Tot         int    `json:"tot"`
				Hash        string `json:"hash"`
				Seq         string `json:"seq"`
				PSz         int    `json:"psz"`
				ZipFolder   bool   `json:"zip_folder,omitempty"`
				DirectCount int    `json:"direct_count,omitempty"`
			}{
				Fid:         fileID,
				Name:        fileName,
				VPath:       vPath,
				Size:        totalSize,
				MTime:       modTime.Unix(),
				Idx:         pIdx,
				Tot:         totalChunks,
				Hash:        pHashHex,
				Seq:         sName,
				PSz:         n,
				ZipFolder:   opts.IsZipFolder,
				DirectCount: opts.DirectCount,
			}
			mJSONBytes, _ := json.Marshal(metaObj)
			mB64 := base64.StdEncoding.EncodeToString(mJSONBytes)
			subj := fmt.Sprintf("[QMD:DATA]|%s|%s|%d-%d|%s", fileID, currHashKey, pIdx, totalChunks, currHashKey[:12])

			item := &preparedUploadChunk{
				partIdx:     pIdx,
				n:           n,
				partHashHex: pHashHex,
				seqName:     sName,
				encData:     enc,
				metaBase64:  mB64,
				subject:     subj,
			}

			if pIdx == 1 {
				select {
				case imapFirstChan <- item:
				case <-uploadCtx.Done():
					return
				}
			} else {
				select {
				case sharedDataChan <- item:
				case <-uploadCtx.Done():
					return
				}
			}

			if rErr == io.EOF || rErr == io.ErrUnexpectedEOF {
				if producedChunks < totalChunks {
					producerErr = fmt.Errorf("源文件数据流提前结束: 期望 %d 分片，仅读到 %d 分片", totalChunks, producedChunks)
					setFatalErr(producerErr)
				}
				return
			}
		}
	}()

	// 2. IMAP Worker 专线协程：优先上传首切片（携带元数据与缩略图正文），随后竞争纯数据分片或兜底执行 HTTP 失败分片
	wg.Add(1)
	go func() {
		defer wg.Done()

		// 2.1 首切片 Chunk 1 必须由 IMAP 专属专线直传
		select {
		case item1, ok := <-imapFirstChan:
			if !ok || item1 == nil {
				return
			}
			if !checkPause(item1.partIdx) {
				return
			}
			startChunk(item1.partIdx, item1.seqName)
			upStart := time.Now()
			curThumb := encThumb
			estMIMELen := int64(base64.StdEncoding.EncodedLen(len(item1.encData))) + 450 + int64(len(curThumb))
			pCb := makeProgressCb(item1.partIdx, item1.n, int(estMIMELen), upStart)

			e.logTask(task, fmt.Sprintf("[IMAP] 上传分片 #1/%d (%s.7z)", totalChunks, item1.seqName))
			upErr := e.imapClient.AppendStreamMessageWithProgress(curStorageFolder, item1.subject, item1.metaBase64, item1.seqName+".7z", item1.encData, curThumb, pCb)
			if upErr != nil {
				if e.getTaskStatus(task) != "cancelled" && uploadCtx.Err() == nil {
					failChunk(item1.partIdx, fmt.Errorf("IMAP 上传首切片失败: %w", upErr))
					setFatalErr(fmt.Errorf("IMAP 上传首切片失败: %w", upErr))
					e.logTask(task, "APPEND 写入失败: "+upErr.Error())
				}
				return
			}
			dur := time.Since(upStart).Seconds()
			var spd float64
			if dur > 0 {
				spd = (float64(estMIMELen) / (1024 * 1024)) / dur
			}
			finishChunk(item1, "IMAP 专属专线", dur, spd)

			if reqDelayMS > 0 && totalChunks > 1 {
				e.tasksLock.Lock()
				task.ThrottleWaitMS = reqDelayMS
				e.tasksLock.Unlock()
				time.Sleep(time.Duration(reqDelayMS) * time.Millisecond)
				e.tasksLock.Lock()
				task.ThrottleWaitMS = 0
				e.tasksLock.Unlock()
			}
		case <-allDoneChan:
			return
		case <-uploadCtx.Done():
			return
		}

		// 2.2 首切片完成后，IMAP Worker 继续参与后续纯数据分片的并发直传与兜底接管
		for {
			e.tasksLock.RLock()
			doneCount := len(completedMap)
			e.tasksLock.RUnlock()
			if doneCount >= totalChunks || uploadCtx.Err() != nil || task.Status == "cancelled" {
				return
			}

			var item *preparedUploadChunk
			select {
			case fb := <-fallbackImapChan:
				item = fb
			default:
				select {
				case fb := <-fallbackImapChan:
					item = fb
				case it, ok := <-sharedDataChan:
					if ok {
						item = it
					} else {
						// sharedDataChan 已无新切片，等待可能因 HTTP 故障塞入 fallback 的切片，或全部完成信号
						select {
						case fb2 := <-fallbackImapChan:
							item = fb2
						case <-allDoneChan:
							return
						case <-uploadCtx.Done():
							return
						}
					}
				case <-allDoneChan:
					return
				case <-uploadCtx.Done():
					return
				}
			}

			if item == nil {
				return
			}

			if !checkPause(item.partIdx) {
				return
			}

			startChunk(item.partIdx, item.seqName)
			upStart := time.Now()
			estMIMELen := int64(base64.StdEncoding.EncodedLen(len(item.encData))) + 450
			pCb := makeProgressCb(item.partIdx, item.n, int(estMIMELen), upStart)

			e.logTask(task, fmt.Sprintf("[IMAP] 上传分片 #%d/%d (%s.7z)", item.partIdx, totalChunks, item.seqName))
			upErr := e.imapClient.AppendStreamMessageWithProgress(curStorageFolder, item.subject, item.metaBase64, item.seqName+".7z", item.encData, nil, pCb)
			if upErr != nil {
				if e.getTaskStatus(task) != "cancelled" && uploadCtx.Err() == nil {
					failChunk(item.partIdx, fmt.Errorf("IMAP 上传分片 #%d 失败: %w", item.partIdx, upErr))
					setFatalErr(fmt.Errorf("IMAP 上传分片 #%d 失败: %w", item.partIdx, upErr))
					e.logTask(task, fmt.Sprintf("分片 #%d IMAP 写入失败: %v", item.partIdx, upErr))
				}
				return
			}

			dur := time.Since(upStart).Seconds()
			var spd float64
			if dur > 0 {
				spd = (float64(estMIMELen) / (1024 * 1024)) / dur
			}
			finishChunk(item, "IMAP 专属专线", dur, spd)

			if reqDelayMS > 0 && doneCount+1 < totalChunks {
				e.tasksLock.Lock()
				task.ThrottleWaitMS = reqDelayMS
				e.tasksLock.Unlock()
				time.Sleep(time.Duration(reqDelayMS) * time.Millisecond)
				e.tasksLock.Lock()
				task.ThrottleWaitMS = 0
				e.tasksLock.Unlock()
			}
		}
	}()

	// 3. HTTP Worker 网页协同协程池：与 IMAP Worker 同时并发并行上传纯数据分片
	for wIdx := 1; wIdx <= numHttpWorkers; wIdx++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			consecutiveHttpFails := 0

			for {
				if httpDisabled.Load() || uploadCtx.Err() != nil || task.Status == "cancelled" {
					return
				}

				e.tasksLock.RLock()
				doneCount := len(completedMap)
				e.tasksLock.RUnlock()
				if doneCount >= totalChunks {
					return
				}

				var item *preparedUploadChunk
				select {
				case it, ok := <-sharedDataChan:
					if !ok {
						return
					}
					item = it
				case <-allDoneChan:
					return
				case <-uploadCtx.Done():
					return
				}

				if item == nil {
					return
				}

				if !checkPause(item.partIdx) {
					return
				}

				startChunk(item.partIdx, item.seqName)
				upStart := time.Now()
				estRawLen := len(item.encData)
				pCb := makeProgressCb(item.partIdx, item.n, estRawLen, upStart)

				e.logTask(task, fmt.Sprintf("[HTTP-%d] 上传分片 #%d/%d (%s.7z)", workerID, item.partIdx, totalChunks, item.seqName))
				httpDraftTouched.Store(true)
				upErr := GlobalWebmailClient.UploadChunkViaWebmail(curEmail, item.subject, item.seqName+".7z", item.metaBase64, item.encData, pCb)
				if upErr != nil {
					e.LogWarn("UPLOAD", fmt.Sprintf("分片 #%d HTTP 上传失败(%v)，回退 IMAP", item.partIdx, upErr))
					e.tasksLock.Lock()
					task.ActiveChunks = removeIntFromSlice(task.ActiveChunks, item.partIdx)
					task.RetryingChunks = addUniqueSortedInt(task.RetryingChunks, item.partIdx)
					delete(chunkProgressMap, item.partIdx)
					recalcUploadProgressLocked()
					if len(task.ActiveChunks) > 0 {
						task.StageDetail = fmt.Sprintf("正在并发上传分片 %v (分片 #%d 回退 IMAP 重试)", task.ActiveChunks, item.partIdx)
					} else {
						task.StageDetail = fmt.Sprintf("分片 #%d HTTP 失败，切回 IMAP 重试...", item.partIdx)
					}
					e.tasksLock.Unlock()

					consecutiveHttpFails++
					if consecutiveHttpFails >= 3 {
						e.LogWarn("UPLOAD", "HTTP 连续 3 次上传失败，当前任务后续分片改为 IMAP")
						httpDisabled.Store(true)
					}

					// 若 Webmail 登录态已失效，标记 httpDisabled 避免后续无谓尝试
					if !GlobalWebmailClient.IsSessionValid() {
						e.LogWarn("UPLOAD", "Webmail 会话已失效，后续分片改走 IMAP")
						httpDisabled.Store(true)
					}

					// 关键兜底：将失败分片塞入 fallbackImapChan，由 IMAP Worker 无缝接管！
					fallbackImapChan <- item
					time.Sleep(1 * time.Second)
					continue
				}

				// HTTP 上传成功，重置连续失败计数；将密文暂存至 temp 供归档失败时零内存兜底补传（归档成功后立即清理）
				consecutiveHttpFails = 0
				bkPath := ""
				if !isInboxFolder(curStorageFolder) {
					_ = os.MkdirAll("temp", 0755)
					cand := filepath.Join("temp", fmt.Sprintf("http_bk_%s_%d.bin", sanitizeShareFileName(fileID), item.partIdx))
					if wErr := os.WriteFile(cand, item.encData, 0600); wErr == nil {
						bkPath = cand
					}
				}
				httpSubjsMu.Lock()
				httpUploadedItems = append(httpUploadedItems, httpUploadedRecord{
					partIdx:    item.partIdx,
					subject:    item.subject,
					seqName:    item.seqName,
					metaBase64: item.metaBase64,
					backupPath: bkPath,
				})
				httpSubjsMu.Unlock()

				dur := time.Since(upStart).Seconds()
				var spd float64
				if dur > 0 {
					spd = (float64(estRawLen) / (1024 * 1024)) / dur
				}
				finishChunk(item, fmt.Sprintf("HTTP 网页协同-%d", workerID), dur, spd)

				delay := GlobalConfig.RequestDelayMS
				if delay > 0 && doneCount+1 < totalChunks {
					task.ThrottleWaitMS = delay
					time.Sleep(time.Duration(delay) * time.Millisecond)
					task.ThrottleWaitMS = 0
				}
			}
		}(wIdx)
	}

	// 等待所有协同 Worker 完成
	wg.Wait()

	if err := getFatalErr(); err != nil {
		e.tasksLock.Lock()
		task.ActiveChunks = nil
		task.RetryingChunks = nil
		task.SpeedMBs = 0
		if task.Status != "cancelled" {
			task.Status = "failed"
			task.Stage = StageFailed
			if task.Error == "" {
				task.Error = err.Error()
			}
		}
		e.tasksLock.Unlock()
		return err
	}
	if task.Status == "cancelled" || uploadCtx.Err() != nil {
		e.tasksLock.Lock()
		task.Status = "cancelled"
		task.ActiveChunks = nil
		task.RetryingChunks = nil
		task.SpeedMBs = 0
		e.tasksLock.Unlock()
		e.LogInfo("UPLOAD", fmt.Sprintf("已取消上传: %s", fileName))
		return fmt.Errorf("上传已由用户主动取消")
	}

	// 校验所有切片是否均已完成
	e.tasksLock.RLock()
	doneCount := len(completedMap)
	e.tasksLock.RUnlock()
	if doneCount < totalChunks {
		e.tasksLock.Lock()
		task.Status = "failed"
		task.Stage = StageFailed
		task.ActiveChunks = nil
		task.RetryingChunks = nil
		task.SpeedMBs = 0
		for p := 1; p <= totalChunks; p++ {
			if !completedMap[p] {
				task.FailedChunks = addUniqueSortedInt(task.FailedChunks, p)
			}
		}
		if producerErr != nil {
			task.Error = producerErr.Error()
		} else {
			task.Error = fmt.Sprintf("上传未完全完成: 仅完成 %d/%d 分片", doneCount, totalChunks)
		}
		e.tasksLock.Unlock()
		if producerErr != nil {
			return producerErr
		}
		return fmt.Errorf("上传未完全完成: 仅完成 %d/%d 分片", doneCount, totalChunks)
	}

	// 按照分片序号 PartIndex 严格排序分片信息
	chunksMu.Lock()
	sort.Slice(completedChunks, func(i, j int) bool {
		return completedChunks[i].PartIndex < completedChunks[j].PartIndex
	})
	chunks = completedChunks
	chunksMu.Unlock()

	// 统一批量归档：使用独立短连接将 INBOX 中的 HTTP 协同分片平移至目标隔离空间
	// 每次轮询强制 NOOP + ForceSelectFolder("INBOX") 刷新最新邮箱快照，若超时仍缺片则立即由 IMAP 补传，绝不吞错假成功！
	if len(httpUploadedItems) > 0 && !isInboxFolder(curStorageFolder) {
		expectedParts := make(map[int]httpUploadedRecord, len(httpUploadedItems))
		for _, rec := range httpUploadedItems {
			expectedParts[rec.partIdx] = rec
		}
		archivedParts := make(map[int]bool, len(httpUploadedItems))

		e.LogDebug("UPLOAD", fmt.Sprintf("归档 %d 个 HTTP 分片 -> [%s]", len(expectedParts), curStorageFolder))
		archiveCli := e.imapClient.NewIsolatedClient()
		if archiveCli != nil && archiveCli.Connect() == nil {
			defer archiveCli.Close()

			const maxArchiveAttempts = 15
			for attempt := 1; attempt <= maxArchiveAttempts; attempt++ {
				if uploadCtx.Err() != nil || task.Status == "cancelled" {
					break
				}
				time.Sleep(1500 * time.Millisecond)

				// 关键修复：强制 NOOP + 重新 SELECT INBOX 刷新最新邮件快照，避免死读旧快照漏检新到达的 HTTP 分片
				_ = archiveCli.Noop()
				if selErr := archiveCli.ForceSelectFolder("INBOX"); selErr != nil {
					e.LogWarn("UPLOAD", fmt.Sprintf("刷新收件箱快照失败 (第 %d 次): %v", attempt, selErr))
					continue
				}

				headers, hErr := archiveCli.FetchAllHeadersFast()
				if hErr != nil {
					continue
				}

				type httpInboxMatch struct {
					seq     uint32
					uid     uint32
					partIdx int
				}
				var matches []httpInboxMatch
				for _, h := range headers {
					if !strings.Contains(h.Subject, fileID) {
						continue
					}
					for pIdx := range expectedParts {
						if archivedParts[pIdx] {
							continue
						}
						partTag := fmt.Sprintf("|%d-%d|", pIdx, totalChunks)
						if strings.Contains(h.Subject, partTag) {
							matches = append(matches, httpInboxMatch{
								seq:     h.SeqNum,
								uid:     h.UID,
								partIdx: pIdx,
							})
							break
						}
					}
				}

				if len(matches) > 0 {
					allHaveUID := true
					for _, m := range matches {
						if m.uid == 0 {
							allHaveUID = false
							break
						}
					}
					if allHaveUID {
						for start := 0; start < len(matches); start += imapMoveBatchSize {
							if uploadCtx.Err() != nil || task.Status == "cancelled" {
								break
							}
							end := start + imapMoveBatchSize
							if end > len(matches) {
								end = len(matches)
							}
							batch := matches[start:end]
							uids := make([]uint32, 0, len(batch))
							for _, m := range batch {
								uids = append(uids, m.uid)
							}
							if mErr := archiveCli.MoveMessagesByUIDs(uids, "INBOX", curStorageFolder); mErr == nil {
								for _, m := range batch {
									archivedParts[m.partIdx] = true
								}
								e.tasksLock.Lock()
								task.StageDetail = fmt.Sprintf("正在归档 HTTP 分片 (%d/%d)...", len(archivedParts), len(expectedParts))
								e.tasksLock.Unlock()
								e.LogInfo("UPLOAD", fmt.Sprintf("✔ 已归档 %d 封 HTTP 分片至 [%s] (%d/%d)", len(batch), curStorageFolder, len(archivedParts), len(expectedParts)))
							} else {
								e.LogWarn("UPLOAD", fmt.Sprintf("归档分片至 [%s] 失败 (第 %d 次，已完成 %d/%d): %v", curStorageFolder, attempt, len(archivedParts), len(expectedParts), mErr))
								break
							}
						}
					} else {
						seqsToMove := make([]uint32, 0, len(matches))
						for _, m := range matches {
							seqsToMove = append(seqsToMove, m.seq)
						}
						if mErr := archiveCli.MoveMessages(seqsToMove, "INBOX", curStorageFolder); mErr == nil {
							for _, m := range matches {
								archivedParts[m.partIdx] = true
							}
							e.tasksLock.Lock()
							task.StageDetail = fmt.Sprintf("正在归档 HTTP 分片 (%d/%d)...", len(archivedParts), len(expectedParts))
							e.tasksLock.Unlock()
							e.LogInfo("UPLOAD", fmt.Sprintf("✔ 已归档 %d 封 HTTP 分片至 [%s] (%d/%d)", len(seqsToMove), curStorageFolder, len(archivedParts), len(expectedParts)))
						} else {
							e.LogWarn("UPLOAD", fmt.Sprintf("归档分片至 [%s] 失败 (第 %d 次): %v", curStorageFolder, attempt, mErr))
						}
					}
				}

				if len(archivedParts) >= len(expectedParts) {
					break
				}
			}

			// 复用已连通的归档短连接同步执行第一轮草稿箱清理，避免额外新建连接触发 QQ 邮箱并发限制
			if httpDraftTouched.Load() && uploadCtx.Err() == nil && task.Status != "cancelled" {
				if deleted, dErr := CleanupQMDResidualDraftsWithClient(archiveCli, []string{"[QMD:DATA]|"}, fileID); dErr != nil {
					e.LogWarn("UPLOAD", fmt.Sprintf("收尾复用连接清理草稿箱失败 (%s)，交由后台重试: %v", fileID, dErr))
				} else {
					syncDraftCleaned.Store(true)
					if deleted > 0 {
						e.LogInfo("UPLOAD", fmt.Sprintf("✔ 已同步清理草稿箱中 %d 封残留系统草稿 (%s)", deleted, fileID))
					}
				}
			}
			archiveCli.Close()
		}

		// 若在归档阶段被用户取消，立即清理残留并退出，绝不继续执行 IMAP 补传或误提交为 completed
		if uploadCtx.Err() != nil || e.getTaskStatus(task) == "cancelled" {
			cleanOrphanChunks()
			e.tasksLock.Lock()
			task.Status = "cancelled"
			task.SpeedMBs = 0
			task.ActiveChunks = nil
			task.RetryingChunks = nil
			e.tasksLock.Unlock()
			return nil
		}

		// 强一致性闭环兜底：若有 HTTP 分片未能在收件箱归档到位，绝不吞错假报成功！立即通过 IMAP 专线补传至目标空间
		var missingRecs []httpUploadedRecord
		for pIdx, rec := range expectedParts {
			if !archivedParts[pIdx] {
				missingRecs = append(missingRecs, rec)
			}
		}
		if len(missingRecs) > 0 {
			sort.Slice(missingRecs, func(i, j int) bool { return missingRecs[i].partIdx < missingRecs[j].partIdx })
			var fallbackPartTags []string
			for _, rec := range missingRecs {
				if uploadCtx.Err() != nil || e.getTaskStatus(task) == "cancelled" {
					cleanOrphanChunks()
					e.tasksLock.Lock()
					task.Status = "cancelled"
					task.SpeedMBs = 0
					task.ActiveChunks = nil
					task.RetryingChunks = nil
					e.tasksLock.Unlock()
					return nil
				}
				e.LogWarn("UPLOAD", fmt.Sprintf("⚠️ HTTP 分片 #%d 未能在收件箱及时归档 (%s)，启动 IMAP 专线兜底补传至 [%s]...", rec.partIdx, fileID, curStorageFolder))
				e.tasksLock.Lock()
				task.CompletedChunks = removeIntFromSlice(task.CompletedChunks, rec.partIdx)
				task.RetryingChunks = addUniqueSortedInt(task.RetryingChunks, rec.partIdx)
				task.StageDetail = fmt.Sprintf("HTTP 分片 #%d 归档超时，正通过 IMAP 补传重试...", rec.partIdx)
				e.tasksLock.Unlock()
				if rec.backupPath == "" {
					err := fmt.Errorf("HTTP 分片 #%d 未归档且缺少本地补传缓存，已中止提交以防文件缺片损坏", rec.partIdx)
					failChunk(rec.partIdx, err)
					return err
				}
				encData, rErr := os.ReadFile(rec.backupPath)
				if rErr != nil {
					err := fmt.Errorf("读取 HTTP 分片 #%d 补传缓存失败: %w", rec.partIdx, rErr)
					failChunk(rec.partIdx, err)
					return err
				}
				if appErr := e.imapClient.AppendStreamMessageWithProgress(curStorageFolder, rec.subject, rec.metaBase64, rec.seqName+".7z", encData, nil, nil); appErr != nil {
					err := fmt.Errorf("HTTP 分片 #%d 未归档且 IMAP 兜底补传失败: %w", rec.partIdx, appErr)
					failChunk(rec.partIdx, err)
					return err
				}
				e.tasksLock.Lock()
				task.RetryingChunks = removeIntFromSlice(task.RetryingChunks, rec.partIdx)
				task.CompletedChunks = addUniqueSortedInt(task.CompletedChunks, rec.partIdx)
				e.tasksLock.Unlock()
				fallbackPartTags = append(fallbackPartTags, fmt.Sprintf("|%d-%d|", rec.partIdx, totalChunks))
				e.LogInfo("UPLOAD", fmt.Sprintf("✔ [兜底闭环] 分片 #%d 已由 IMAP 专线补传直达 [%s]", rec.partIdx, curStorageFolder))
			}
			// 异步清理迟到落入收件箱的重复 HTTP 分片，避免污染用户收件箱
			go e.cleanupLateInboxChunksAsync(fileID, fallbackPartTags)
		}
	}

	// 提交主索引邮件前同样严格遵从用户自定义设定的延时，平滑缓冲保护 TCP 链路
	configLock.RLock()
	delay := GlobalConfig.RequestDelayMS
	configLock.RUnlock()
	if delay > 0 {
		time.Sleep(time.Duration(delay) * time.Millisecond)
	}

	task.Stage = StageCommitIdx
	task.StageDetail = "更新云端主索引邮件中..."
	e.logTask(task, "分片完成，更新索引")

	fullHashHex := hex.EncodeToString(fullHasher.Sum(nil))

	node := FileNode{
		ID:              fileID,
		Name:            fileName,
		VirtualPath:     vPath,
		IsDir:           false,
		IsZipFolder:     opts.IsZipFolder,
		DirectCount:     opts.DirectCount,
		Size:            totalSize,
		ModTime:         modTime,
		SHA256:          fullHashHex,
		StorageType:     StorageTypeChunked,
		Chunks:          nil, // 彻底移除 Chunks，主索引极致瘦身
		ChunkSizeBytes:  chunkSize,
		TotalChunks:     totalChunks,
		CipherKeyBase64: base64.StdEncoding.EncodeToString(fileKey), // 保证任何场景下精准自愈解密
		IsMedia:         !opts.IsZipFolder && (encThumb != nil || isMediaExt(fileName)),
	}
	if opts.IsZipFolder && len(opts.PrebuiltZipEntries) > 0 {
		SaveZipEntriesCache(node, opts.PrebuiltZipEntries)
	}

	// 缩略图已加密内嵌至第 1 分片邮件正文 (MIME Part 1)，按需毫秒级按部件拉取，无需独立分卷邮件

	e.indexLock.Lock()
	e.ensureDirRecursiveLocked(vPath)
	e.masterIndex.Files[vPath] = node
	e.masterIndex.Version++
	e.masterIndex.LastUpdated = time.Now()
	e.indexLock.Unlock()

	// 核心优化 5：主索引防抖合并提交 (1.5秒延迟防抖)
	e.SyncMasterIndexDebounced(1500 * time.Millisecond)

	task.Stage = StageCompleted
	task.Status = "completed"
	task.StageDetail = "✔ 上传完毕"
	task.ProgressPct = 100.0
	e.logTask(task, fmt.Sprintf("上传完成: %s", fileName))

	// 恢复干净退出状态
	e.tasksLock.RLock()
	hasRunning := false
	for _, t := range e.tasks {
		if t.Status == "running" && t.TaskID != task.TaskID {
			hasRunning = true
			break
		}
	}
	e.tasksLock.RUnlock()

	if !hasRunning {
		SetCleanExitStatus(true)
	}

	return nil
}

// UploadLargeFile 从本地磁盘物理文件上传 (委托至 UploadStream 管道)
func (e *StorageEngine) UploadLargeFile(task *TransferTask, srcPath, vPath, thumbBase64 string) error {
	file, err := os.Open(srcPath)
	if err != nil {
		task.Status = "failed"
		e.logTask(task, "打开本地文件失败: "+err.Error())
		return err
	}
	defer file.Close()

	stat, err := file.Stat()
	if err != nil {
		task.Status = "failed"
		return err
	}

	actualName := task.FileName
	if actualName == "" {
		actualName = stat.Name()
	}

	return e.UploadStream(task, file, actualName, stat.Size(), vPath, thumbBase64)
}

// StartKeepAlive 核心优化 6：QQ 邮箱实测标准 IMAP 长连接工业级保活引擎
// 1. 240秒 (4分钟) 精确平衡心跳频率 (防腾讯 10~15 分钟会话超时，防高频被风控判定爬虫)
// 2. 空闲互斥锁：正在拉取/传输切片时 100% 绝对静默，仅连接在池中闲置超 2 分钟才发轻量 NOOP
// 3. 探活失败后台静默自愈 (Silent Reconnect)：休眠唤醒或断线后在后台自动握手选区恢复，前台零感知
// 4. 深度空闲 30 分钟自动缩容：仅保留主长连接，释放辅助并发连接，防长期占满腾讯并发配额
func (e *StorageEngine) StartKeepAlive() {
	ticker := time.NewTicker(240 * time.Second) // 规则 1：4 分钟黄金心跳频率
	go func() {
		for range ticker.C {
			// 规则 2：空闲互斥锁。检查是否有正在运行的传输或音视频播放任务
			e.tasksLock.RLock()
			hasActiveTasks := false
			for _, t := range e.tasks {
				if t != nil && (t.Status == "running" || t.Status == "pending") {
					hasActiveTasks = true
					break
				}
			}
			e.tasksLock.RUnlock()

			if hasActiveTasks {
				e.lastActivity = time.Now()
				continue // 正在传输业务数据，业务数据本身就是天然心跳，绝对禁止发送 NOOP 打扰！
			}

			// 规则 4：深度空闲 30 分钟自动缩容 (仅保留主长连接，释放副连接配额)
			if !e.lastActivity.IsZero() && time.Since(e.lastActivity) > 30*time.Minute {
				e.poolMu.Lock()
				if len(e.downloadPool) > 0 {
					e.LogDebug("IMAP", "闲置超 30 分钟，关闭辅助连接池")
					for _, c := range e.downloadPool {
						if c != nil {
							c.Close()
						}
					}
					e.downloadPool = nil
				}
				e.poolMu.Unlock()
			}

			// 保活主链路 (#1)：连接闲置超 2 分钟时，发送超轻量 NOOP（使用线程安全方法读取状态与配置）
			cfgSnap := GetConfigSnapshot()
			if e.imapClient != nil && e.imapClient.IsConnected() {
				if lastAct := e.imapClient.LastActive(); !lastAct.IsZero() && time.Since(lastAct) > 120*time.Second {
					if err := e.imapClient.Noop(); err != nil {
						// 规则 3：探活失败后台静默自愈 (Silent Reconnect)
						e.LogDebug("IMAP", fmt.Sprintf("主连接探活失败，重连中: %v", err))
						_ = e.imapClient.Connect()
						if cfgSnap.StorageFolder != "" {
							_ = e.imapClient.SelectFolderOnly(cfgSnap.StorageFolder)
						}
					}
				}
			}

			// 保活辅助连接池：先在锁内剔除跨账号失效连接并拷贝快照，释放 poolMu 后再做网络探活，杜绝锁内 I/O 阻塞切号与下载池
			e.poolMu.Lock()
			var staleClients []*IMAPClient
			var liveClients []*IMAPClient
			for _, c := range e.downloadPool {
				if c == nil {
					continue
				}
				_, cEmail, cCode := c.GetCredentials()
				if !strings.EqualFold(cEmail, cfgSnap.Email) || cCode != cfgSnap.IMAPAuthCode {
					staleClients = append(staleClients, c)
					continue
				}
				liveClients = append(liveClients, c)
			}
			e.downloadPool = liveClients
			poolSnapshot := append([]*IMAPClient(nil), liveClients...)
			e.poolMu.Unlock()

			for _, sc := range staleClients {
				sc.Close()
			}
			for idx, c := range poolSnapshot {
				if c.IsConnected() {
					if lastAct := c.LastActive(); !lastAct.IsZero() && time.Since(lastAct) > 120*time.Second {
						if err := c.Noop(); err != nil {
							e.LogDebug("IMAP", fmt.Sprintf("辅助连接 #%d 探活失败，重连中: %v", idx+2, err))
							_ = c.Connect()
							if cfgSnap.StorageFolder != "" {
								_ = c.SelectFolderOnly(cfgSnap.StorageFolder)
							}
						}
					}
				}
			}
		}
	}()
}

// SyncMasterIndexDebounced 核心优化 5：主索引防抖与合并提交 (默认 1.5 秒延时防抖，多任务连发合并为单次云端提交，绑定账号代数与目录防串写)
func (e *StorageEngine) SyncMasterIndexDebounced(delay time.Duration) {
	expectedEpoch := e.AccountEpoch()
	expectedFolder := GetConfigSnapshot().StorageFolder

	e.debounceMu.Lock()
	defer e.debounceMu.Unlock()

	if e.indexDebounceTimer != nil {
		e.indexDebounceTimer.Stop()
	}

	if delay <= 0 {
		delay = 1500 * time.Millisecond
	}

	e.indexDebounceTimer = time.AfterFunc(delay, func() {
		if e.AccountEpoch() != expectedEpoch {
			return
		}
		if curFolder := GetConfigSnapshot().StorageFolder; expectedFolder != "" && curFolder != expectedFolder {
			return
		}
		_ = e.SyncMasterIndexToCloud()
	})
}

// FlushMasterIndexSync 立即无延迟强刷主索引落盘 (程序退出、关键运维对账时调用)
func (e *StorageEngine) FlushMasterIndexSync() error {
	e.debounceMu.Lock()
	if e.indexDebounceTimer != nil {
		e.indexDebounceTimer.Stop()
		e.indexDebounceTimer = nil
	}
	e.debounceMu.Unlock()

	return e.SyncMasterIndexToCloud()
}

// CancelDebounceSync 取消当前防抖定时器，并返回是否存在未完成的排队同步
func (e *StorageEngine) CancelDebounceSync() bool {
	e.debounceMu.Lock()
	defer e.debounceMu.Unlock()
	if e.indexDebounceTimer != nil {
		e.indexDebounceTimer.Stop()
		e.indexDebounceTimer = nil
		return true
	}
	return false
}

// SyncSpecifiedIndexToCloud 独立同步指定空间的主索引到云端（支持异空间异步安全刷盘）
func (e *StorageEngine) SyncSpecifiedIndexToCloud(folder string, idx MasterIndex) error {
	epoch := e.AccountEpoch()
	syncIndexMu.Lock()
	defer syncIndexMu.Unlock()

	if e.AccountEpoch() != epoch {
		return fmt.Errorf("账号已切换，中止旧账号异步索引落盘")
	}

	data, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	encData, err := e.EncryptData(data)
	if err != nil {
		return err
	}

	subject := fmt.Sprintf("[QMD:INDEX]|v%06d|%d", idx.Version, time.Now().Unix())
	meta := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`{"ver":%d}`, idx.Version)))
	mimeData := e.BuildMIMEMessage(subject, meta, "master_index.dat", encData)

	cfgSnap := GetConfigSnapshot()
	tempClient := NewIMAPClient(cfgSnap.IMAPServer, cfgSnap.Email, cfgSnap.IMAPAuthCode)
	if err := tempClient.Connect(); err != nil {
		return err
	}
	defer tempClient.Close()

	if e.AccountEpoch() != epoch {
		return fmt.Errorf("账号已切换，取消写入旧账号索引")
	}
	if err := tempClient.AppendDirectMessage(folder, subject, meta, mimeData); err != nil {
		return err
	}

	e.SetCachedFolderIndexForEpoch(epoch, folder, idx)
	return nil
}

// SyncMasterIndexToCloud 同步主索引到云端（互斥防堆叠，严格绑定账号代数与单次快照目录，物理删除所有旧版本确保邮箱内只留 1 封）
func (e *StorageEngine) SyncMasterIndexToCloud() error {
	expectedEpoch := e.AccountEpoch()
	syncIndexMu.Lock()
	defer syncIndexMu.Unlock()

	if e.AccountEpoch() != expectedEpoch {
		return fmt.Errorf("账号已切换，中止旧账号主索引同步")
	}

	curFolderName := GetConfigSnapshot().StorageFolder
	if curFolderName == "" {
		return fmt.Errorf("当前存储空间为空，取消主索引同步")
	}

	e.indexLock.RLock()
	curCopy := cloneMasterIndex(e.masterIndex)
	data, err := json.Marshal(curCopy)
	ver := curCopy.Version
	totalFiles := len(curCopy.Files)
	e.indexLock.RUnlock()
	if err != nil {
		e.LogError("INDEX", fmt.Sprintf("主索引序列化失败: %v", err))
		return err
	}

	encData, err := e.EncryptData(data)
	if err != nil {
		e.LogError("INDEX", fmt.Sprintf("主索引加密失败: %v", err))
		return err
	}

	if e.AccountEpoch() != expectedEpoch {
		return fmt.Errorf("账号已切换，取消写入旧账号主索引")
	}

	subject := fmt.Sprintf("[QMD:INDEX]|v%06d|%d", ver, time.Now().Unix())
	meta := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`{"ver":%d}`, ver)))
	mimeData := e.BuildMIMEMessage(subject, meta, "master_index.dat", encData)

	// 1. 写入云端新主索引（始终使用同一份快照目录 curFolderName）
	if err := e.imapClient.AppendDirectMessage(curFolderName, subject, meta, mimeData); err != nil {
		e.LogError("INDEX", fmt.Sprintf("写入云端主索引失败: %v", err))
		return fmt.Errorf("写入新索引邮件失败: %w", err)
	}
	e.LogDebug("INDEX", fmt.Sprintf("主索引已提交: %s (%d 项)", subject, totalFiles))
	e.SetCachedFolderIndexForEpoch(expectedEpoch, curFolderName, curCopy)

	// 2. 彻底清理所有旧版本历史索引邮件：显式重选同一快照目录并按不可变 UID 物理删除，同时按 (Version DESC, Timestamp DESC, SeqNum DESC) 稳定排序
	time.Sleep(300 * time.Millisecond)
	if e.AccountEpoch() != expectedEpoch {
		return nil
	}
	if err := e.imapClient.EnsureAndSelectFolder(curFolderName); err != nil {
		return nil
	}
	headers, hErr := e.imapClient.FetchAllHeadersFast()
	if hErr == nil {
		type IndexMail struct {
			SeqNum  uint32
			UID     uint32
			Version int64
			Ts      int64
		}
		var indexMails []IndexMail

		for _, h := range headers {
			if strings.HasPrefix(h.Subject, "[QMD:INDEX]|") {
				parts := strings.Split(h.Subject, "|")
				var mailVer int64 = 0
				var mailTs int64 = 0
				if len(parts) >= 2 && strings.HasPrefix(parts[1], "v") {
					if v, err := strconv.ParseInt(parts[1][1:], 10, 64); err == nil {
						mailVer = v
					}
				}
				if len(parts) >= 3 {
					mailTs, _ = strconv.ParseInt(parts[2], 10, 64)
				}
				indexMails = append(indexMails, IndexMail{SeqNum: h.SeqNum, UID: h.UID, Version: mailVer, Ts: mailTs})
			}
		}

		if len(indexMails) > 1 {
			sort.Slice(indexMails, func(i, j int) bool {
				if indexMails[i].Version != indexMails[j].Version {
					return indexMails[i].Version > indexMails[j].Version
				}
				if indexMails[i].Ts != indexMails[j].Ts {
					return indexMails[i].Ts > indexMails[j].Ts
				}
				return indexMails[i].SeqNum > indexMails[j].SeqNum
			})
			var toDeleteUIDs []uint32
			var toDeleteSeqs []uint32
			for i := 1; i < len(indexMails); i++ {
				if indexMails[i].UID > 0 {
					toDeleteUIDs = append(toDeleteUIDs, indexMails[i].UID)
				} else {
					toDeleteSeqs = append(toDeleteSeqs, indexMails[i].SeqNum)
				}
			}
			if len(toDeleteUIDs) > 0 {
				e.LogDebug("INDEX", fmt.Sprintf("清理 %d 封旧索引 (UID)", len(toDeleteUIDs)))
				_ = e.imapClient.DeleteAndExpungeByUIDs(curFolderName, toDeleteUIDs)
			} else if len(toDeleteSeqs) > 0 {
				e.LogDebug("INDEX", fmt.Sprintf("清理 %d 封旧索引", len(toDeleteSeqs)))
				_ = e.imapClient.DeleteAndExpunge(toDeleteSeqs)
			}
		}
	}

	return nil
}

// UpdateRemoteFolderIndex 统一事务更新任意隔离空间的云端主索引：
// 串行化互斥 + 账号代数防串号 + 严格检查拉取/解密/反序列化错误（绝不静默清空）-> 执行 mutator -> 写入新版本 -> 清理旧索引 -> 同步刷新缓存与当前活动空间内存
func (e *StorageEngine) UpdateRemoteFolderIndex(targetFolder string, mutator func(targetIdx *MasterIndex) error) (MasterIndex, error) {
	if e == nil || e.imapClient == nil {
		return MasterIndex{}, fmt.Errorf("IMAP 客户端未初始化")
	}
	expectedEpoch := e.AccountEpoch()
	syncIndexMu.Lock()
	defer syncIndexMu.Unlock()

	if e.AccountEpoch() != expectedEpoch {
		return MasterIndex{}, fmt.Errorf("账号已切换，中止远端空间索引写入")
	}

	targetClient := e.imapClient.NewIsolatedClient()
	if targetClient == nil {
		return MasterIndex{}, fmt.Errorf("无法创建目标空间独立 IMAP 连接")
	}
	if err := targetClient.Connect(); err != nil {
		return MasterIndex{}, fmt.Errorf("接入目标隔离空间 [%s] 失败: %w", ToDisplayFolder(targetFolder), err)
	}
	defer targetClient.Close()

	if err := targetClient.EnsureAndSelectFolder(targetFolder); err != nil {
		return MasterIndex{}, fmt.Errorf("选区目标隔离空间 [%s] 失败: %w", ToDisplayFolder(targetFolder), err)
	}

	tHeaders, hErr := targetClient.FetchAllHeadersFast()
	if hErr != nil {
		return MasterIndex{}, fmt.Errorf("拉取目标空间 [%s] 邮件列表失败，中止索引写入以防数据清空: %w", ToDisplayFolder(targetFolder), hErr)
	}

	type remoteIdxMail struct {
		SeqNum  uint32
		UID     uint32
		Version int64
		Ts      int64
	}
	var idxMails []remoteIdxMail
	for _, th := range tHeaders {
		if strings.HasPrefix(th.Subject, "[QMD:INDEX]|") {
			parts := strings.Split(th.Subject, "|")
			var v int64
			var ts int64
			if len(parts) >= 2 && strings.HasPrefix(parts[1], "v") {
				v, _ = strconv.ParseInt(parts[1][1:], 10, 64)
			}
			if len(parts) >= 3 {
				ts, _ = strconv.ParseInt(parts[2], 10, 64)
			}
			idxMails = append(idxMails, remoteIdxMail{SeqNum: th.SeqNum, UID: th.UID, Version: v, Ts: ts})
		}
	}

	sort.Slice(idxMails, func(i, j int) bool {
		if idxMails[i].Version != idxMails[j].Version {
			return idxMails[i].Version > idxMails[j].Version
		}
		if idxMails[i].Ts != idxMails[j].Ts {
			return idxMails[i].Ts > idxMails[j].Ts
		}
		return idxMails[i].SeqNum > idxMails[j].SeqNum
	})

	var targetIdx MasterIndex
	var bestVer int64
	if len(idxMails) > 0 {
		best := idxMails[0]
		bestVer = best.Version
		raw, rErr := targetClient.FetchRawMessageBody(best.SeqNum)
		if rErr != nil {
			return MasterIndex{}, fmt.Errorf("读取目标空间旧主索引 (v%d) 失败，中止写入以防数据丢失: %w", best.Version, rErr)
		}
		enc := extractAttachmentFromMIME(raw)
		if len(enc) == 0 {
			return MasterIndex{}, fmt.Errorf("解析目标空间旧主索引 (v%d) 密文为空，中止写入", best.Version)
		}
		if e.AccountEpoch() != expectedEpoch {
			return MasterIndex{}, fmt.Errorf("账号已切换，中止远端空间索引解密")
		}
		plain, dErr := e.DecryptData(enc)
		if dErr != nil {
			return MasterIndex{}, fmt.Errorf("解密目标空间旧主索引 (v%d) 失败，中止写入: %w", best.Version, dErr)
		}
		if uErr := json.Unmarshal(plain, &targetIdx); uErr != nil {
			return MasterIndex{}, fmt.Errorf("反序列化目标空间旧主索引 (v%d) 失败，中止写入: %w", best.Version, uErr)
		}
	}
	if targetIdx.Files == nil {
		targetIdx.Files = make(map[string]FileNode)
	}
	if targetIdx.ThumbVolumes == nil {
		targetIdx.ThumbVolumes = make(map[string]ThumbVolumeInfo)
	}

	if err := mutator(&targetIdx); err != nil {
		return MasterIndex{}, err
	}

	targetIdx.Version = bestVer + 1
	targetIdx.LastUpdated = time.Now()

	data, mErr := json.Marshal(targetIdx)
	if mErr != nil {
		return MasterIndex{}, fmt.Errorf("序列化目标空间新主索引失败: %w", mErr)
	}
	if e.AccountEpoch() != expectedEpoch {
		return MasterIndex{}, fmt.Errorf("账号已切换，取消加密写入旧账号远端索引")
	}
	encData, eErr := e.EncryptData(data)
	if eErr != nil {
		return MasterIndex{}, fmt.Errorf("加密目标空间新主索引失败: %w", eErr)
	}

	subj := fmt.Sprintf("[QMD:INDEX]|v%06d|%d", targetIdx.Version, time.Now().Unix())
	meta := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`{"ver":%d}`, targetIdx.Version)))
	mimeMsg := e.BuildMIMEMessage(subj, meta, "master_index.dat", encData)
	if e.AccountEpoch() != expectedEpoch {
		return MasterIndex{}, fmt.Errorf("账号已切换，取消提交旧账号远端索引")
	}
	if err := targetClient.AppendDirectMessage(targetFolder, subj, meta, mimeMsg); err != nil {
		return MasterIndex{}, fmt.Errorf("写入目标空间 [%s] 新主索引失败: %w", ToDisplayFolder(targetFolder), err)
	}

	// 新版本落盘后再安全清理历史旧索引邮件（按 UID）
	var oldUIDs []uint32
	for _, old := range idxMails {
		if old.UID > 0 {
			oldUIDs = append(oldUIDs, old.UID)
		}
	}
	if len(oldUIDs) > 0 {
		_ = targetClient.DeleteAndExpungeByUIDs(targetFolder, oldUIDs)
	}

	clonedIdx := cloneMasterIndex(targetIdx)
	e.SetCachedFolderIndexForEpoch(expectedEpoch, targetFolder, clonedIdx)
	// 若目标空间恰好等于当前活动空间，同步更新内存 masterIndex 防止下次本地写回旧快照覆盖
	if e.AccountEpoch() == expectedEpoch && ToCanonicalFolder(targetFolder) == GetConfigSnapshot().StorageFolder {
		e.indexLock.Lock()
		if e.AccountEpoch() == expectedEpoch {
			e.masterIndex = cloneMasterIndex(clonedIdx)
		}
		e.indexLock.Unlock()
	}
	return targetIdx, nil
}

// MoveItems 零流量批量移动文件和文件夹（严格冲突拦截、禁止遍历中原地改 map、仅在真实移动时递增版本号）
func (e *StorageEngine) MoveItems(paths []string, targetDir string) error {
	e.indexLock.Lock()

	targetDir = strings.TrimSpace(targetDir)
	if targetDir == "" {
		targetDir = "/"
	}
	if targetDir != "/" && strings.HasSuffix(targetDir, "/") {
		targetDir = strings.TrimSuffix(targetDir, "/")
	}

	e.LogDebug("INDEX", fmt.Sprintf("准备移动 %d 项 -> [%s]", len(paths), targetDir))

	type moveOp struct {
		oldPath string
		newPath string
		node    FileNode
	}

	// 1. 预检与完整收集所有待移动条目（含目录全部子项），绝不在 range map 时插入/删除，且先校验冲突保证原子性
	vacated := make(map[string]bool)
	plannedDest := make(map[string]bool)
	var ops []moveOp
	seenSrc := make(map[string]bool)

	for _, rawSrc := range paths {
		srcPath := strings.TrimSpace(rawSrc)
		if srcPath == "" || srcPath == "/" || seenSrc[srcPath] {
			continue
		}
		seenSrc[srcPath] = true

		node, exists := e.masterIndex.Files[srcPath]
		if !exists {
			e.LogWarn("INDEX", fmt.Sprintf("移动跳过，源不存在: %s", srcPath))
			continue
		}

		// 防死锁循环移动：不能移动到自身或自身的深层子目录下
		if node.IsDir {
			if targetDir == srcPath || strings.HasPrefix(targetDir, srcPath+"/") {
				e.LogWarn("INDEX", fmt.Sprintf("移动跳过，不能移入自身或子目录: %s", srcPath))
				continue
			}
		}

		var newBase string
		if targetDir == "/" {
			newBase = "/" + node.Name
		} else {
			newBase = targetDir + "/" + node.Name
		}
		// 跳过原地移动（源路径与目标路径一致）
		if newBase == srcPath {
			continue
		}

		vacated[srcPath] = true
		ops = append(ops, moveOp{oldPath: srcPath, newPath: newBase, node: node})

		if node.IsDir {
			prefix := srcPath + "/"
			for p, child := range e.masterIndex.Files {
				if strings.HasPrefix(p, prefix) {
					subRel := p[len(prefix):]
					newSubPath := newBase + "/" + subRel
					vacated[p] = true
					ops = append(ops, moveOp{oldPath: p, newPath: newSubPath, node: child})
				}
			}
		}
	}

	// 2. 冲突检查（方案 A：发现目标已存在同名项直接中止，绝不静默覆盖造成分片孤儿或子项丢失）
	for _, op := range ops {
		if plannedDest[op.newPath] {
			e.indexLock.Unlock()
			return fmt.Errorf("目标位置存在批量同名冲突: %s", op.newPath)
		}
		if _, exists := e.masterIndex.Files[op.newPath]; exists && !vacated[op.newPath] {
			e.indexLock.Unlock()
			return fmt.Errorf("目标位置已存在同名项目: %s", op.newPath)
		}
		plannedDest[op.newPath] = true
	}

	// 3. 原子应用到内存主索引
	movedCount := len(ops)
	if movedCount > 0 {
		for _, op := range ops {
			delete(e.masterIndex.Files, op.oldPath)
		}
		for _, op := range ops {
			e.ensureDirRecursiveLocked(op.newPath)
			movedNode := op.node
			movedNode.VirtualPath = op.newPath
			e.masterIndex.Files[op.newPath] = movedNode
			e.LogDebug("INDEX", fmt.Sprintf("移动: %s -> %s", op.oldPath, op.newPath))
		}
		e.masterIndex.Version++
		e.masterIndex.LastUpdated = time.Now()
	}

	// 关键修复：必须在调用 SyncMasterIndexToCloud 之前释放 indexLock，彻底消灭死锁！
	e.indexLock.Unlock()

	if movedCount > 0 {
		if err := e.SyncMasterIndexToCloud(); err != nil {
			e.LogError("INDEX", fmt.Sprintf("移动后同步索引失败: %v", err))
			return err
		}
		e.LogInfo("INDEX", fmt.Sprintf("已移动 %d 项 -> [%s]", movedCount, targetDir))
	} else {
		e.LogWarn("INDEX", "未移动任何项目")
	}

	return nil
}

// resolveCopyNameConflict 针对复制冲突计算 "- 副本" 名称
func (e *StorageEngine) resolveCopyNameConflict(targetDir, originalName string, isDir bool) string {
	var nameWithoutExt, ext string
	if isDir {
		nameWithoutExt = originalName
		ext = ""
	} else {
		ext = filepath.Ext(originalName)
		nameWithoutExt = strings.TrimSuffix(originalName, ext)
	}

	candidate := fmt.Sprintf("%s - 副本%s", nameWithoutExt, ext)
	p := targetDir + "/" + candidate
	if targetDir == "/" {
		p = "/" + candidate
	}
	if _, exists := e.masterIndex.Files[p]; !exists {
		return candidate
	}

	for i := 2; i <= 999; i++ {
		candidate = fmt.Sprintf("%s - 副本 (%d)%s", nameWithoutExt, i, ext)
		p = targetDir + "/" + candidate
		if targetDir == "/" {
			p = "/" + candidate
		}
		if _, exists := e.masterIndex.Files[p]; !exists {
			return candidate
		}
	}
	return fmt.Sprintf("%s - 副本_%d%s", nameWithoutExt, time.Now().Unix(), ext)
}

// CopyItems 本空间内通过 IMAP 协议原子克隆分片邮件并安全录入主索引 (保证下载、缩略图与对账 100% 完好)
func (e *StorageEngine) CopyItems(paths []string, targetDir string) error {
	targetDir = strings.TrimSpace(targetDir)
	if targetDir == "" {
		targetDir = "/"
	}
	if targetDir != "/" && strings.HasSuffix(targetDir, "/") {
		targetDir = strings.TrimSuffix(targetDir, "/")
	}

	configLock.RLock()
	currentFolder := GlobalConfig.StorageFolder
	configLock.RUnlock()

	// 1. 收集待复制的所有节点
	e.indexLock.RLock()
	type CopyTaskItem struct {
		SourcePath string
		DestPath   string
		DestName   string
		Node       FileNode
	}
	var itemsToCopy []CopyTaskItem
	var allFileIDs []string

	for _, srcPath := range paths {
		srcPath = strings.TrimSpace(srcPath)
		if srcPath == "" || srcPath == "/" {
			continue
		}
		rootNode, exists := e.masterIndex.Files[srcPath]
		if !exists {
			continue
		}
		// 防自身嵌套
		if rootNode.IsDir {
			if targetDir == srcPath || strings.HasPrefix(targetDir, srcPath+"/") {
				continue
			}
		}

		destName := rootNode.Name
		var newBase string
		if targetDir == "/" {
			newBase = "/" + destName
		} else {
			newBase = targetDir + "/" + destName
		}
		if _, clash := e.masterIndex.Files[newBase]; clash {
			destName = e.resolveCopyNameConflict(targetDir, rootNode.Name, rootNode.IsDir)
			if targetDir == "/" {
				newBase = "/" + destName
			} else {
				newBase = targetDir + "/" + destName
			}
		}

		itemsToCopy = append(itemsToCopy, CopyTaskItem{
			SourcePath: srcPath,
			DestPath:   newBase,
			DestName:   destName,
			Node:       rootNode,
		})
		if !rootNode.IsDir && rootNode.ID != "" {
			allFileIDs = append(allFileIDs, rootNode.ID)
		}

		if rootNode.IsDir {
			prefix := srcPath + "/"
			for p, child := range e.masterIndex.Files {
				if strings.HasPrefix(p, prefix) {
					subRel := p[len(prefix):]
					newSubPath := newBase + "/" + subRel
					itemsToCopy = append(itemsToCopy, CopyTaskItem{
						SourcePath: p,
						DestPath:   newSubPath,
						DestName:   child.Name,
						Node:       child,
					})
					if !child.IsDir && child.ID != "" {
						allFileIDs = append(allFileIDs, child.ID)
					}
				}
			}
		}
	}
	e.indexLock.RUnlock()

	if len(itemsToCopy) == 0 {
		return nil
	}

	e.LogDebug("INDEX", fmt.Sprintf("空间 [%s] 复制 %d 项 -> [%s]", ToDisplayFolder(currentFolder), len(itemsToCopy), targetDir))

	// 同隔离空间内直接使用元数据写时复制（DeleteMultipleItems 已具备完整引用计数保护）：
	// 避免克隆出相同 fileID 的重复分片邮件导致永久配额泄漏与对账异常
	_ = allFileIDs

	// 3. 录入主索引，严格保留原始 ID、密钥与切片结构，保证下载、预览、缩略图与对账 100% 完好！
	e.indexLock.Lock()
	for _, item := range itemsToCopy {
		copied := item.Node
		copied.Name = item.DestName
		copied.VirtualPath = item.DestPath
		copied.ModTime = time.Now()
		e.masterIndex.Files[item.DestPath] = copied

		// 补齐中间父目录节点
		parts := strings.Split(strings.Trim(item.DestPath, "/"), "/")
		curDir := ""
		for i := 0; i < len(parts)-1; i++ {
			curDir += "/" + parts[i]
			if _, ok := e.masterIndex.Files[curDir]; !ok {
				e.masterIndex.Files[curDir] = FileNode{
					ID:          fmt.Sprintf("dir_%d_%d", time.Now().UnixNano(), i),
					Name:        parts[i],
					VirtualPath: curDir,
					IsDir:       true,
					ModTime:     time.Now(),
				}
			}
		}
	}

	e.masterIndex.Version++
	e.masterIndex.LastUpdated = time.Now()
	e.indexLock.Unlock()

	if err := e.SyncMasterIndexToCloud(); err != nil {
		return fmt.Errorf("复制后同步主索引失败: %w", err)
	}
	e.LogInfo("INDEX", fmt.Sprintf("已在 [%s] 复制 %d 项 -> [%s]", ToDisplayFolder(currentFolder), len(itemsToCopy), targetDir))
	return nil
}

// RenameFileNode 重命名文件或文件夹（零流量毫秒级修改主索引）
func (e *StorageEngine) RenameFileNode(oldPath, newPath string) error {
	e.indexLock.Lock()
	node, exists := e.masterIndex.Files[oldPath]
	if !exists {
		e.indexLock.Unlock()
		e.LogError("INDEX", fmt.Sprintf("重命名失败，源不存在: %s", oldPath))
		return fmt.Errorf("文件或目录未找到")
	}
	if oldPath == newPath {
		e.indexLock.Unlock()
		return nil
	}
	if node.IsDir && strings.HasPrefix(newPath, oldPath+"/") {
		e.indexLock.Unlock()
		return fmt.Errorf("不能将文件夹重命名到其自身子目录下")
	}
	if _, clash := e.masterIndex.Files[newPath]; clash {
		e.indexLock.Unlock()
		return fmt.Errorf("目标路径已存在同名文件或目录: %s", newPath)
	}

	delete(e.masterIndex.Files, oldPath)
	node.VirtualPath = newPath
	node.Name = path.Base(newPath)
	e.masterIndex.Files[newPath] = node

	// 若为文件夹，先收集再迁移，禁止在 range map 期间同时写入相同 map
	if node.IsDir {
		type childMove struct {
			oldP string
			newP string
			node FileNode
		}
		var moves []childMove
		for p, child := range e.masterIndex.Files {
			if strings.HasPrefix(p, oldPath+"/") {
				moves = append(moves, childMove{
					oldP: p,
					newP: newPath + p[len(oldPath):],
					node: child,
				})
			}
		}
		for _, m := range moves {
			delete(e.masterIndex.Files, m.oldP)
			m.node.VirtualPath = m.newP
			e.masterIndex.Files[m.newP] = m.node
		}
	}

	e.masterIndex.Version++
	e.masterIndex.LastUpdated = time.Now()
	e.indexLock.Unlock()

	e.LogDebug("INDEX", fmt.Sprintf("重命名: %s -> %s", oldPath, newPath))
	return e.SyncMasterIndexToCloud()
}

// DeleteFileFromStorage 删除单个文件或文件夹
func (e *StorageEngine) DeleteFileFromStorage(vPath string) error {
	return e.DeleteMultipleItems([]string{vPath})
}

// DeleteMultipleItems 批量深度递归级联删除文件与文件夹（包含多层嵌套文件夹里面的所有东西）
func (e *StorageEngine) DeleteMultipleItems(paths []string) error {
	e.indexLock.RLock()
	expandedTargets := make(map[string]FileNode)
	for _, targetPath := range paths {
		targetPath = strings.TrimSpace(targetPath)
		if targetPath == "" {
			continue
		}
		if node, exists := e.masterIndex.Files[targetPath]; exists {
			expandedTargets[targetPath] = node
			if node.IsDir {
				prefix := targetPath + "/"
				for p, sub := range e.masterIndex.Files {
					if strings.HasPrefix(p, prefix) {
						expandedTargets[p] = sub
					}
				}
			}
		}
	}
	e.indexLock.RUnlock()

	if len(expandedTargets) == 0 {
		return nil
	}

	e.LogDebug("INDEX", fmt.Sprintf("准备删除 %d 项: %v", len(expandedTargets), paths))

	// 1. 收集待删除文件的所有唯一 FID, ShareID, Chunk SHA256 与 Seq (具备引用保护与多维关联匹配)
	targetFids := make(map[string]bool)
	targetShareIDs := make(map[string]bool)
	targetChunkHashes := make(map[string]bool)
	targetSeqs := make(map[string]bool)

	e.indexLock.RLock()
	remainingShareIDs := make(map[string]bool)
	for p, other := range e.masterIndex.Files {
		if _, inDel := expandedTargets[p]; inDel || other.IsDir {
			continue
		}
		if other.ShareID != "" {
			remainingShareIDs[other.ShareID] = true
		}
	}
	for _, node := range expandedTargets {
		if !node.IsDir {
			stillReferenced := false
			for p, other := range e.masterIndex.Files {
				if _, inDel := expandedTargets[p]; inDel {
					continue
				}
				if !other.IsDir && (other.ID == node.ID || (other.SHA256 != "" && other.SHA256 == node.SHA256)) {
					stillReferenced = true
					break
				}
			}
			if !stillReferenced {
				if node.ID != "" {
					targetFids[node.ID] = true
				}
				if node.ShareID != "" {
					if len(node.SHA256) >= 12 {
						targetShareIDs[node.ShareID+"|"+node.SHA256[:12]] = true
					} else if !remainingShareIDs[node.ShareID] {
						// 仅当同批次分享再无其他剩余文件时，才允许按裸 ShareID 兜底清理
						targetShareIDs[node.ShareID] = true
					}
				}
				if node.SHA256 != "" {
					if len(node.SHA256) >= 12 {
						targetChunkHashes[node.SHA256[:12]] = true
					}
					targetChunkHashes[node.SHA256] = true
				}
				for _, c := range node.Chunks {
					if c.SHA256 != "" && c.SHA256 == node.SHA256 {
						if len(c.SHA256) >= 12 {
							targetChunkHashes[c.SHA256[:12]] = true
						}
						targetChunkHashes[c.SHA256] = true
					}
					if c.Seq != "" {
						targetSeqs[c.Seq] = true
					}
				}
			}
			e.thumbLock.Lock()
			delete(e.thumbCache, node.ID)
			e.thumbLock.Unlock()
			if node.IsZipFolder {
				nCopy := node
				RemoveZipFolderCache(&nCopy)
			}
		}
	}
	e.indexLock.RUnlock()

	// 2. 显式选定当前存储空间并拉取报头，按精确管道定界符匹配并收集不可变 UID（拉取失败绝不静默丢弃索引）
	curFolder := GetConfigSnapshot().StorageFolder
	var toDeleteUIDs []uint32
	var toDeleteSeqs []uint32
	if len(targetFids) > 0 || len(targetShareIDs) > 0 || len(targetChunkHashes) > 0 || len(targetSeqs) > 0 {
		if curFolder != "" {
			if err := e.imapClient.EnsureAndSelectFolder(curFolder); err != nil {
				return fmt.Errorf("删除前选定存储空间失败: %w", err)
			}
		}
		e.LogDebug("INDEX", "匹配待清理分片邮件")
		headers, hErr := e.imapClient.FetchAllHeadersFast()
		if hErr != nil {
			return fmt.Errorf("删除前扫描云端分片失败，已中止以防分片泄漏: %w", hErr)
		}
		hasExactPipeToken := func(tokens []string, want string) bool {
			for _, tk := range tokens {
				if tk == want {
					return true
				}
			}
			return false
		}
		for _, h := range headers {
			if !strings.HasPrefix(h.Subject, "[QMD:DATA]|") && !strings.HasPrefix(h.Subject, "[QMD:SHARE:DATA]|") {
				continue
			}
			subjTokens := strings.Split(h.Subject, "|")
			matched := false
			for fid := range targetFids {
				if hasExactPipeToken(subjTokens, fid) {
					matched = true
					break
				}
			}
			if !matched && h.XDriveMeta != "" {
				if metaBytes, dErr := base64.StdEncoding.DecodeString(h.XDriveMeta); dErr == nil {
					var m map[string]interface{}
					if json.Unmarshal(metaBytes, &m) == nil {
						if f, ok := m["fid"].(string); ok && targetFids[f] {
							matched = true
						}
						if !matched {
							if s, ok := m["seq"].(string); ok && targetSeqs[s] {
								matched = true
							}
						}
					}
				}
			}
			if !matched {
				for sidKey := range targetShareIDs {
					if parts := strings.SplitN(sidKey, "|", 2); len(parts) == 2 {
						if hasExactPipeToken(subjTokens, parts[0]) && hasExactPipeToken(subjTokens, parts[1]) {
							matched = true
							break
						}
					} else if hasExactPipeToken(subjTokens, sidKey) {
						matched = true
						break
					}
				}
				if !matched {
					for hsh := range targetChunkHashes {
						if hasExactPipeToken(subjTokens, hsh) {
							matched = true
							break
						}
					}
				}
				if !matched {
					for seq := range targetSeqs {
						if hasExactPipeToken(subjTokens, seq) {
							matched = true
							break
						}
					}
				}
			}
			if matched {
				if h.UID > 0 {
					toDeleteUIDs = append(toDeleteUIDs, h.UID)
				} else {
					toDeleteSeqs = append(toDeleteSeqs, h.SeqNum)
				}
			}
		}
	}

	// 物理清除大文件切片邮件（优先按不可变 UID 删除，杜绝 SeqNum 漂移误删其他邮件）
	if len(toDeleteUIDs) > 0 {
		e.LogDebug("INDEX", fmt.Sprintf("按 UID 清理 %d 封分片邮件", len(toDeleteUIDs)))
		if err := e.imapClient.DeleteAndExpungeByUIDs(curFolder, toDeleteUIDs); err != nil {
			e.LogError("INDEX", fmt.Sprintf("按 UID 清理分片邮件失败: %v", err))
		} else {
			e.LogDebug("INDEX", fmt.Sprintf("已按 UID 清理 %d 封分片邮件", len(toDeleteUIDs)))
		}
	}
	if len(toDeleteSeqs) > 0 {
		e.LogDebug("INDEX", fmt.Sprintf("清理 %d 封分片邮件", len(toDeleteSeqs)))
		if err := e.imapClient.DeleteAndExpunge(toDeleteSeqs); err != nil {
			e.LogError("INDEX", fmt.Sprintf("清理分片邮件失败: %v", err))
		} else {
			e.LogDebug("INDEX", fmt.Sprintf("已清理 %d 封分片邮件", len(toDeleteSeqs)))
		}
	}
	if len(toDeleteUIDs) == 0 && len(toDeleteSeqs) == 0 {
		e.LogDebug("INDEX", "无关联分片需清理")
	}

	// 从主索引中彻底销毁所有被删除的文件和子文件夹节点
	e.indexLock.Lock()
	for p := range expandedTargets {
		delete(e.masterIndex.Files, p)
	}
	e.masterIndex.Version++
	e.masterIndex.LastUpdated = time.Now()
	e.indexLock.Unlock()

	// 同步新主索引至云端
	if err := e.SyncMasterIndexToCloud(); err != nil {
		e.LogError("INDEX", fmt.Sprintf("删除后同步索引失败: %v", err))
		return err
	}

	e.LogInfo("INDEX", fmt.Sprintf("已删除 %d 项 (索引 v%d)", len(expandedTargets), e.masterIndex.Version))
	return nil
}

// DownloadFileStream 文件流式下载（按 node.ID 定位切片，双重兜底定位，解决 0 字节 Bug）
// DownloadStream 后端原生流式下载任务（磁盘秒级预分配 + 多线程并发拉取 + 偏移量无序写入 WriteAt）

// GetDownloadClients 获取或维护多线程高速下载常驻连接池 (包含主连接 e.imapClient 与常驻副连接)
func (e *StorageEngine) GetDownloadClients(targetConcurrency int) []*IMAPClient {
	e.poolMu.Lock()
	defer e.poolMu.Unlock()

	if targetConcurrency <= 0 {
		return nil
	}
	if targetConcurrency > 8 {
		targetConcurrency = 8
	}

	// 1. 确保主连接首先纳入（主连接已登录并选中文件夹，零握手开销）
	clients := []*IMAPClient{e.imapClient}
	e.LogDebug("IMAP", "连接池链路 #1 已就绪")
	if targetConcurrency == 1 {
		e.LogDebug("IMAP", "IMAP 下载池就绪: 1 条链路 (仅主连接)")
		return clients
	}

	// 2. 检查现有辅助长连接池：严格核验账号血统，断开并剔除任何非当前账号的异族连接
	var validPool []*IMAPClient
	for _, c := range e.downloadPool {
		if c != nil {
			if !strings.EqualFold(c.email, GlobalConfig.Email) || c.authCode != GlobalConfig.IMAPAuthCode {
				c.Close()
			} else {
				validPool = append(validPool, c)
			}
		}
	}
	e.downloadPool = validPool

	// 复用当前账号已就绪长连接，纯只读选定目标目录（绝不发送 CREATE）
	for idx, c := range e.downloadPool {
		linkID := idx + 2
		if c != nil && len(clients) < targetConcurrency {
			if !c.connected || c.conn == nil {
				e.LogDebug("IMAP", fmt.Sprintf("重连辅助链路 #%d", linkID))
				if cErr := c.Connect(); cErr == nil {
					_ = c.SelectFolderOnly(GlobalConfig.StorageFolder)
					clients = append(clients, c)
					e.LogDebug("IMAP", fmt.Sprintf("辅助链路 #%d 已恢复 (%s)", linkID, GlobalConfig.StorageFolder))
				} else {
					e.LogWarn("IMAP", fmt.Sprintf("辅助链路 #%d 重连失败: %v", linkID, cErr))
				}
			} else {
				_ = c.SelectFolderOnly(GlobalConfig.StorageFolder)
				clients = append(clients, c)
				e.LogDebug("IMAP", fmt.Sprintf("辅助链路 #%d 已就绪 (%s)", linkID, GlobalConfig.StorageFolder))
			}
		}
	}

	// 3. 若连接数未达标，为当前账号平滑增补全新长连接
	for len(clients) < targetConcurrency {
		linkID := len(clients) + 1
		time.Sleep(300 * time.Millisecond)
		e.LogDebug("IMAP", fmt.Sprintf("建立辅助链路 #%d (目标并发 %d)", linkID, targetConcurrency))
		cli := NewIMAPClient(GlobalConfig.IMAPServer, GlobalConfig.Email, GlobalConfig.IMAPAuthCode)
		cli.Logger = e.LogWithLevel
		if cErr := cli.Connect(); cErr == nil {
			_ = cli.SelectFolderOnly(GlobalConfig.StorageFolder)
			e.downloadPool = append(e.downloadPool, cli)
			clients = append(clients, cli)
			e.LogDebug("IMAP", fmt.Sprintf("下载链路 #%d 已建立", len(clients)))
		} else {
			e.LogWarn("IMAP", fmt.Sprintf("辅助链路 #%d 建立失败(%v)，使用 %d 条链路", linkID, cErr, len(clients)))
			break
		}
	}

	e.LogDebug("IMAP", fmt.Sprintf("IMAP 下载池就绪: %d 条链路 (主 + %d 副)", len(clients), len(clients)-1))
	return clients
}

// CloseDownloadPool 关闭并清理辅助连接池
func (e *StorageEngine) CloseDownloadPool() {
	e.poolMu.Lock()
	defer e.poolMu.Unlock()
	for _, c := range e.downloadPool {
		if c != nil {
			c.Close()
		}
	}
	e.downloadPool = nil
}

// ResolveChunkLayoutForNode 从云端邮件头精准定位目标文件的全部切片序号，并反推该文件上传时真实的分片总数与单片原始字节数
// 彻底免疫用户后续修改 GlobalConfig.ChunkSizeBytes 或跨分片大小分享导致的错位损坏与漏片
func (e *StorageEngine) ResolveChunkLayoutForNode(node *FileNode, headers []MailHeaderSummary) (seqs []uint32, rawChunkSize int64, totalParts int, missingParts []int) {
	targetID := node.ID
	if strings.HasPrefix(targetID, "copy_") {
		if idx := strings.LastIndex(targetID, "_"); idx != -1 {
			targetID = targetID[idx+1:]
		}
	}
	hash12 := ""
	if len(node.SHA256) >= 12 {
		hash12 = node.SHA256[:12]
	}

	partSeqMap := make(map[int]uint32)
	observedTotal := 0
	observedPart1RawSize := int64(0)

	for _, h := range headers {
		if strings.HasPrefix(h.Subject, "[QMD:DATA]|") || strings.HasPrefix(h.Subject, "[QMD:SHARE:DATA]|") {
			isTargetFile := false
			if hash12 != "" && strings.Contains(h.Subject, hash12) {
				isTargetFile = true
			} else if targetID != "" && strings.Contains(h.Subject, "|"+targetID+"|") {
				isTargetFile = true
			} else if node.ShareID != "" && strings.Contains(h.Subject, "|"+node.ShareID+"|") && (hash12 == "" || strings.Contains(h.Subject, hash12)) {
				isTargetFile = true
			} else if targetID != "" && h.XDriveMeta != "" {
				if metaBytes, err := base64.StdEncoding.DecodeString(h.XDriveMeta); err == nil {
					if strings.Contains(string(metaBytes), fmt.Sprintf(`"fid":"%s"`, targetID)) {
						isTargetFile = true
					}
				}
			}

			if isTargetFile {
				matchedPartIdx := 0
				parts := strings.Split(h.Subject, "|")
				for _, p := range parts {
					if strings.Contains(p, "-") {
						var pIdx, tot int
						if n, _ := fmt.Sscanf(p, "%d-%d", &pIdx, &tot); n == 2 && pIdx >= 1 && tot >= pIdx && fmt.Sprintf("%d-%d", pIdx, tot) == p {
							matchedPartIdx = pIdx
							if tot > observedTotal {
								observedTotal = tot
							}
							if _, exists := partSeqMap[pIdx]; !exists {
								partSeqMap[pIdx] = h.SeqNum
							}
						}
					}
				}
				if h.XDriveMeta != "" {
					if metaBytes, err := base64.StdEncoding.DecodeString(h.XDriveMeta); err == nil {
						var m map[string]interface{}
						if json.Unmarshal(metaBytes, &m) == nil {
							idxVal := matchedPartIdx
							if idxVal == 0 {
								if idx, ok := m["idx"].(float64); ok && int(idx) >= 1 {
									idxVal = int(idx)
									if _, exists := partSeqMap[idxVal]; !exists {
										partSeqMap[idxVal] = h.SeqNum
									}
								}
							}
							if tot, ok := m["tot"].(float64); ok && int(tot) > observedTotal {
								observedTotal = int(tot)
							}
							if idxVal == 1 {
								if psz, ok := m["psz"].(float64); ok && int64(psz) > 0 {
									observedPart1RawSize = int64(psz)
								}
							}
						}
					}
				}
			}
		}
	}

	configLock.RLock()
	cfgChunkSize := GlobalConfig.ChunkSizeBytes
	configLock.RUnlock()
	if cfgChunkSize <= 0 {
		cfgChunkSize = 52428799
	}

	effectiveChunkSize := cfgChunkSize
	if node.ChunkSizeBytes > 0 {
		effectiveChunkSize = node.ChunkSizeBytes
	}
	rawChunkSize = RawChunkSizeFromTarget(effectiveChunkSize)

	// 确定真实总分片数：优先云端邮件头声明的 observedTotal，其次节点持久化值，最后推算
	totalParts = observedTotal
	if totalParts <= 0 && node.TotalChunks > 0 {
		totalParts = node.TotalChunks
	}
	if totalParts <= 0 && len(node.Chunks) > 0 {
		totalParts = len(node.Chunks)
	}
	if totalParts <= 0 {
		node.EnsureChunks(effectiveChunkSize)
		totalParts = len(node.Chunks)
	}
	if totalParts <= 0 {
		totalParts = 1
	}

	// 对于历史旧文件（ChunkSizeBytes == 0 且多片）：若云端首分片元数据给出真实 psz，优先采用之
	if node.ChunkSizeBytes <= 0 && totalParts > 1 && observedPart1RawSize > 0 {
		rawChunkSize = observedPart1RawSize
	}

	seqs = make([]uint32, 0, totalParts)
	for i := 1; i <= totalParts; i++ {
		if s, ok := partSeqMap[i]; ok {
			seqs = append(seqs, s)
		} else {
			missingParts = append(missingParts, i)
		}
	}
	return seqs, rawChunkSize, totalParts, missingParts
}

func (e *StorageEngine) LocateChunkSeqsForNode(node *FileNode, headers []MailHeaderSummary) []uint32 {
	seqs, _, _, _ := e.ResolveChunkLayoutForNode(node, headers)
	return seqs
}


func (e *StorageEngine) DownloadStream(task *TransferTask, node FileNode, destPath string) error {
	if e.imapClient != nil {
		e.imapClient.ResetInterrupt()
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.RegisterCancelToken(task.TaskID, cancel)
	defer e.RemoveCancelToken(task.TaskID)

	var downloadDone atomic.Bool
	defer func() {
		downloadDone.Store(true)
		cancel()
	}()

	var (
		activeClientsMu sync.Mutex
		activeClients   []*IMAPClient
	)

	type activeWorkerInfo struct {
		linkID   int
		chunkIdx int
		client   *IMAPClient
	}

	var (
		inFlightWorkersMu sync.Mutex
		inFlightWorkers   = make(map[int]activeWorkerInfo)
	)

	// 极速取消拦截器：一旦任务被取消，瞬间无锁打断所有底层网络 Socket (包括链路 #1)，毫秒级快速退出，严禁后台偷跑重试
	go func() {
		<-ctx.Done()
		if downloadDone.Load() {
			return
		}
		inFlightWorkersMu.Lock()
		for _, info := range inFlightWorkers {
			if info.client != nil {
				info.client.Interrupt()
			}
		}
		inFlightWorkersMu.Unlock()

		activeClientsMu.Lock()
		for _, c := range activeClients {
			if c != nil {
				c.Interrupt()
			}
		}
		activeClientsMu.Unlock()
	}()

	// 注册主动熔断回调：当用户在播放器拖拽进度条到 targetChunk 时，急救链路瞬间打断，辅助链路错峰让位！
	// 彻底杜绝 3 条长连接在同一毫秒内同时断线重连并在腾讯云端 SELECT 目录锁死排队 28 秒的严重瓶颈！
	e.RegisterSeekInterrupter(task.TaskID, func(targetChunk int) {
		inFlightWorkersMu.Lock()
		defer inFlightWorkersMu.Unlock()

		firstFound := false
		for lID, info := range inFlightWorkers {
			if info.client != nil && info.chunkIdx > 1 && info.chunkIdx < targetChunk {
				if !firstFound {
					firstFound = true
					e.LogDebug("STREAM", fmt.Sprintf("寻道至分片 #%d，链路 #%d 中断旧分片 #%d", targetChunk, lID, info.chunkIdx))
					info.client.Interrupt()
				} else {
					targetLink := lID
					targetCli := info.client
					oldC := info.chunkIdx
					go func(cli *IMAPClient, link int, cIdx int) {
						time.Sleep(350 * time.Millisecond)
						e.LogDebug("STREAM", fmt.Sprintf("辅助链路 #%d 退出旧分片 #%d", link, cIdx))
						cli.Interrupt()
					}(targetCli, targetLink, oldC)
				}
			}
		}
	})
	defer e.RemoveSeekInterrupter(task.TaskID)

	task.Stage = StageDownloading
	task.StageDetail = "正在定位云端切片邮件..."
	e.logTask(task, fmt.Sprintf("开始下载: %s (%s)", node.Name, formatBytes(node.Size)))

	// 1. 无论是大文件还是小文件，均在 .part 临时文件上秒级打桩预分配完整体积，避免破坏正式文件状态
	partPath := destPath + ".part"
	metaPath := partPath + ".meta"
	// 先检查 .part 是否在本次打开前就已存在且体积严格吻合（含 0 字节文件），防止残留非空 .part 污染 0 字节下载
	partPreExisted := false
	if st, stErr := os.Stat(partPath); stErr == nil && !st.IsDir() && st.Size() == node.Size {
		partPreExisted = true
	}

	destFile, err := os.OpenFile(partPath, os.O_CREATE|os.O_RDWR, 0666)
	if err != nil {
		task.Status = "failed"
		task.Error = err.Error()
		e.logTask(task, "创建本地文件失败: "+err.Error())
		return err
	}
	defer destFile.Close()

	if !partPreExisted {
		_ = destFile.Truncate(node.Size)
		if node.Size > 0 {
			e.LogDebug("DOWNLOAD", fmt.Sprintf("预分配磁盘空间: %s (%s)", node.Name, formatBytes(node.Size)))
		}
	}

	// 2. 检索云端切片邮件并反推该文件真实分片布局（免疫全局 ChunkSizeBytes 变更）
	var seqs []uint32
	var rawChunkSize int64
	var missingParts []int
	headers, hErr := e.imapClient.FetchAllHeadersFast()
	if hErr == nil {
		seqs, rawChunkSize, _, missingParts = e.ResolveChunkLayoutForNode(&node, headers)
	}
	if hErr != nil || len(seqs) == 0 || len(missingParts) > 0 {
		_ = destFile.Close()
		_ = os.Remove(partPath)
		_ = os.Remove(metaPath)
		errMsg := "云端未找到分片邮件"
		if hErr != nil {
			errMsg = fmt.Sprintf("读取云端分片列表失败: %v", hErr)
		} else if len(missingParts) > 0 {
			errMsg = fmt.Sprintf("云端分片不完整，缺失分片: %v", missingParts)
		}
		e.tasksLock.Lock()
		task.Status = "failed"
		task.Stage = StageFailed
		task.SpeedMBs = 0
		task.ActiveChunks = nil
		task.WritingChunks = nil
		task.RetryingChunks = nil
		if len(missingParts) > 0 {
			task.FailedChunks = append([]int(nil), missingParts...)
			sort.Ints(task.FailedChunks)
		} else {
			task.FailedChunks = []int{1}
		}
		task.Error = errMsg
		e.tasksLock.Unlock()
		e.logTask(task, fmt.Sprintf("下载失败: %s (%s)", errMsg, node.Name))
		return fmt.Errorf("%s", errMsg)
	}

	task.TotalChunks = len(seqs)
	task.TotalSize = node.Size

	if rawChunkSize <= 0 {
		configLock.RLock()
		chunkSize := GlobalConfig.ChunkSizeBytes
		configLock.RUnlock()
		if chunkSize <= 0 {
			chunkSize = 52428799
		}
		rawChunkSize = RawChunkSizeFromTarget(chunkSize)
	}

	// 3. 单分片文件（小文件或单片）：直接单线程快速完成
	if len(seqs) == 1 {
		activeClientsMu.Lock()
		activeClients = []*IMAPClient{e.imapClient}
		activeClientsMu.Unlock()
		if e.imapClient != nil {
			e.imapClient.ResetInterrupt()
		}
		e.tasksLock.Lock()
		task.TotalChunks = 1
		task.CurrentChunk = 1
		task.ActiveChunks = []int{1}
		task.RetryingChunks = nil
		task.WritingChunks = nil
		task.FailedChunks = nil
		task.StageDetail = "正在拉取并解密数据流..."
		e.tasksLock.Unlock()

		for task.Status == "paused" {
			e.tasksLock.Lock()
			task.SpeedMBs = 0
			e.tasksLock.Unlock()
			time.Sleep(200 * time.Millisecond)
		}
		if task.Status == "cancelled" {
			_ = destFile.Close()
			_ = os.Remove(partPath)
			_ = os.Remove(metaPath)
			e.tasksLock.Lock()
			task.ActiveChunks = nil
			task.WritingChunks = nil
			task.RetryingChunks = nil
			task.SpeedMBs = 0
			e.tasksLock.Unlock()
			return nil
		}

		singleStart := time.Now()
		var rawMsg []byte
		var err error
		isHTTP := false

		configLock.RLock()
		cfgHTTPConc := GlobalConfig.HTTPDownloadConcurrency
		curFolder := GlobalConfig.StorageFolder
		configLock.RUnlock()

		if GlobalWebmailClient != nil && GlobalWebmailClient.IsSessionValid() && cfgHTTPConc > 0 {
			targetBox := ""
			if e.imapClient != nil {
				targetBox = e.imapClient.folder
			}
			if targetBox == "" {
				targetBox = curFolder
			}
			hash12 := ""
			if len(node.SHA256) >= 12 {
				hash12 = node.SHA256[:12]
			}
			if wmMap, wmErr := GlobalWebmailClient.LocateWebmailChunkMap(targetBox, hash12, node.ID); wmErr == nil && len(wmMap) > 0 {
				if wmItem, ok := wmMap[1]; ok {
					isHTTP = true
					e.LogDebug("DOWNLOAD", fmt.Sprintf("HTTP 单分片下载: %s", node.Name))
					httpDlProgress := func(n int) bool {
						if task.Status == "cancelled" || ctx.Err() != nil {
							return false
						}
						e.tasksLock.Lock()
						task.Transferred += int64(n)
						if task.Transferred > task.TotalSize {
							task.Transferred = task.TotalSize
						}
						if task.TotalSize > 0 {
							pct := float64(task.Transferred) / float64(task.TotalSize) * 100.0
							if pct > 99.0 {
								pct = 99.0
							}
							task.ProgressPct = pct
						}
						elapsed := time.Since(singleStart).Seconds()
						if elapsed > 0 {
							task.SpeedMBs = (float64(task.Transferred) / (1024 * 1024)) / elapsed
							task.ElapsedSec = elapsed
						}
						e.tasksLock.Unlock()
						return true
					}
					rawMsg, err = GlobalWebmailClient.DownloadAttachmentBytesWithProgress(wmItem.MailID, wmItem.AttachFileID, wmItem.AttachName, httpDlProgress)
					if err != nil {
						e.LogWarn("DOWNLOAD", fmt.Sprintf("单片 HTTP 下载失败(%v)，回退 IMAP", err))
						e.tasksLock.Lock()
						task.ActiveChunks = nil
						task.RetryingChunks = []int{1}
						task.Transferred = 0
						task.ProgressPct = 0
						task.StageDetail = "HTTP 下载失败，正在切回 IMAP 重试..."
						e.tasksLock.Unlock()
						isHTTP = false
					}
				}
			}
		}

		if !isHTTP {
			e.tasksLock.Lock()
			task.ActiveChunks = []int{1}
			task.RetryingChunks = nil
			task.StageDetail = "正在拉取并解密数据流..."
			e.tasksLock.Unlock()
			singleDlProgress := func(n int) bool {
				if task.Status == "cancelled" || ctx.Err() != nil {
					return false
				}
				for task.Status == "paused" {
					e.tasksLock.Lock()
					task.SpeedMBs = 0
					e.tasksLock.Unlock()
					time.Sleep(200 * time.Millisecond)
					if task.Status == "cancelled" || ctx.Err() != nil {
						return false
					}
				}
				deltaRaw := int64(float64(n) * 0.75)
				e.tasksLock.Lock()
				task.Transferred += deltaRaw
				if task.Transferred > task.TotalSize {
					task.Transferred = task.TotalSize
				}
				if task.TotalSize > 0 {
					task.ProgressPct = float64(task.Transferred) / float64(task.TotalSize) * 100.0
					if task.ProgressPct > 99.0 {
						task.ProgressPct = 99.0
					}
				}
				elapsed := time.Since(singleStart).Seconds()
				if elapsed > 0 {
					task.SpeedMBs = (float64(task.Transferred) / (1024 * 1024)) / elapsed
					task.ElapsedSec = elapsed
				}
				e.tasksLock.Unlock()
				return true
			}
			rawMsg, err = e.imapClient.FetchRawMessageBodyWithProgress(seqs[0], singleDlProgress)
		}

		if task.Status == "cancelled" || ctx.Err() != nil {
			_ = destFile.Close()
			_ = os.Remove(partPath)
			_ = os.Remove(metaPath)
			e.tasksLock.Lock()
			task.Status = "cancelled"
			task.SpeedMBs = 0
			task.ActiveChunks = nil
			task.WritingChunks = nil
			task.RetryingChunks = nil
			e.tasksLock.Unlock()
			e.LogInfo("DOWNLOAD", fmt.Sprintf("下载已取消并清理碎片: %s", node.Name))
			return nil
		}
		if err != nil {
			_ = destFile.Close()
			_ = os.Remove(partPath)
			_ = os.Remove(metaPath)
			e.tasksLock.Lock()
			task.Status = "failed"
			task.Stage = StageFailed
			task.SpeedMBs = 0
			task.ActiveChunks = nil
			task.WritingChunks = nil
			task.RetryingChunks = nil
			task.FailedChunks = []int{1}
			task.Error = err.Error()
			e.tasksLock.Unlock()
			return err
		}
		e.tasksLock.Lock()
		task.ActiveChunks = nil
		task.WritingChunks = []int{1}
		e.tasksLock.Unlock()
		var encAttachment []byte
		if bytes.HasPrefix(rawMsg, []byte(MagicBytes)) {
			encAttachment = rawMsg
		} else {
			encAttachment = extractAttachmentFromMIME(rawMsg)
		}
		plain, err := e.DecryptNodeData(encAttachment, &node)
		if err != nil {
			_ = destFile.Close()
			_ = os.Remove(partPath)
			_ = os.Remove(metaPath)
			e.tasksLock.Lock()
			task.Status = "failed"
			task.Stage = StageFailed
			task.SpeedMBs = 0
			task.ActiveChunks = nil
			task.WritingChunks = nil
			task.RetryingChunks = nil
			task.FailedChunks = []int{1}
			task.Error = err.Error()
			e.tasksLock.Unlock()
			return err
		}
		decompressed, decErr := decompressDeflateStream(plain)
		if decErr != nil {
			_ = destFile.Close()
			_ = os.Remove(partPath)
			_ = os.Remove(metaPath)
			e.tasksLock.Lock()
			task.Status = "failed"
			task.Stage = StageFailed
			task.SpeedMBs = 0
			task.ActiveChunks = nil
			task.WritingChunks = nil
			task.RetryingChunks = nil
			task.FailedChunks = []int{1}
			task.Error = fmt.Sprintf("分片解压失败: %v", decErr)
			e.tasksLock.Unlock()
			return fmt.Errorf("分片解压失败: %w", decErr)
		}
		if _, wErr := destFile.WriteAt(decompressed, 0); wErr != nil {
			_ = destFile.Close()
			_ = os.Remove(partPath)
			_ = os.Remove(metaPath)
			e.tasksLock.Lock()
			task.Status = "failed"
			task.Stage = StageFailed
			task.SpeedMBs = 0
			task.ActiveChunks = nil
			task.WritingChunks = nil
			task.RetryingChunks = nil
			task.FailedChunks = []int{1}
			task.Error = wErr.Error()
			e.tasksLock.Unlock()
			return wErr
		}
		_ = destFile.Close()
		_ = os.WriteFile(partPath+".done", []byte("1"), 0644)
		var rErr error
		for attempt := 0; attempt < 10; attempt++ {
			_ = os.Remove(destPath)
			rErr = os.Rename(partPath, destPath)
			if rErr == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if rErr != nil {
			// 重命名受锁失败时严禁提前写入 destPath+".done"，避免后续校验把残缺/旧目标文件误判为完整
			e.LogInfo("DOWNLOAD", fmt.Sprintf("单分片下载完成，待句柄释放后归档: %s (%v)", node.Name, rErr))
		} else {
			_ = os.Remove(partPath + ".done")
			_ = os.Remove(partPath + ".meta")
			_ = os.WriteFile(destPath+".done", []byte("1"), 0644)
		}
		e.tasksLock.Lock()
		task.CompletedChunks = []int{1}
		task.ActiveChunks = nil
		task.WritingChunks = nil
		task.RetryingChunks = nil
		task.FailedChunks = nil
		task.Transferred = int64(len(decompressed))
		task.ProgressPct = 100.0
		task.Stage = StageCompleted
		task.Status = "completed"
		task.SpeedMBs = 0
		task.ElapsedSec = time.Since(singleStart).Seconds()
		e.tasksLock.Unlock()
		e.logTask(task, fmt.Sprintf("下载完成: %s", destPath))
		return nil
	}

	// 4. 多分片大文件：先探测 HTTP 极速通道，再按配置决定 IMAP 下载链路数（支持 IMAP=0 纯 HTTP 下载，HTTP 不可用时自动兜底 1 路 IMAP）
	configLock.RLock()
	cfgIMAPConcurrency := GlobalConfig.ChunkDownloadConcurrency
	cfgHTTPConcurrency := GlobalConfig.HTTPDownloadConcurrency
	cfgStorageFolder := GlobalConfig.StorageFolder
	configLock.RUnlock()

	if cfgIMAPConcurrency < 0 {
		cfgIMAPConcurrency = 0
	} else if cfgIMAPConcurrency > 1 {
		cfgIMAPConcurrency = 1
	}

	// 动态检测与预加载 HTTP Webmail 极速通道 (对齐 HAR 抓包协议，免 Base64 直下)
	var webmailChunkMap map[int]WebmailMailItem
	httpConcurrency := 0

	if GlobalWebmailClient != nil && GlobalWebmailClient.IsSessionValid() && cfgHTTPConcurrency > 0 {
		hash12 := ""
		if len(node.SHA256) >= 12 {
			hash12 = node.SHA256[:12]
		}
		targetBox := ""
		if e.imapClient != nil {
			targetBox = e.imapClient.folder
		}
		if targetBox == "" {
			targetBox = cfgStorageFolder
		}
		if wmMap, wmErr := GlobalWebmailClient.LocateWebmailChunkMap(targetBox, hash12, node.ID); wmErr == nil && len(wmMap) > 0 {
			webmailChunkMap = wmMap
			httpConcurrency = cfgHTTPConcurrency
			if httpConcurrency > len(wmMap) {
				httpConcurrency = len(wmMap)
			}
			e.LogInfo("DOWNLOAD", fmt.Sprintf("HTTP 双通道就绪 (%d 分片, %d 并发)", len(wmMap), httpConcurrency))
		}
	}

	imapConcurrency := cfgIMAPConcurrency
	if imapConcurrency == 0 && httpConcurrency == 0 {
		imapConcurrency = 1
		e.LogInfo("DOWNLOAD", "HTTP 通道不可用，自动回退 1 路 IMAP 下载")
	}
	if imapConcurrency > len(seqs) {
		imapConcurrency = len(seqs)
	}

	// 方案 B：下载流程彻底剥离 request_delay_ms（只读操作零风控风险，全速流水线秒级派发，彻底消除分片间的人为停顿）
	delay := 0

	var dlClients []*IMAPClient
	if imapConcurrency > 0 {
		// 获取已就绪的专属高速常驻连接池（彻底杜绝分片重复握手延迟与断流）
		dlClients = e.GetDownloadClients(imapConcurrency)
		activeClientsMu.Lock()
		activeClients = dlClients
		activeClientsMu.Unlock()
		for _, c := range dlClients {
			if c != nil {
				c.ResetInterrupt()
			}
		}
	} else if e.imapClient != nil {
		// 纯 HTTP 下载模式：不占用辅助 IMAP 连接，但保留主连接中断钩子以支持取消及异常回退
		e.imapClient.ResetInterrupt()
		activeClientsMu.Lock()
		activeClients = []*IMAPClient{e.imapClient}
		activeClientsMu.Unlock()
		e.LogInfo("DOWNLOAD", fmt.Sprintf("纯 HTTP 下载模式启动 (IMAP=0, HTTP=%d)", httpConcurrency))
	}

	type ChannelType string
	const (
		ChannelIMAP ChannelType = "IMAP"
		ChannelHTTP ChannelType = "HTTP"
	)

	type clientItem struct {
		id          int
		channelType ChannelType
		cli         *IMAPClient
	}

	totalConcurrency := len(dlClients) + httpConcurrency
	if totalConcurrency <= 0 {
		dlClients = []*IMAPClient{e.imapClient}
		totalConcurrency = 1
	}

	clientPool := make(chan *clientItem, totalConcurrency)
	for idx, c := range dlClients {
		clientPool <- &clientItem{id: idx + 1, channelType: ChannelIMAP, cli: c}
	}
	for h := 1; h <= httpConcurrency; h++ {
		clientPool <- &clientItem{id: len(dlClients) + h, channelType: ChannelHTTP, cli: nil}
	}
	realConcurrency := totalConcurrency

	var (
		netWg            sync.WaitGroup
		cpuWg            sync.WaitGroup
		completedChunks  int32
		downloadErr      error
		errOnce          sync.Once
		yieldedMu        sync.Mutex
		inFlightMu       sync.Mutex
		lastFetchMu      sync.Mutex
		lastFetchTime    time.Time
	)
	chunkProgressMap := make(map[int]int64)
	yieldedChunks := make(map[int]bool)
	inFlight := make([]bool, len(seqs))
	var hashRetryMu sync.Mutex
	hashRetryCount := make(map[int]int)
	var metaWriteMu sync.Mutex
	var httpConsecErrors int32

	expectedChunkRawSize := func(pIdx int) int64 {
		if pIdx < len(seqs) {
			return rawChunkSize
		}
		rem := task.TotalSize - int64(len(seqs)-1)*rawChunkSize
		if rem > 0 {
			return rem
		}
		return rawChunkSize
	}

	var startTime time.Time
	recalcDownloadProgressLocked := func() {
		var sum int64
		for _, b := range chunkProgressMap {
			sum += b
		}
		if task.TotalSize > 0 && sum > task.TotalSize {
			sum = task.TotalSize
		}
		task.Transferred = sum
		if task.TotalSize > 0 {
			pct := float64(sum) / float64(task.TotalSize) * 100.0
			if pct > 99.0 && len(task.CompletedChunks) < len(seqs) {
				pct = 99.0
			}
			task.ProgressPct = pct
		}
		if !startTime.IsZero() {
			elapsed := time.Since(startTime).Seconds()
			if elapsed > 0 {
				task.ElapsedSec = elapsed
				if task.Status == "running" {
					task.SpeedMBs = (float64(sum) / (1024 * 1024)) / elapsed
					if task.SpeedMBs > 0 && task.TotalSize > sum {
						task.RemainSec = float64(task.TotalSize-sum) / (task.SpeedMBs * 1024 * 1024)
					}
				}
			}
		}
	}

	type downloadMetaState struct {
		FileID       string `json:"file_id"`
		SHA256       string `json:"sha256"`
		Size         int64  `json:"size"`
		RawChunkSize int64  `json:"raw_chunk_size"`
		Chunks       []int  `json:"chunks"`
	}
	savePartMeta := func(doneChunks []int) {
		metaWriteMu.Lock()
		defer metaWriteMu.Unlock()
		st := downloadMetaState{
			FileID:       node.ID,
			SHA256:       node.SHA256,
			Size:         node.Size,
			RawChunkSize: rawChunkSize,
			Chunks:       doneChunks,
		}
		if mBytes, mErr := json.Marshal(st); mErr == nil {
			tmpMeta := metaPath + ".tmp"
			if os.WriteFile(tmpMeta, mBytes, 0644) == nil {
				_ = os.Rename(tmpMeta, metaPath)
			}
		}
	}

	// 解耦流水线传输结构体：网络 Worker 只要拉取完原始邮件，立刻交由 CPU Worker 解密，网络连接立即继续拉取下一片！
	type chunkPayload struct {
		partIdx    int
		mailSeq    uint32
		rawMsg     []byte
		linkID     int
		fetchStart time.Time
	}

	payloadChan := make(chan *chunkPayload, realConcurrency*2)
	sem := make(chan struct{}, realConcurrency)
	startTime = time.Now()

	// 启动 CPU 并行解密与落盘 Worker 池 (充分利用多核 CPU，AES-256 + Deflate 解密不占用网络下载时间)
	cpuWorkers := runtime.NumCPU()
	if cpuWorkers > 4 {
		cpuWorkers = 4
	}
	if cpuWorkers < 2 {
		cpuWorkers = 2
	}

	for w := 0; w < cpuWorkers; w++ {
		cpuWg.Add(1)
		go func() {
			defer cpuWg.Done()
			for payload := range payloadChan {
				if downloadErr != nil || task.Status == "cancelled" {
					continue
				}

				realIdx := payload.partIdx
				expectedHash := ""
				var encAttachment []byte
				if bytes.HasPrefix(payload.rawMsg, []byte(MagicBytes)) {
					// HTTP 极速通道直接拉取的原生二进制密文 (零 MIME 报头与零 Base64 开销)
					encAttachment = payload.rawMsg
				} else {
					// 仅针对 IMAP 邮件报文解析报头区域与 Base64 附件
					hdrEnd := bytes.Index(payload.rawMsg, []byte("\r\n\r\n"))
					if hdrEnd == -1 {
						hdrEnd = bytes.Index(payload.rawMsg, []byte("\n\n"))
					}
					if hdrEnd == -1 || hdrEnd > 8192 {
						hdrEnd = 8192
						if hdrEnd > len(payload.rawMsg) {
							hdrEnd = len(payload.rawMsg)
						}
					}
					msgLines := strings.Split(string(payload.rawMsg[:hdrEnd]), "\n")
					for _, l := range msgLines {
						trimmedL := strings.TrimRight(l, "\r")
						if strings.HasPrefix(strings.ToLower(trimmedL), "x-drive-meta:") {
							metaB64 := strings.TrimSpace(trimmedL[13:])
							if b, bErr := base64.StdEncoding.DecodeString(metaB64); bErr == nil {
								var m map[string]interface{}
								if json.Unmarshal(b, &m) == nil {
									if v, ok := m["idx"].(float64); ok {
										realIdx = int(v)
									}
									if h, ok := m["hash"].(string); ok {
										expectedHash = h
									}
								}
							}
							break
						}
					}
					encAttachment = extractAttachmentFromMIME(payload.rawMsg)
				}
				plain, err := e.DecryptNodeData(encAttachment, &node)
				if err != nil {
					e.tasksLock.Lock()
					task.WritingChunks = removeIntFromSlice(removeIntFromSlice(task.WritingChunks, realIdx), payload.partIdx)
					task.FailedChunks = addUniqueSortedInt(task.FailedChunks, realIdx)
					delete(chunkProgressMap, realIdx)
					delete(chunkProgressMap, payload.partIdx)
					recalcDownloadProgressLocked()
					e.tasksLock.Unlock()
					errOnce.Do(func() { downloadErr = fmt.Errorf("分片 #%d 解密失败: %w", realIdx, err) })
					continue
				}

				decompressed, decErr := decompressDeflateStream(plain)
				if decErr != nil {
					e.tasksLock.Lock()
					task.WritingChunks = removeIntFromSlice(removeIntFromSlice(task.WritingChunks, realIdx), payload.partIdx)
					task.FailedChunks = addUniqueSortedInt(task.FailedChunks, realIdx)
					delete(chunkProgressMap, realIdx)
					delete(chunkProgressMap, payload.partIdx)
					recalcDownloadProgressLocked()
					e.tasksLock.Unlock()
					inFlightMu.Lock()
					if payload.partIdx-1 >= 0 && payload.partIdx-1 < len(inFlight) {
						inFlight[payload.partIdx-1] = false
					}
					inFlightMu.Unlock()
					errOnce.Do(func() { downloadErr = fmt.Errorf("分片 #%d 解压失败: %w", realIdx, decErr) })
					continue
				}

				// 严格边界校验，防止 realIdx 越界 panic，并确保始终释放最初占用的 payload.partIdx-1
				slotIdx := payload.partIdx - 1
				if realIdx < 1 || realIdx > len(seqs) {
					e.LogWarn("DOWNLOAD", fmt.Sprintf("分片序号越界 idx=%d (共 %d)，改用 #%d", realIdx, len(seqs), payload.partIdx))
					realIdx = payload.partIdx
				}
				releaseSlot := func() {
					inFlightMu.Lock()
					if slotIdx >= 0 && slotIdx < len(inFlight) {
						inFlight[slotIdx] = false
					}
					if realIdx-1 >= 0 && realIdx-1 < len(inFlight) {
						inFlight[realIdx-1] = false
					}
					inFlightMu.Unlock()
				}

				// 严格分片哈希比对校验 (增加重试上限，杜绝永久损坏分片导致无限下载死循环)
				if expectedHash != "" {
					actualHash := fmt.Sprintf("%x", sha256.Sum256(decompressed))
					if !strings.EqualFold(actualHash, expectedHash) {
						hashRetryMu.Lock()
						hashRetryCount[realIdx]++
						retries := hashRetryCount[realIdx]
						hashRetryMu.Unlock()
						if retries > 3 {
							e.tasksLock.Lock()
							task.WritingChunks = removeIntFromSlice(removeIntFromSlice(task.WritingChunks, realIdx), payload.partIdx)
							task.RetryingChunks = removeIntFromSlice(task.RetryingChunks, realIdx)
							task.FailedChunks = addUniqueSortedInt(task.FailedChunks, realIdx)
							delete(chunkProgressMap, realIdx)
							delete(chunkProgressMap, payload.partIdx)
							recalcDownloadProgressLocked()
							e.tasksLock.Unlock()
							errOnce.Do(func() {
								downloadErr = fmt.Errorf("分片 #%d 连续 %d 次哈希校验失败（云端数据可能已损坏）", realIdx, retries)
							})
							releaseSlot()
							continue
						}
						backoff := getDownloadHashRetryBackoff(retries)
						e.tasksLock.Lock()
						task.WritingChunks = removeIntFromSlice(removeIntFromSlice(task.WritingChunks, realIdx), payload.partIdx)
						task.RetryingChunks = addUniqueSortedInt(task.RetryingChunks, realIdx)
						delete(chunkProgressMap, realIdx)
						delete(chunkProgressMap, payload.partIdx)
						recalcDownloadProgressLocked()
						e.tasksLock.Unlock()
						e.LogWarn("DOWNLOAD", fmt.Sprintf("分片 #%d 校验失败 (%s != %s)，%v 后重试 (%d/3)", realIdx, actualHash[:12], expectedHash[:12], backoff, retries))
						select {
						case <-time.After(backoff):
						case <-ctx.Done():
						}
						yieldedMu.Lock()
						yieldedChunks[slotIdx] = true
						yieldedMu.Unlock()
						releaseSlot()
						continue
					}
				}

				offset := int64(realIdx-1) * rawChunkSize
				if _, wErr := destFile.WriteAt(decompressed, offset); wErr != nil {
					e.tasksLock.Lock()
					task.WritingChunks = removeIntFromSlice(removeIntFromSlice(task.WritingChunks, realIdx), payload.partIdx)
					task.FailedChunks = addUniqueSortedInt(task.FailedChunks, realIdx)
					delete(chunkProgressMap, realIdx)
					delete(chunkProgressMap, payload.partIdx)
					recalcDownloadProgressLocked()
					e.tasksLock.Unlock()
					errOnce.Do(func() { downloadErr = fmt.Errorf("分片 #%d 写入磁盘失败: %w", realIdx, wErr) })
					releaseSlot()
					continue
				}

				e.tasksLock.Lock()
				task.CompletedChunks = addUniqueSortedInt(task.CompletedChunks, realIdx)
				if task.PriorityChunk == realIdx {
					task.PriorityChunk = 0
					curCursor := task.PlayCursor
					if curCursor <= 0 { curCursor = 1 }
					e.LogDebug("DOWNLOAD", fmt.Sprintf("优先分片 #%d 已落盘，继续游标 #%d", realIdx, curCursor))
				}
				task.ActiveChunks = removeIntFromSlice(removeIntFromSlice(task.ActiveChunks, realIdx), payload.partIdx)
				task.WritingChunks = removeIntFromSlice(removeIntFromSlice(task.WritingChunks, realIdx), payload.partIdx)
				task.RetryingChunks = removeIntFromSlice(removeIntFromSlice(task.RetryingChunks, realIdx), payload.partIdx)
				task.FailedChunks = removeIntFromSlice(removeIntFromSlice(task.FailedChunks, realIdx), payload.partIdx)
				chunkProgressMap[realIdx] = int64(len(decompressed))
				recalcDownloadProgressLocked()
				curCompletedList := append([]int(nil), task.CompletedChunks...)
				curSpeedMBs := task.SpeedMBs
				task.StageDetail = fmt.Sprintf("下载中 速度: %.1f MB/s", curSpeedMBs)
				e.tasksLock.Unlock()

				// 成功落盘，安全释放 inFlight 锁，并原子递增落盘计数
				releaseSlot()
				atomic.AddInt32(&completedChunks, 1)

				// 串行原子写入绑定文件标识的 .meta 断点记录
				savePartMeta(curCompletedList)

				dur := time.Since(payload.fetchStart).Seconds()
				e.logTask(task, fmt.Sprintf("分片 #%d 落盘 (%.2fs, %s)", realIdx, dur, formatBytes(int64(len(decompressed)))))
			}
		}()
	}

	e.logTask(task, fmt.Sprintf("并发下载启动: %d 分片, 网络=%d, 解密=%d, 延时=%dms", len(seqs), realConcurrency, cpuWorkers, delay))

	// 针对音视频等媒体流，构建智能首尾关键元数据调度队列 (Head + Tail + Penultimate Tail)
	orderedIndices := make([]int, len(seqs))
	for idx := range seqs {
		orderedIndices[idx] = idx
	}
	isMediaFile := node.IsMedia || strings.HasSuffix(strings.ToLower(node.Name), ".mp4") || strings.HasSuffix(strings.ToLower(node.Name), ".mkv") || strings.HasSuffix(strings.ToLower(node.Name), ".mov")
	var essentialMetaIndices []int

	if isMediaFile && len(seqs) >= 2 {
		lastIdx := len(seqs) - 1
		essentialMetaIndices = append(essentialMetaIndices, 0)       // Chunk 1 (Head)
		essentialMetaIndices = append(essentialMetaIndices, lastIdx) // Chunk N (Tail)

		// 智能尾数据尺寸判定：若末分片小于 15MB 黄金平衡阈值，倒数第二分片也协同纳入尾部关键元数据！
		lastChunkEstSize := node.Size - int64(lastIdx)*rawChunkSize
		if len(seqs) >= 3 && lastChunkEstSize < TailMetadataMinChunkSize {
			penultimateIdx := lastIdx - 1
			essentialMetaIndices = append(essentialMetaIndices, penultimateIdx)
			e.LogDebug("DOWNLOAD", fmt.Sprintf("媒体流优先队列: #1, #%d, #%d (末片 %s < 15MB)", len(seqs), len(seqs)-1, formatBytes(lastChunkEstSize)))
		} else {
			e.LogDebug("DOWNLOAD", fmt.Sprintf("媒体流优先队列: #1, #%d", len(seqs)))
		}
	}

	// 自动检查并加载已有断点落盘记录 (.meta)：仅当 .part 在本次启动前已存在且文件指纹完全一致时才允许续传，严防全 0 空洞静默损坏
	if !partPreExisted {
		_ = os.Remove(metaPath)
	} else if mData, mErr := os.ReadFile(metaPath); mErr == nil {
		var metaSt downloadMetaState
		if json.Unmarshal(mData, &metaSt) == nil &&
			metaSt.FileID == node.ID &&
			metaSt.SHA256 == node.SHA256 &&
			metaSt.Size == node.Size &&
			metaSt.RawChunkSize == rawChunkSize {
			e.tasksLock.Lock()
			for _, sc := range metaSt.Chunks {
				if sc >= 1 && sc <= len(seqs) {
					alreadyDone := false
					for _, ec := range task.CompletedChunks {
						if ec == sc {
							alreadyDone = true
							break
						}
					}
					if !alreadyDone {
						task.CompletedChunks = append(task.CompletedChunks, sc)
					}
				}
			}
			e.tasksLock.Unlock()
		} else {
			// 旧格式或不同文件的残留 .meta 一律作废，确保数据完整性
			_ = os.Remove(metaPath)
		}
	}

	dispatched := make([]bool, len(seqs))
	alreadyDoneCount := 0
	e.tasksLock.Lock()
	for _, c := range task.CompletedChunks {
		if c >= 1 && c <= len(seqs) && !dispatched[c-1] {
			dispatched[c-1] = true
			chunkProgressMap[c] = expectedChunkRawSize(c)
			alreadyDoneCount++
		}
	}
	if alreadyDoneCount > 0 {
		completedChunks = int32(alreadyDoneCount)
		recalcDownloadProgressLocked()
	}
	e.tasksLock.Unlock()
	if alreadyDoneCount > 0 {
		e.LogInfo("DOWNLOAD", fmt.Sprintf("断点续传: %s 复用 %d 个已落盘分片", node.Name, alreadyDoneCount))
	}

// inFlight & inFlightMu declared in main var block

	allChunksComplete := func() bool {
		e.tasksLock.RLock()
		defer e.tasksLock.RUnlock()
		if len(task.CompletedChunks) < len(seqs) {
			return false
		}
		doneMap := make(map[int]bool)
		for _, c := range task.CompletedChunks {
			doneMap[c] = true
		}
		for i := 1; i <= len(seqs); i++ {
			if !doneMap[i] {
				return false
			}
		}
		return true
	}

	for !allChunksComplete() {
		if e.getTaskStatus(task) == "cancelled" || ctx.Err() != nil || downloadErr != nil {
			break
		}
		// 暂停与续传控制（取消/错误时用 break 统一走 netWg/cpuWg 回收与 ResetInterrupt 闭环，绝不提前 return 泄漏协程）
		if e.getTaskStatus(task) == "paused" {
			e.tasksLock.Lock()
			task.SpeedMBs = 0
			e.tasksLock.Unlock()
			e.logTask(task, "下载已暂停")
			for e.getTaskStatus(task) == "paused" && ctx.Err() == nil && downloadErr == nil {
				time.Sleep(300 * time.Millisecond)
			}
			if e.getTaskStatus(task) == "cancelled" || ctx.Err() != nil || downloadErr != nil {
				e.logTask(task, "任务已取消")
				break
			}
			e.logTask(task, "下载已恢复")
		}

		selectedIdx := -1

		// 检查是否有用户在播放器控制台拖拽插队的分片 (PriorityChunk) 或向前播放游标 (PlayCursor)
		e.tasksLock.RLock()
		pChunk := task.PriorityChunk
		cursor := task.PlayCursor
		if cursor <= 0 {
			cursor = 1
		}
		completedSnapshot := append([]int(nil), task.CompletedChunks...)
		activeSnapshot := append([]int(nil), task.ActiveChunks...)
		e.tasksLock.RUnlock()

		inFlightMu.Lock()
		isChunkAvailable := func(cIdx int) bool {
			targetPart := cIdx + 1
			for _, doneC := range completedSnapshot {
				if doneC == targetPart {
					return false
				}
			}
			if inFlight[cIdx] {
				return false
			}
			for _, actC := range activeSnapshot {
				if actC == targetPart {
					return false
				}
			}
			return true
		}

		// 优先级 1：紧急即时插队分片 (当前起播卡点分片，最高置顶无条件抢占)
		if pChunk > 0 && pChunk <= len(seqs) && isChunkAvailable(pChunk-1) {
			selectedIdx = pChunk - 1
			e.LogDebug("DOWNLOAD", fmt.Sprintf("优先派发分片 #%d", pChunk))
		}

		// 起播关键切片最高置顶抢占 (Priority 1) 派发后，副链路全速顺流并行跟进下一分片 (targetChunk + 1)
		// 确保起播分片落盘时，紧随其后的预缓冲分片也已处于高位就绪状态，严防单片空洞导致播放器读穿跳尾！

		// 优先级 2：首尾关键元数据最高优先拉取 (Chunk 1、Chunk N 以及小尾片关联的 Chunk N-1)
		// 严防无尾切片导致播放器无法解析 Cues/moov 从而无法起播！
		if selectedIdx == -1 && len(essentialMetaIndices) > 0 && (pChunk <= 1 || pChunk == 0) {
			for _, mIdx := range essentialMetaIndices {
				if isChunkAvailable(mIdx) {
					selectedIdx = mIdx
					e.LogDebug("DOWNLOAD", fmt.Sprintf("优先派发媒体元数据分片 #%d", mIdx+1))
					break
				}
			}
		}

		// 优先级 3：从播放游标 (cursor) 向后连续拉取至文件末尾 (cursor, cursor+1, cursor+2 ... len(seqs))
		// 确保用户拖拽后，后续观影数据流始终保持源源不断的正向预缓冲，绝不中途倒退回历史分片！
		if selectedIdx == -1 && cursor > 0 && cursor <= len(seqs) {
			for c := cursor - 1; c < len(seqs); c++ {
				if isChunkAvailable(c) {
					selectedIdx = c
					break
				}
			}
		}

		// 优先级 4：仅当从游标到文件结尾全部已落盘或已在拉取中时，才回过头去补全游标前方被跳过的历史分片 (1 到 cursor-1)
		if selectedIdx == -1 && cursor > 1 {
			// 先核查当前游标之后是否真的全部完成或在拉取中
			hasPendingAfterCursor := false
			for c := cursor - 1; c < len(seqs); c++ {
				if isChunkAvailable(c) {
					hasPendingAfterCursor = true
					break
				}
			}

			// 只有在游标后方绝无任何待处理分片时，才放行历史分片补全！严防第三次跳转时倒退拉取导致视频画面错乱
			if !hasPendingAfterCursor {
				yieldedMu.Lock()
				for cIdx := range yieldedChunks {
					if cIdx < cursor-1 && isChunkAvailable(cIdx) {
						selectedIdx = cIdx
					}
					delete(yieldedChunks, cIdx)
					if selectedIdx != -1 {
						break
					}
				}
				yieldedMu.Unlock()

				if selectedIdx == -1 {
					for c := 0; c < cursor-1; c++ {
						if isChunkAvailable(c) {
							selectedIdx = c
							break
						}
					}
				}
			}
		}

		// 优先级 5：常规原序兜底 (仅限未指定游标或所有游标段均排满时)
		if selectedIdx == -1 && cursor <= 1 {
			for _, ordIdx := range orderedIndices {
				if isChunkAvailable(ordIdx) {
					selectedIdx = ordIdx
					break
				}
			}
		}

		if selectedIdx != -1 {
			inFlight[selectedIdx] = true
		}
		inFlightMu.Unlock()

		if selectedIdx == -1 {
			time.Sleep(60 * time.Millisecond)
			continue
		}

		dispatched[selectedIdx] = true

		sem <- struct{}{}
		netWg.Add(1)

		// 核心保证：主调度器按绝对优先级【同步从连接池出队】并绑定链路！
		// 严防子协程异步唤醒竞争导致关键切片与链路顺序被颠倒
		cItem := <-clientPool

		partNumber := selectedIdx + 1
		seq := seqs[selectedIdx]
		go func(pIdx int, mailSeq uint32, conn *clientItem) {
			isQueuedToCpu := false
			defer func() {
				if !isQueuedToCpu {
					inFlightMu.Lock()
					inFlight[pIdx-1] = false
					inFlightMu.Unlock()
				}
				<-sem
				netWg.Done()
			}()

// 主调度器已在派发层完成绝对优先级锁定，并发辅助链路全速拉取无需自杀让位

			for e.getTaskStatus(task) == "paused" && ctx.Err() == nil && downloadErr == nil {
				time.Sleep(200 * time.Millisecond)
			}

			if downloadErr != nil || e.getTaskStatus(task) == "cancelled" || ctx.Err() != nil {
				clientPool <- conn
				return
			}

			workerClient := conn.cli
			linkID := conn.id
			if workerClient != nil {
				if workerClient.Logger == nil {
					workerClient.Logger = e.LogWithLevel
				}
				workerClient.ResetInterrupt()
			}
			defer func() {
				clientPool <- conn
			}()

			var isInterrupted int32
			interruptFunc := func() {
				atomic.StoreInt32(&isInterrupted, 1)
				if workerClient != nil {
					workerClient.Interrupt()
				}
			}

			// 寻道紧急拦截：实时快照 CompletedChunks/ActiveChunks，避免复用外层过期的 completedSnapshot 误判让位
			e.tasksLock.RLock()
			curCursor := task.PlayCursor
			curP := task.PriorityChunk
			freshDone := make(map[int]bool, len(task.CompletedChunks))
			for _, dc := range task.CompletedChunks {
				freshDone[dc] = true
			}
			freshAct := make(map[int]bool, len(task.ActiveChunks))
			for _, ac := range task.ActiveChunks {
				freshAct[ac] = true
			}
			e.tasksLock.RUnlock()

			refTarget := curP
			if refTarget <= 0 {
				refTarget = curCursor
			}

			if refTarget > 1 && pIdx < refTarget {
				hasWaitingAfter := false
				inFlightMu.Lock()
				for c := refTarget - 1; c < len(seqs); c++ {
					part := c + 1
					if !freshDone[part] && !freshAct[part] && !inFlight[c] {
						hasWaitingAfter = true
						break
					}
				}
				inFlightMu.Unlock()

				if hasWaitingAfter {
					e.LogDebug("STREAM", fmt.Sprintf("分片 #%d 位于寻道目标 #%d 之前，释放链路 #%d", pIdx, refTarget, linkID))
					yieldedMu.Lock()
					yieldedChunks[pIdx-1] = true
					yieldedMu.Unlock()
					return
				}
			}

			inFlightWorkersMu.Lock()
			inFlightWorkers[linkID] = activeWorkerInfo{
				linkID:   linkID,
				chunkIdx: pIdx,
				client:   workerClient,
			}
			inFlightWorkersMu.Unlock()
			defer func() {
				inFlightWorkersMu.Lock()
				delete(inFlightWorkers, linkID)
				inFlightWorkersMu.Unlock()
			}()

			e.tasksLock.Lock()
			task.ActiveChunks = addUniqueSortedInt(task.ActiveChunks, pIdx)
			task.RetryingChunks = removeIntFromSlice(task.RetryingChunks, pIdx)
			task.FailedChunks = removeIntFromSlice(task.FailedChunks, pIdx)
			task.CurrentChunk = pIdx
			e.tasksLock.Unlock()
			defer func() {
				e.tasksLock.Lock()
				task.ActiveChunks = removeIntFromSlice(task.ActiveChunks, pIdx)
				e.tasksLock.Unlock()
			}()

			// 流水线抗同频错峰调度 (Staggered Pipeline Jitter)：
			// 彻底解决 5 条链路在同一毫秒扎堆冲刷云端存储引发的 7 秒 I/O 锁死排队与断流波谷；
			// 起播关键分片（首分片或拖拽目标）享有 0ms 零延迟独占瞬发特权；
			// 其余辅助链路在发包前保持至少 350ms 的自然相位差，让各链路的“网络接收”与“等待 TTFB”阶段完美交错开来，
			// 将任务管理器中起伏剧烈的波浪形断流曲线彻底平滑为平稳连续的高速水流！
			e.tasksLock.RLock()
			curPriority := task.PriorityChunk
			e.tasksLock.RUnlock()

			if linkID > 1 && (curPriority <= 0 || pIdx != curPriority) {
				lastFetchMu.Lock()
				now := time.Now()
				var waitDur time.Duration
				if now.Before(lastFetchTime) {
					waitDur = lastFetchTime.Sub(now)
				} else {
					timeSinceLast := now.Sub(lastFetchTime)
					if timeSinceLast < 350*time.Millisecond {
						waitDur = 350*time.Millisecond - timeSinceLast
					}
				}
				lastFetchTime = now.Add(waitDur).Add(350 * time.Millisecond)
				lastFetchMu.Unlock()

				if waitDur > 0 {
					time.Sleep(waitDur)
				}
			} else {
				lastFetchMu.Lock()
				lastFetchTime = time.Now().Add(350 * time.Millisecond)
				lastFetchMu.Unlock()
			}

			fetchStart := time.Now()
			var partRawDownloaded int64
			partCapBytes := expectedChunkRawSize(pIdx)
			chunkDlProgress := func(n int) bool {
				if atomic.LoadInt32(&isInterrupted) == 1 || task.Status == "cancelled" || ctx.Err() != nil {
					return false
				}
				if workerClient != nil && workerClient.IsInterrupted() {
					return false
				}
				// 检查用户是否拖拽至更靠后的分片：若是且目标分片尚未完成，立即主动熔断旧分片，全速为拖拽目标分片腾出网络连接！
				e.tasksLock.RLock()
				curP := task.PriorityChunk
				isTargetDone := false
				for _, dc := range task.CompletedChunks {
					if dc == curP {
						isTargetDone = true
						break
					}
				}
				e.tasksLock.RUnlock()
				if curP > 0 && !isTargetDone && pIdx < curP {
					e.LogDebug("DOWNLOAD", fmt.Sprintf("寻道至 #%d，中止旧分片 #%d", curP, pIdx))
					interruptFunc()
					return false
				}
				cursor := task.PlayCursor
				if cursor > 1 && pIdx < cursor {
					// 检查游标后方是否仍有未完成分片
					hasForwardPending := false
					e.tasksLock.RLock()
					for c := cursor; c <= len(seqs); c++ {
						cDone := false
						for _, dc := range task.CompletedChunks {
							if dc == c { cDone = true; break }
						}
						if !cDone { hasForwardPending = true; break }
					}
					e.tasksLock.RUnlock()
					if hasForwardPending {
						e.LogDebug("DOWNLOAD", fmt.Sprintf("分片 #%d 落后于游标 #%d，让出链路", pIdx, cursor))
						interruptFunc()
						return false
					}
				}
				for task.Status == "paused" {
					e.tasksLock.Lock()
					task.SpeedMBs = 0
					e.tasksLock.Unlock()
					time.Sleep(200 * time.Millisecond)
					if atomic.LoadInt32(&isInterrupted) == 1 || task.Status == "cancelled" || ctx.Err() != nil {
						return false
					}
				}
				deltaRaw := int64(n)
				if conn.channelType == ChannelIMAP {
					deltaRaw = int64(float64(n) * 0.75) // IMAP Base64 膨胀还原
				}
				partRawDownloaded += deltaRaw
				if partRawDownloaded > partCapBytes {
					partRawDownloaded = partCapBytes
				}
				e.tasksLock.Lock()
				chunkProgressMap[pIdx] = partRawDownloaded
				recalcDownloadProgressLocked()
				e.tasksLock.Unlock()
				return true
			}

			var rawMsg []byte
			var err error

			if conn.channelType == ChannelHTTP {
				// 若 HTTP 通道连续受限达到熔断阈值或该片未在 Webmail 命中，回退到 IMAP（避免空转死循环）
				wmItem, hasWM := webmailChunkMap[pIdx]
				if !hasWM || atomic.LoadInt32(&httpConsecErrors) >= 3 {
					if e.imapClient != nil {
						e.LogDebug("DOWNLOAD", fmt.Sprintf("分片 #%d 回退 IMAP", pIdx))
						rawMsg, err = e.imapClient.FetchRawMessageBodyWithProgress(mailSeq, chunkDlProgress)
					} else {
						errOnce.Do(func() { downloadErr = fmt.Errorf("分片 #%d HTTP 通道不可用且无可用 IMAP 链路", pIdx) })
						return
					}
				} else {
					e.LogDebug("DOWNLOAD", fmt.Sprintf("分片 #%d [HTTP #%d] 开始拉取", pIdx, linkID))
					rawMsg, err = GlobalWebmailClient.DownloadAttachmentBytesWithProgress(wmItem.MailID, wmItem.AttachFileID, wmItem.AttachName, chunkDlProgress)
					if err != nil {
						consec := atomic.AddInt32(&httpConsecErrors, 1)
						e.LogWarn("DOWNLOAD", fmt.Sprintf("HTTP #%d 分片 #%d 失败(%v, %d/3)，回退 IMAP", linkID, pIdx, err, consec))
						e.tasksLock.Lock()
						task.ActiveChunks = removeIntFromSlice(task.ActiveChunks, pIdx)
						task.RetryingChunks = addUniqueSortedInt(task.RetryingChunks, pIdx)
						delete(chunkProgressMap, pIdx)
						recalcDownloadProgressLocked()
						e.tasksLock.Unlock()
						yieldedMu.Lock()
						yieldedChunks[pIdx-1] = true
						yieldedMu.Unlock()
						return
					}
					atomic.StoreInt32(&httpConsecErrors, 0)
				}
			} else {
				e.LogDebug("DOWNLOAD", fmt.Sprintf("分片 #%d [IMAP #%d] 开始拉取", pIdx, linkID))
				rawMsg, err = workerClient.FetchRawMessageBodyWithProgress(mailSeq, chunkDlProgress)
			}

			dur := time.Since(fetchStart).Seconds()
			if err != nil {
				if task.Status == "cancelled" || ctx.Err() != nil {
					e.LogDebug("DOWNLOAD", fmt.Sprintf("取消拉取: 链路 #%d 分片 #%d", linkID, pIdx))
					return
				}
				e.tasksLock.RLock()
				curP := task.PriorityChunk
				isTargetDone := false
				for _, dc := range task.CompletedChunks {
					if dc == curP {
						isTargetDone = true
						break
					}
				}
				e.tasksLock.RUnlock()
				curCursor := task.PlayCursor
				// 若属于调度换道让位，绝非系统错误！将该分片无损收录至待调度队列供后续自动补全
				if atomic.LoadInt32(&isInterrupted) == 1 || errors.Is(err, ErrInterrupted) || (curP > 0 && !isTargetDone && pIdx < curP) || (curCursor > 1 && pIdx < curCursor) || strings.Contains(err.Error(), "让位") || strings.Contains(err.Error(), "中断") || strings.Contains(err.Error(), "取消") {
					targetA := curP
					if targetA <= 0 { targetA = curCursor }
					e.tasksLock.Lock()
					delete(chunkProgressMap, pIdx)
					recalcDownloadProgressLocked()
					e.tasksLock.Unlock()
					e.LogDebug("STREAM", fmt.Sprintf("分片 #%d 让位，链路 #%d 转拉 #%d", pIdx, linkID, targetA))
					yieldedMu.Lock()
					yieldedChunks[pIdx-1] = true
					yieldedMu.Unlock()
					return
				}
				e.tasksLock.Lock()
				task.FailedChunks = addUniqueSortedInt(task.FailedChunks, pIdx)
				delete(chunkProgressMap, pIdx)
				recalcDownloadProgressLocked()
				e.tasksLock.Unlock()
				e.LogError("DOWNLOAD", fmt.Sprintf("分片 #%d 链路 #%d 失败: %v", pIdx, linkID, err))
				errOnce.Do(func() { downloadErr = fmt.Errorf("分片 #%d 传输异常: %w", pIdx, err) })
				return
			}

			if workerClient != nil {
				ttfb := workerClient.LastTTFB.Seconds()
				transferSec := workerClient.LastTransferDur.Seconds()
				mbps := workerClient.LastThroughputMbps
				e.LogDebug("DOWNLOAD", fmt.Sprintf("分片 #%d [IMAP #%d]: TTFB %.2fs, 传输 %.2fs (%.1f Mbps)", pIdx, linkID, ttfb, transferSec, mbps))
			} else {
				mbps := 0.0
				if dur > 0 {
					mbps = (float64(len(rawMsg)) * 8 / (1024 * 1024)) / dur
				}
				e.LogDebug("DOWNLOAD", fmt.Sprintf("分片 #%d [HTTP #%d]: %.2fs (%.1f Mbps)", pIdx, linkID, dur, mbps))
			}
			e.LogDebug("DOWNLOAD", fmt.Sprintf("分片 #%d [链路 #%d] 完成 (%.2fs, %s)", pIdx, linkID, dur, formatBytes(int64(len(rawMsg)))))

			// 立即将拉取到的原始数据投入流水线队列，连接立即释放回池用于下一个分片
			e.tasksLock.Lock()
			task.ActiveChunks = removeIntFromSlice(task.ActiveChunks, pIdx)
			task.WritingChunks = addUniqueSortedInt(task.WritingChunks, pIdx)
			e.tasksLock.Unlock()

			payloadChan <- &chunkPayload{
				partIdx:    pIdx,
				mailSeq:    mailSeq,
				rawMsg:     rawMsg,
				linkID:     linkID,
				fetchStart: fetchStart,
			}
			isQueuedToCpu = true
		}(partNumber, seq, cItem)

		// 主调度器在派发下一个分片前，平滑休眠设定的防风控延迟
		if delay > 0 && int(atomic.LoadInt32(&completedChunks)) < len(seqs) {
			time.Sleep(time.Duration(delay) * time.Millisecond)
		}
	}

	netWg.Wait()
	close(payloadChan)
	cpuWg.Wait()

	defer func() {
		if e.imapClient != nil {
			e.imapClient.ResetInterrupt()
		}
	}()

	if task.Status == "cancelled" || ctx.Err() != nil {
		_ = destFile.Close()
		if task.Type == "download" {
			_ = os.Remove(partPath)
			_ = os.Remove(metaPath)
			e.LogInfo("DOWNLOAD", fmt.Sprintf("已取消下载并清理碎片: %s", node.Name))
		} else {
			e.LogInfo("DOWNLOAD", fmt.Sprintf("已中断下载，保留断点: %s", node.Name))
		}
		e.tasksLock.Lock()
		task.Status = "cancelled"
		task.SpeedMBs = 0
		task.ActiveChunks = nil
		task.WritingChunks = nil
		task.RetryingChunks = nil
		task.StageDetail = "已由用户手动取消并回收资源"
		e.tasksLock.Unlock()
		return nil
	}

	if downloadErr != nil {
		_ = destFile.Close()
		_ = os.Remove(partPath)
		_ = os.Remove(metaPath)
		e.tasksLock.Lock()
		task.Status = "failed"
		task.Stage = StageFailed
		task.SpeedMBs = 0
		task.ActiveChunks = nil
		task.WritingChunks = nil
		task.RetryingChunks = nil
		task.Error = downloadErr.Error()
		e.tasksLock.Unlock()
		e.logTask(task, "下载失败: "+downloadErr.Error())
		return downloadErr
	}

	// 5. 进入落盘与哈希核验阶段，绝不提前虚假宣告完成！
	e.tasksLock.Lock()
	task.Stage = StageVerify
	task.StageDetail = "正在执行分片位图核验与磁盘物理刷盘..."
	e.tasksLock.Unlock()
	e.LogDebug("DOWNLOAD", fmt.Sprintf("分片拉取完毕 (%d 片)，核验刷盘: %s", len(seqs), node.Name))

	_ = destFile.Sync()
	_ = destFile.Close()

	// 严格核验：检查每一个分片 1..len(seqs) 是否均在 CompletedChunks 中，严禁任何空洞！
	e.tasksLock.RLock()
	doneSet := make(map[int]bool)
	for _, c := range task.CompletedChunks {
		doneSet[c] = true
	}
	e.tasksLock.RUnlock()

	var missingList []int
	for i := 1; i <= len(seqs); i++ {
		if !doneSet[i] {
			missingList = append(missingList, i)
		}
	}
	if len(missingList) > 0 {
		e.LogWarn("DOWNLOAD", fmt.Sprintf("完整性核验失败: 缺损 %d 片，保留断点 (%s)", len(missingList), node.Name))
		e.tasksLock.Lock()
		task.Status = "failed"
		task.Stage = StageFailed
		task.SpeedMBs = 0
		task.ActiveChunks = nil
		task.WritingChunks = nil
		task.RetryingChunks = nil
		task.FailedChunks = missingList
		task.Error = fmt.Sprintf("落盘完整性核验失败: 缺失 %d 个分片", len(missingList))
		e.tasksLock.Unlock()
		return fmt.Errorf("落盘完整性核验失败")
	}

	// 先行在 .part 上打上 .done 标记，确保即使重命名遇到 Windows 文件锁，也是绝对的完整文件状态
	_ = os.WriteFile(partPath+".done", []byte("1"), 0644)

	// 平滑重命名重试机制 (针对 Windows 预览播放器句柄占用的平滑重试)
	var rErr error
	for attempt := 0; attempt < 10; attempt++ {
		_ = os.Remove(destPath)
		rErr = os.Rename(partPath, destPath)
		if rErr == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	if rErr != nil {
		// 仅保留 partPath + ".done"，严禁给尚未落盘成功的 destPath 提前写 .done 导致后续秒开校验误判！
		e.LogInfo("DOWNLOAD", fmt.Sprintf("下载完成，待预览关闭后归档: %s", node.Name))
	} else {
		_ = os.Remove(partPath + ".done")
		_ = os.Remove(partPath + ".meta")
		_ = os.WriteFile(destPath+".done", []byte("1"), 0644)
	}

	e.tasksLock.Lock()
	task.Stage = StageCompleted
	task.StageDetail = "✔ 落盘校验完毕，文件已就绪"
	task.Status = "completed"
	task.ActiveChunks = nil
	task.WritingChunks = nil
	task.RetryingChunks = nil
	task.FailedChunks = nil
	task.Transferred = task.TotalSize
	task.ProgressPct = 100.0
	task.SpeedMBs = 0
	task.ElapsedSec = time.Since(startTime).Seconds()
	e.tasksLock.Unlock()
	e.logTask(task, fmt.Sprintf("下载完成: %s", destPath))
	return nil
}

func (e *StorageEngine) DownloadFileStream(node FileNode, destPath string, progressCb func(float64)) error {
	destFile, err := os.Create(destPath)
	if err != nil {
		e.LogError("DOWNLOAD", fmt.Sprintf("创建本地文件失败: %v", err))
		return err
	}
	defer destFile.Close()

	e.LogDebug("DOWNLOAD", fmt.Sprintf("开始流式下载: %s (ID=%s, %s)", node.Name, node.ID, formatBytes(node.Size)))

	// 全盘报头精确逐字比对定位（ResolveChunkLayoutForNode 已按分片序号 1..N 严格排重对齐，不依赖 X-Drive-Meta 即可正确组装 HTTP 与分享分片）
	var seqs []uint32
	var missingParts []int
	headers, hErr := e.imapClient.FetchAllHeadersFast()
	if hErr == nil {
		seqs, _, _, missingParts = e.ResolveChunkLayoutForNode(&node, headers)
	}
	if hErr != nil || len(seqs) == 0 || len(missingParts) > 0 {
		_ = destFile.Close()
		_ = os.Remove(destPath)
		if hErr != nil {
			return fmt.Errorf("读取云端分片列表失败: %w", hErr)
		}
		if len(missingParts) > 0 {
			return fmt.Errorf("云端分片不完整，缺失分片 %v (%s)", missingParts, node.Name)
		}
		e.LogError("DOWNLOAD", fmt.Sprintf("未找到文件分片: %s (ID=%s)", node.Name, node.ID))
		return fmt.Errorf("未能从云端定位文件 %s 的切片邮件 (ID: %s)", node.Name, node.ID)
	}

	// 按已对齐的 1..N 顺序直接流式解密落盘，避免在内存中同时缓存整个大文件且免疫 HTTP/分享分片缺少 X-Drive-Meta 头导致的乱序损坏
	for i, seq := range seqs {
		rawMsg, err := e.imapClient.FetchRawMessageBody(seq)
		if err != nil {
			_ = destFile.Close()
			_ = os.Remove(destPath)
			e.LogError("DOWNLOAD", fmt.Sprintf("拉取分片 #%d (seq=%d) 失败: %v", i+1, seq, err))
			return err
		}

		encAttachment := extractAttachmentFromMIME(rawMsg)
		plain, err := e.DecryptNodeData(encAttachment, &node)
		if err != nil {
			_ = destFile.Close()
			_ = os.Remove(destPath)
			e.LogError("DOWNLOAD", fmt.Sprintf("分片 #%d 解密校验失败: %v", i+1, err))
			return fmt.Errorf("分片 #%d 解密失败: %w", i+1, err)
		}

		// 内存自适应解压还原（解压失败绝不静默落盘损坏数据）
		decompressed, decErr := decompressDeflateStream(plain)
		if decErr != nil {
			_ = destFile.Close()
			_ = os.Remove(destPath)
			e.LogError("DOWNLOAD", fmt.Sprintf("分片 #%d 解压失败: %v", i+1, decErr))
			return fmt.Errorf("分片 #%d 解压失败: %w", i+1, decErr)
		}
		if _, err := destFile.Write(decompressed); err != nil {
			_ = destFile.Close()
			_ = os.Remove(destPath)
			return err
		}
		if progressCb != nil {
			progressCb(float64(i+1) / float64(len(seqs)) * 100.0)
		}
	}

	e.LogDebug("DOWNLOAD", fmt.Sprintf("流式下载完成: %s", node.Name))
	return nil
}

// DownloadFolderAsZip 文件夹打包 ZIP 下载支持（严格传播子文件失败，绝不产出静默缺文件的假完整 ZIP）
func (e *StorageEngine) DownloadFolderAsZip(folderNode FileNode, destZipPath string) error {
	return e.DownloadFolderAsZipWithTask(nil, folderNode, destZipPath)
}

// DownloadFolderAsZipWithTask 文件夹打包 ZIP 下载支持，并按子文件实时上报传输任务进度
func (e *StorageEngine) DownloadFolderAsZipWithTask(task *TransferTask, folderNode FileNode, destZipPath string) error {
	zipFile, err := os.Create(destZipPath)
	if err != nil {
		return err
	}
	cleanupOnErr := func() {
		_ = zipFile.Close()
		_ = os.Remove(destZipPath)
	}

	zipWriter := zip.NewWriter(zipFile)

	e.indexLock.RLock()
	prefix := folderNode.VirtualPath + "/"
	var subFiles []FileNode
	var totalBytes int64
	for p, f := range e.masterIndex.Files {
		if strings.HasPrefix(p, prefix) && !f.IsDir {
			subFiles = append(subFiles, f)
			totalBytes += f.Size
		}
	}
	e.indexLock.RUnlock()

	sort.Slice(subFiles, func(i, j int) bool {
		return subFiles[i].VirtualPath < subFiles[j].VirtualPath
	})

	startTime := time.Now()
	totalUnits := len(subFiles)
	if totalUnits <= 0 {
		totalUnits = 1
	}
	if task != nil {
		e.tasksLock.Lock()
		task.TotalSize = totalBytes
		task.TotalChunks = totalUnits
		task.CompletedChunks = nil
		task.ActiveChunks = nil
		task.WritingChunks = nil
		task.RetryingChunks = nil
		task.FailedChunks = nil
		task.Stage = StageDownloading
		task.StageDetail = fmt.Sprintf("准备打包下载文件夹 (%d 个文件)...", len(subFiles))
		e.tasksLock.Unlock()
	}

	_ = os.MkdirAll("temp", 0755)
	var doneBytes int64
	for idx, sf := range subFiles {
		unitIdx := idx + 1
		if task != nil {
			for task.Status == "paused" {
				e.tasksLock.Lock()
				task.SpeedMBs = 0
				e.tasksLock.Unlock()
				time.Sleep(200 * time.Millisecond)
			}
			if task.Status == "cancelled" {
				_ = zipWriter.Close()
				cleanupOnErr()
				e.tasksLock.Lock()
				task.ActiveChunks = nil
				task.WritingChunks = nil
				task.RetryingChunks = nil
				task.SpeedMBs = 0
				e.tasksLock.Unlock()
				return nil
			}
		}
		relPath := sf.VirtualPath[len(prefix):]
		if sf.IsZipFolder && !strings.HasSuffix(strings.ToLower(relPath), ".zip") {
			relPath += ".zip"
		}
		if task != nil {
			e.tasksLock.Lock()
			task.CurrentChunk = unitIdx
			task.ActiveChunks = []int{unitIdx}
			task.WritingChunks = nil
			task.StageDetail = fmt.Sprintf("正在下载 [%d/%d] %s", unitIdx, len(subFiles), relPath)
			e.tasksLock.Unlock()
		}
		tempSingle := filepath.Join("temp", fmt.Sprintf("sub_%s_%d", sanitizeShareFileName(sf.ID), time.Now().UnixNano()))
		err := e.DownloadFileStream(sf, tempSingle, func(pct float64) {
			if task == nil {
				return
			}
			curDone := doneBytes + int64(float64(sf.Size)*pct/100.0)
			if totalBytes > 0 && curDone > totalBytes {
				curDone = totalBytes
			}
			e.tasksLock.Lock()
			task.Transferred = curDone
			if totalBytes > 0 {
				overall := float64(curDone) / float64(totalBytes) * 100.0
				if overall > 99.0 {
					overall = 99.0
				}
				task.ProgressPct = overall
			} else {
				overall := (float64(idx) + pct/100.0) / float64(totalUnits) * 100.0
				if overall > 99.0 {
					overall = 99.0
				}
				task.ProgressPct = overall
			}
			elapsed := time.Since(startTime).Seconds()
			if elapsed > 0 {
				task.ElapsedSec = elapsed
				task.SpeedMBs = (float64(curDone) / (1024 * 1024)) / elapsed
			}
			e.tasksLock.Unlock()
		})
		if err != nil {
			_ = os.Remove(tempSingle)
			_ = zipWriter.Close()
			cleanupOnErr()
			if task != nil {
				e.tasksLock.Lock()
				task.Status = "failed"
				task.Stage = StageFailed
				task.SpeedMBs = 0
				task.ActiveChunks = nil
				task.WritingChunks = nil
				task.FailedChunks = []int{unitIdx}
				task.Error = fmt.Sprintf("下载子文件 [%s] 失败: %v", relPath, err)
				e.tasksLock.Unlock()
			}
			return fmt.Errorf("下载子文件 [%s] 失败: %w", relPath, err)
		}
		if task != nil {
			e.tasksLock.Lock()
			task.ActiveChunks = nil
			task.WritingChunks = []int{unitIdx}
			task.StageDetail = fmt.Sprintf("正在打包写入 ZIP [%d/%d] %s", unitIdx, len(subFiles), relPath)
			e.tasksLock.Unlock()
		}
		srcF, oErr := os.Open(tempSingle)
		if oErr != nil {
			_ = os.Remove(tempSingle)
			_ = zipWriter.Close()
			cleanupOnErr()
			if task != nil {
				e.tasksLock.Lock()
				task.Status = "failed"
				task.Stage = StageFailed
				task.SpeedMBs = 0
				task.ActiveChunks = nil
				task.WritingChunks = nil
				task.FailedChunks = []int{unitIdx}
				task.Error = fmt.Sprintf("读取子文件 [%s] 失败: %v", relPath, oErr)
				e.tasksLock.Unlock()
			}
			return fmt.Errorf("读取子文件 [%s] 失败: %w", relPath, oErr)
		}
		w, cErr := zipWriter.Create(relPath)
		if cErr != nil {
			_ = srcF.Close()
			_ = os.Remove(tempSingle)
			_ = zipWriter.Close()
			cleanupOnErr()
			if task != nil {
				e.tasksLock.Lock()
				task.Status = "failed"
				task.Stage = StageFailed
				task.SpeedMBs = 0
				task.ActiveChunks = nil
				task.WritingChunks = nil
				task.FailedChunks = []int{unitIdx}
				task.Error = fmt.Sprintf("写入 ZIP 条目 [%s] 失败: %v", relPath, cErr)
				e.tasksLock.Unlock()
			}
			return fmt.Errorf("写入 ZIP 条目 [%s] 失败: %w", relPath, cErr)
		}
		_, cpErr := io.Copy(w, srcF)
		_ = srcF.Close()
		_ = os.Remove(tempSingle)
		if cpErr != nil {
			_ = zipWriter.Close()
			cleanupOnErr()
			if task != nil {
				e.tasksLock.Lock()
				task.Status = "failed"
				task.Stage = StageFailed
				task.SpeedMBs = 0
				task.ActiveChunks = nil
				task.WritingChunks = nil
				task.FailedChunks = []int{unitIdx}
				task.Error = fmt.Sprintf("打包子文件 [%s] 失败: %v", relPath, cpErr)
				e.tasksLock.Unlock()
			}
			return fmt.Errorf("打包子文件 [%s] 失败: %w", relPath, cpErr)
		}
		doneBytes += sf.Size
		if task != nil {
			e.tasksLock.Lock()
			task.WritingChunks = nil
			task.CompletedChunks = addUniqueSortedInt(task.CompletedChunks, unitIdx)
			task.Transferred = doneBytes
			if totalBytes > 0 {
				overall := float64(doneBytes) / float64(totalBytes) * 100.0
				if overall > 99.0 && unitIdx < len(subFiles) {
					overall = 99.0
				}
				task.ProgressPct = overall
			} else {
				task.ProgressPct = float64(unitIdx) / float64(totalUnits) * 100.0
			}
			e.tasksLock.Unlock()
		}
	}

	if err := zipWriter.Close(); err != nil {
		cleanupOnErr()
		if task != nil {
			e.tasksLock.Lock()
			task.Status = "failed"
			task.Stage = StageFailed
			task.SpeedMBs = 0
			task.ActiveChunks = nil
			task.WritingChunks = nil
			task.Error = "归档 ZIP 写入收尾失败: " + err.Error()
			e.tasksLock.Unlock()
		}
		return err
	}
	if err := zipFile.Close(); err != nil {
		cleanupOnErr()
		if task != nil {
			e.tasksLock.Lock()
			task.Status = "failed"
			task.Stage = StageFailed
			task.SpeedMBs = 0
			task.ActiveChunks = nil
			task.WritingChunks = nil
			task.Error = "归档 ZIP 文件落盘关闭失败: " + err.Error()
			e.tasksLock.Unlock()
		}
		return err
	}
	if task != nil {
		allDone := make([]int, totalUnits)
		for i := 0; i < totalUnits; i++ {
			allDone[i] = i + 1
		}
		e.tasksLock.Lock()
		task.CompletedChunks = allDone
		task.ActiveChunks = nil
		task.WritingChunks = nil
		task.RetryingChunks = nil
		task.FailedChunks = nil
		task.Transferred = totalBytes
		task.ProgressPct = 100.0
		task.SpeedMBs = 0
		task.Stage = StageCompleted
		task.StageDetail = "✔ 文件夹打包下载完成"
		task.Status = "completed"
		task.ElapsedSec = time.Since(startTime).Seconds()
		e.tasksLock.Unlock()
	}
	return nil
}

// LoadThumbnailsFromCloud (兼容旧版格式)：从云端加载历史遗留的独立缩略图分卷邮件 [QMD:THUMB]
// LoadThumbnailsFromCloud 兼容旧版：从历史专属缩略图分卷拉取缩略图
func (e *StorageEngine) LoadThumbnailsFromCloud() {
	headers, err := e.imapClient.FetchAllHeadersFast()
	if err != nil {
		return
	}
	e.loadThumbnailsFromHeaders(headers)
}

// loadThumbnailsFromHeaders 复用已拉取的邮件头加载历史缩略图分卷，避免启动时重复执行全量 FETCH 1:*
func (e *StorageEngine) loadThumbnailsFromHeaders(headers []MailHeaderSummary) {
	var thumbSeqs []uint32
	for _, h := range headers {
		if strings.HasPrefix(h.Subject, "[QMD:THUMB]|") {
			thumbSeqs = append(thumbSeqs, h.SeqNum)
		}
	}
	if len(thumbSeqs) == 0 {
		return
	}

	e.thumbLock.Lock()
	defer e.thumbLock.Unlock()

	count := 0
	for _, seq := range thumbSeqs {
		rawMsg, err := e.imapClient.FetchRawMessageBody(seq)
		if err != nil {
			continue
		}
		encData := extractAttachmentFromMIME(rawMsg)
		if plainJSON, err := e.DecryptData(encData); err == nil {
			var volMap map[string]string
			if json.Unmarshal(plainJSON, &volMap) == nil {
				for fid, tb := range volMap {
					e.thumbCache[fid] = tb
					count++
				}
			}
		}
	}
	if count > 0 {
		e.LogDebug("THUMB", fmt.Sprintf("已加载云端缩略图 %d 张", count))
	}
}

// SaveThumbnailToVolume (兼容旧版格式)：将缩略图存入独立缩略图分卷并同步至云端专属邮件
func (e *StorageEngine) SaveThumbnailToVolume(fileID, thumbBase64 string) error {
	if thumbBase64 == "" {
		return nil
	}

	e.thumbLock.Lock()
	e.thumbCache[fileID] = thumbBase64
	currentVol := e.masterIndex.ActiveThumb
	if currentVol == "" {
		currentVol = "01"
		e.masterIndex.ActiveThumb = currentVol
	}

	volMap := make(map[string]string)
	for fid, tb := range e.thumbCache {
		volMap[fid] = tb
	}
	e.thumbLock.Unlock()

	data, err := json.Marshal(volMap)
	if err != nil {
		return err
	}

	maxBytes := GlobalConfig.ChunkSizeBytes
	if maxBytes <= 0 {
		maxBytes = 52428799
	}

	if int64(len(data)) >= maxBytes {
		curVolNum, _ := strconv.Atoi(currentVol)
		newVol := fmt.Sprintf("%02d", curVolNum+1)
		e.indexLock.Lock()
		e.masterIndex.ActiveThumb = newVol
		e.indexLock.Unlock()
		e.LogDebug("THUMB", fmt.Sprintf("缩略图分卷 vol_%s 已满(%s)，新建 vol_%s", currentVol, formatBytes(int64(len(data))), newVol))
		currentVol = newVol
		volMap = map[string]string{fileID: thumbBase64}
		data, _ = json.Marshal(volMap)
	}

	encData, err := e.EncryptData(data)
	if err != nil {
		return err
	}

	subject := fmt.Sprintf("[QMD:THUMB]|vol_%s|%d", currentVol, time.Now().Unix())
	meta := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`{"vol":"%s","count":%d}`, currentVol, len(volMap))))
	mimeData := e.BuildMIMEMessage(subject, meta, fmt.Sprintf("thumb_vol_%s.dat", currentVol), encData)

	if err := e.imapClient.AppendDirectMessage(GlobalConfig.StorageFolder, subject, meta, mimeData); err != nil {
		e.LogError("THUMB", fmt.Sprintf("写入云端缩略图分卷失败: %v", err))
		return err
	}

	time.Sleep(200 * time.Millisecond)
	headers, _ := e.imapClient.FetchAllHeadersFast()
	var oldVolSeqs []uint32
	prefix := fmt.Sprintf("[QMD:THUMB]|vol_%s|", currentVol)
	for _, h := range headers {
		if strings.HasPrefix(h.Subject, prefix) {
			oldVolSeqs = append(oldVolSeqs, h.SeqNum)
		}
	}
	if len(oldVolSeqs) > 1 {
		toDelete := oldVolSeqs[:len(oldVolSeqs)-1]
		_ = e.imapClient.DeleteAndExpunge(toDelete)
	}

	e.LogDebug("THUMB", fmt.Sprintf("缩略图已同步至 vol_%s", currentVol))
	return nil
}

// InitOrLoadCloudIndex 纯云端拉取主索引：精准按最高版本拉取，绝不盲目归零，保留全部空文件夹与缩略图
func (e *StorageEngine) InitOrLoadCloudIndex() (bool, error) {
	if e == nil || e.imapClient == nil || !e.imapClient.IsConnected() {
		return false, fmt.Errorf("IMAP 未连接")
	}
	epoch := e.AccountEpoch()
	configLock.RLock()
	curBox := GlobalConfig.StorageFolder
	configLock.RUnlock()
	if curBox != "" {
		if err := e.imapClient.EnsureAndSelectFolder(curBox); err != nil {
			return false, fmt.Errorf("选区目录 [%s] 失败: %w", curBox, err)
		}
	}

	// 尾窗优先检索主索引（主索引每次提交都在目录最末尾，常规 <1s；若尾窗未命中则自动补扫前段，100% 零漏检）
	const indexTailWindow uint32 = 20
	totalMails := e.imapClient.SelectedExists()
	var tailStart uint32 = 1
	var tailEnd uint32 = 0
	if totalMails > 0 {
		tailEnd = uint32(totalMails)
		if uint32(totalMails) > indexTailWindow {
			tailStart = uint32(totalMails) - indexTailWindow + 1
		}
	}

	headers, hErr := e.imapClient.FetchSubjectsAndUIDsRange(tailStart, tailEnd)
	if hErr != nil {
		return false, fmt.Errorf("拉取云端邮件头失败，拒绝覆盖主索引: %w", hErr)
	}

	type IndexMail struct {
		SeqNum  uint32
		UID     uint32
		Version int64
		Ts      int64
	}
	collectIndexMails := func(list []MailHeaderSummary) []IndexMail {
		var found []IndexMail
		for _, h := range list {
			if strings.HasPrefix(h.Subject, "[QMD:INDEX]|") {
				parts := strings.Split(h.Subject, "|")
				var mailVer int64 = 0
				var mailTs int64 = 0
				if len(parts) >= 2 && strings.HasPrefix(parts[1], "v") {
					if v, err := strconv.ParseInt(parts[1][1:], 10, 64); err == nil {
						mailVer = v
					}
				}
				if len(parts) >= 3 {
					mailTs, _ = strconv.ParseInt(parts[2], 10, 64)
				}
				found = append(found, IndexMail{SeqNum: h.SeqNum, UID: h.UID, Version: mailVer, Ts: mailTs})
			}
		}
		return found
	}

	indexMails := collectIndexMails(headers)
	if len(indexMails) == 0 && tailStart > 1 {
		olderHeaders, oErr := e.imapClient.FetchSubjectsAndUIDsRange(1, tailStart-1)
		if oErr != nil {
			return false, fmt.Errorf("补扫历史邮件头失败，拒绝覆盖主索引: %w", oErr)
		}
		headers = append(olderHeaders, headers...)
		indexMails = collectIndexMails(headers)
	}

	if len(indexMails) > 0 {
		sort.Slice(indexMails, func(i, j int) bool {
			if indexMails[i].Version != indexMails[j].Version {
				return indexMails[i].Version > indexMails[j].Version
			}
			if indexMails[i].Ts != indexMails[j].Ts {
				return indexMails[i].Ts > indexMails[j].Ts
			}
			return indexMails[i].SeqNum > indexMails[j].SeqNum
		})
		bestSeq := indexMails[0].SeqNum
		rawMsg, fErr := e.imapClient.FetchRawMessageBody(bestSeq)
		if fErr != nil {
			return false, fmt.Errorf("拉取云端主索引 (v%d) 正文失败: %w", indexMails[0].Version, fErr)
		}
		encData := extractAttachmentFromMIME(rawMsg)
		plainJSON, dErr := e.DecryptData(encData)
		if dErr != nil {
			return false, fmt.Errorf("解密云端主索引 (v%d) 失败: %w", indexMails[0].Version, dErr)
		}
		var cloudIdx MasterIndex
		if uErr := json.Unmarshal(plainJSON, &cloudIdx); uErr != nil {
			return false, fmt.Errorf("解析云端主索引 (v%d) JSON 失败: %w", indexMails[0].Version, uErr)
		}
		if cloudIdx.Files == nil {
			cloudIdx.Files = make(map[string]FileNode)
		}
		if cloudIdx.ThumbVolumes == nil {
			cloudIdx.ThumbVolumes = make(map[string]ThumbVolumeInfo)
		}

		if e.AccountEpoch() != epoch {
			return false, fmt.Errorf("账号已切换，放弃写入过期主索引")
		}

		e.indexLock.Lock()
		e.masterIndex = cloudIdx
		idxVerLog := e.masterIndex.Version
		idxFilesLog := len(e.masterIndex.Files)
		e.indexLock.Unlock()
		configLock.RLock()
		curFolderForCache := GlobalConfig.StorageFolder
		configLock.RUnlock()
		e.SetCachedFolderIndexForEpoch(epoch, curFolderForCache, cloneMasterIndex(cloudIdx))
		e.LogInfo("INDEX", fmt.Sprintf("同步主索引完成 (v%d, %d 项)", idxVerLog, idxFilesLog))
		go func(expectedEpoch int64) {
			if e.AccountEpoch() != expectedEpoch {
				return
			}
			if GlobalWebmailClient != nil && !GlobalWebmailClient.IsSessionValid() && !GlobalWebmailClient.IsChecking() {
				GlobalWebmailClient.SetChecking(true)
				cloudSess, err := e.LoadCloudSessionData()
				if err != nil {
					GlobalWebmailClient.SetChecking(false)
					e.LogInfo("WEBMAIL", fmt.Sprintf("启动未恢复云端会话: %v", err))
				} else if cloudSess != nil && cloudSess.Sid != "" && e.AccountEpoch() == expectedEpoch {
					GlobalWebmailClient.RestoreSessionData(cloudSess)
				} else {
					GlobalWebmailClient.SetChecking(false)
				}
			}
			time.Sleep(800 * time.Millisecond)
			if e.AccountEpoch() == expectedEpoch {
				e.PrewarmAllFolderIndexes()
			}
		}(epoch)

		// 清理历史残留多余的旧索引（按不可变 UID），确保唯一
		if len(indexMails) > 1 {
			var toDelUIDs []uint32
			var toDelSeqs []uint32
			for i := 1; i < len(indexMails); i++ {
				if indexMails[i].UID > 0 {
					toDelUIDs = append(toDelUIDs, indexMails[i].UID)
				} else {
					toDelSeqs = append(toDelSeqs, indexMails[i].SeqNum)
				}
			}
			if len(toDelUIDs) > 0 {
				_ = e.imapClient.DeleteAndExpungeByUIDs(curBox, toDelUIDs)
			} else if len(toDelSeqs) > 0 {
				_ = e.imapClient.DeleteAndExpunge(toDelSeqs)
			}
		}

		// 兼容旧版：复用本次已拉取的邮件头加载历史缩略图分卷，绝不再重复拉取全目录邮件头
		e.loadThumbnailsFromHeaders(headers)
		go func() {
			time.Sleep(2 * time.Second)
			e.AutoMigrateSharedFilesToReceivedFolder()
		}()
		return false, nil
	}

	// 检查邮箱是否有任何切片数据邮件（含分享分片 [QMD:SHARE:DATA]|），若 SEARCH 报错则直接返回错误，绝不误判清空！
	if curBox != "" {
		if err := e.imapClient.EnsureAndSelectFolder(curBox); err != nil {
			return false, fmt.Errorf("检查数据分片前选区目录失败: %w", err)
		}
	}
	dataSeqs, dsErr := e.imapClient.SearchMessageSeqs(`SUBJECT "[QMD:DATA]|"`)
	if dsErr != nil {
		return false, fmt.Errorf("检索云端数据分片失败，中止初始化空索引: %w", dsErr)
	}
	shareDataSeqs, ssErr := e.imapClient.SearchMessageSeqs(`SUBJECT "[QMD:SHARE:DATA]|"`)
	if ssErr != nil {
		return false, fmt.Errorf("检索云端分享分片失败，中止初始化空索引: %w", ssErr)
	}
	if len(dataSeqs) > 0 || len(shareDataSeqs) > 0 {
		e.LogWarn("INDEX", "检测到云端存有数据但索引尚未同步，保留本地状态避免覆盖")
		return false, fmt.Errorf("云端主索引加载中，请稍候")
	}

	// 只有云端完全是空邮箱、且没有任何数据时，才初始化首个版本
	if e.AccountEpoch() != epoch {
		return false, fmt.Errorf("账号已切换，中止初始化空索引")
	}
	e.LogInfo("INDEX", "初始化新空间主索引")
	e.indexLock.Lock()
	e.masterIndex = MasterIndex{
		Version:      1,
		NextSeq:      "0000000001",
		LastUpdated:  time.Now(),
		Files:        make(map[string]FileNode),
		ThumbVolumes: make(map[string]ThumbVolumeInfo),
		ActiveThumb:  "01",
	}
	initCopy := cloneMasterIndex(e.masterIndex)
	e.indexLock.Unlock()
	configLock.RLock()
	curEmptyFolder := GlobalConfig.StorageFolder
	configLock.RUnlock()
	e.SetCachedFolderIndexForEpoch(epoch, curEmptyFolder, initCopy)

	// 全新空间同样尝试快速拉取当前账号已有的云端会话，优先恢复后再预热
	go func(expectedEpoch int64) {
		if e.AccountEpoch() != expectedEpoch {
			return
		}
		if GlobalWebmailClient != nil && !GlobalWebmailClient.IsSessionValid() && !GlobalWebmailClient.IsChecking() {
			GlobalWebmailClient.SetChecking(true)
			cloudSess, err := e.LoadCloudSessionData()
			if err != nil {
				GlobalWebmailClient.SetChecking(false)
				e.LogInfo("WEBMAIL", fmt.Sprintf("空空间未恢复云端会话: %v", err))
			} else if cloudSess != nil && cloudSess.Sid != "" && e.AccountEpoch() == expectedEpoch {
				GlobalWebmailClient.RestoreSessionData(cloudSess)
			} else {
				GlobalWebmailClient.SetChecking(false)
			}
		}
		time.Sleep(800 * time.Millisecond)
		if e.AccountEpoch() == expectedEpoch {
			e.PrewarmAllFolderIndexes()
		}
	}(epoch)

	return true, e.SyncMasterIndexToCloud()
}

func cloneMasterIndex(src MasterIndex) MasterIndex {
	dst := src
	dst.Files = make(map[string]FileNode, len(src.Files))
	for k, v := range src.Files {
		dst.Files[k] = v
	}
	dst.ThumbVolumes = make(map[string]ThumbVolumeInfo, len(src.ThumbVolumes))
	for k, v := range src.ThumbVolumes {
		dst.ThumbVolumes[k] = v
	}
	return dst
}

func (e *StorageEngine) AccountEpoch() int64 {
	if e == nil {
		return 0
	}
	return e.accountEpoch.Load()
}

// ClearFolderIndexCache 清空所有隔离空间的内存索引缓存（切换账号时必须调用，杜绝跨账号索引串用）
func (e *StorageEngine) ClearFolderIndexCache() {
	if e == nil {
		return
	}
	e.folderCacheMu.Lock()
	e.folderIndexCache = make(map[string]MasterIndex)
	e.folderCacheRev++
	e.folderCacheMu.Unlock()
}

// ResetForAccountSwitch 切换账号前递增账号代数并清空所有与旧账号绑定的内存索引、缓存与缩略图
func (e *StorageEngine) ResetForAccountSwitch() int64 {
	if e == nil {
		return 0
	}
	newEpoch := e.accountEpoch.Add(1)

	e.folderCacheMu.Lock()
	e.folderIndexCache = make(map[string]MasterIndex)
	e.folderCacheRev++
	e.folderCacheMu.Unlock()

	e.indexLock.Lock()
	e.masterIndex = MasterIndex{
		Version:      0,
		NextSeq:      "0000000001",
		LastUpdated:  time.Now(),
		Files:        make(map[string]FileNode),
		ThumbVolumes: make(map[string]ThumbVolumeInfo),
		ActiveThumb:  "01",
	}
	e.indexLock.Unlock()

	e.ClearMemThumbs()
	e.CancelDebounceSync()
	e.CancelPendingCloudConfigSync()
	e.CloseThumbClientAndClearCache()
	return newEpoch
}

// HasActiveTransferTasks 检查是否存在正在运行或已暂停的传输任务（切号防中断与防跨号串写保护）
func (e *StorageEngine) HasActiveTransferTasks() (bool, int) {
	if e == nil {
		return false, 0
	}
	e.tasksLock.RLock()
	defer e.tasksLock.RUnlock()
	activeCount := 0
	for _, t := range e.tasks {
		if t != nil && (t.Status == "running" || t.Status == "paused") {
			activeCount++
		}
	}
	return activeCount > 0, activeCount
}

func (e *StorageEngine) SetCachedFolderIndex(folder string, idx MasterIndex) {
	e.SetCachedFolderIndexForEpoch(e.AccountEpoch(), folder, idx)
}

func (e *StorageEngine) SetCachedFolderIndexForEpoch(expectedEpoch int64, folder string, idx MasterIndex) {
	key := ToCanonicalFolder(strings.TrimSpace(folder))
	if key == "" {
		return
	}
	e.folderCacheMu.Lock()
	if e.accountEpoch.Load() != expectedEpoch {
		e.folderCacheMu.Unlock()
		return
	}
	if e.folderIndexCache == nil {
		e.folderIndexCache = make(map[string]MasterIndex)
	}
	e.folderIndexCache[key] = cloneMasterIndex(idx)
	e.folderCacheRev++
	e.folderCacheMu.Unlock()
}

func (e *StorageEngine) GetCachedFolderIndex(folder string) (MasterIndex, bool) {
	key := ToCanonicalFolder(strings.TrimSpace(folder))
	if key == "" {
		return MasterIndex{}, false
	}
	e.folderCacheMu.RLock()
	idx, ok := e.folderIndexCache[key]
	e.folderCacheMu.RUnlock()
	if !ok {
		return MasterIndex{}, false
	}
	return cloneMasterIndex(idx), true
}

func (e *StorageEngine) DeleteCachedFolderIndex(folder string) {
	key := ToCanonicalFolder(strings.TrimSpace(folder))
	if key == "" {
		return
	}
	e.folderCacheMu.Lock()
	delete(e.folderIndexCache, key)
	e.folderCacheRev++
	e.folderCacheMu.Unlock()
}

func (e *StorageEngine) GetFolderCacheRev() int64 {
	e.folderCacheMu.RLock()
	rev := e.folderCacheRev
	e.folderCacheMu.RUnlock()
	return rev
}

func (e *StorageEngine) RenameCachedFolderIndex(oldFolder, newFolder string) {
	oldKey := ToCanonicalFolder(strings.TrimSpace(oldFolder))
	newKey := ToCanonicalFolder(strings.TrimSpace(newFolder))
	if oldKey == "" || newKey == "" {
		return
	}
	e.folderCacheMu.Lock()
	if idx, ok := e.folderIndexCache[oldKey]; ok {
		delete(e.folderIndexCache, oldKey)
		e.folderIndexCache[newKey] = idx
		e.folderCacheRev++
	}
	e.folderCacheMu.Unlock()
}

// PrewarmAllFolderIndexes 登录后后台静默预热其余所有隔离空间的云端索引，切换与移动/复制秒开
func (e *StorageEngine) PrewarmAllFolderIndexes() {
	cfgSnap := GetConfigSnapshot()
	if !cfgSnap.IsConfigured() || e.imapClient == nil {
		return
	}
	epoch := e.AccountEpoch()
	e.prewarmMu.Lock()
	if e.prewarmActive && e.prewarmEpoch == epoch {
		e.prewarmMu.Unlock()
		return
	}
	e.prewarmActive = true
	e.prewarmEpoch = epoch
	e.prewarmMu.Unlock()
	defer func() {
		e.prewarmMu.Lock()
		if e.prewarmEpoch == epoch {
			e.prewarmActive = false
		}
		e.prewarmMu.Unlock()
	}()

	tempClient := NewIMAPClient(cfgSnap.IMAPServer, cfgSnap.Email, cfgSnap.IMAPAuthCode)
	if err := tempClient.Connect(); err != nil {
		return
	}
	defer tempClient.Close()

	if e.AccountEpoch() != epoch {
		return
	}

	qmdList, err := tempClient.ListQMDFolders()
	if err != nil || len(qmdList) == 0 {
		return
	}

	var pending []string
	for _, raw := range qmdList {
		canonical := decodeModifiedUTF7(raw)
		key := ToCanonicalFolder(canonical)
		if key == "" {
			continue
		}
		if _, ok := e.GetCachedFolderIndex(key); !ok {
			pending = append(pending, canonical)
		}
	}
	if len(pending) == 0 {
		return
	}

	loadedCount := 0
	for _, canonical := range pending {
		curSnap := GetConfigSnapshot()
		if e.AccountEpoch() != epoch || !curSnap.IsConfigured() {
			break
		}
		actualBox := tempClient.FindActualMailboxName(canonical)
		if err := tempClient.EnsureAndSelectFolder(actualBox); err != nil {
			continue
		}
		// 尾窗优先轻量扫描：先仅查末尾 20 封 SUBJECT+UID，未找到主索引再回退补查前段，避免多空间启动时全量拉取 1:* X-Drive-Meta
		const prewarmTailWindow uint32 = 20
		var headers []MailHeaderSummary
		var hErr error
		totalExists := tempClient.SelectedExists()
		if tempClient.IsSelectedMailboxEmpty() {
			headers = nil
		} else if totalExists > int(prewarmTailWindow) {
			tailStart := uint32(totalExists) - prewarmTailWindow + 1
			headers, hErr = tempClient.FetchSubjectsAndUIDsRange(tailStart, 0)
			if hErr == nil {
				foundIndexInTail := false
				for _, h := range headers {
					if strings.HasPrefix(h.Subject, "[QMD:INDEX]|") {
						foundIndexInTail = true
						break
					}
				}
				if !foundIndexInTail && tailStart > 1 {
					older, oErr := tempClient.FetchSubjectsAndUIDsRange(1, tailStart-1)
					if oErr != nil {
						hErr = oErr
					} else {
						headers = append(older, headers...)
					}
				}
			}
		} else {
			headers, hErr = tempClient.FetchSubjectsAndUIDsFast()
		}
		if hErr != nil {
			continue
		}
		var bestSeq uint32
		var bestVer int64 = -1
		var bestTs int64 = -1
		hasDataChunks := false
		for _, h := range headers {
			if strings.HasPrefix(h.Subject, "[QMD:DATA]|") || strings.HasPrefix(h.Subject, "[QMD:SHARE:DATA]|") {
				hasDataChunks = true
			}
			if strings.HasPrefix(h.Subject, "[QMD:INDEX]|") {
				parts := strings.Split(h.Subject, "|")
				var mailVer int64 = 0
				var mailTs int64 = 0
				if len(parts) >= 2 && strings.HasPrefix(parts[1], "v") {
					mailVer, _ = strconv.ParseInt(parts[1][1:], 10, 64)
				}
				if len(parts) >= 3 {
					mailTs, _ = strconv.ParseInt(parts[2], 10, 64)
				}
				if mailVer > bestVer || (mailVer == bestVer && (mailTs > bestTs || (mailTs == bestTs && h.SeqNum > bestSeq))) {
					bestVer = mailVer
					bestTs = mailTs
					bestSeq = h.SeqNum
				}
			}
		}
		if e.AccountEpoch() != epoch {
			break
		}
		if bestSeq > 0 {
			rawMsg, fErr := tempClient.FetchRawMessageBody(bestSeq)
			if fErr != nil || e.AccountEpoch() != epoch {
				continue
			}
			encData := extractAttachmentFromMIME(rawMsg)
			plainJSON, dErr := e.DecryptData(encData)
			if dErr != nil {
				e.LogWarn("INDEX", fmt.Sprintf("预热空间 [%s] 主索引解密失败，跳过缓存防止空索引覆写: %v", ToDisplayFolder(canonical), dErr))
				continue
			}
			var cloudIdx MasterIndex
			if uErr := json.Unmarshal(plainJSON, &cloudIdx); uErr != nil {
				e.LogWarn("INDEX", fmt.Sprintf("预热空间 [%s] 主索引解析失败，跳过缓存防止空索引覆写: %v", ToDisplayFolder(canonical), uErr))
				continue
			}
			if cloudIdx.Files == nil {
				cloudIdx.Files = make(map[string]FileNode)
			}
			e.SetCachedFolderIndexForEpoch(epoch, canonical, cloudIdx)
			loadedCount++
			continue
		}
		if e.AccountEpoch() != epoch {
			break
		}
		// 若云端无主索引但存在真实数据分片，严禁缓存假空 v1 索引，交由切入时 InitOrLoadCloudIndex 触发对账恢复
		if hasDataChunks {
			e.LogWarn("INDEX", fmt.Sprintf("预热空间 [%s] 缺少主索引但检测到数据分片，跳过空缓存", ToDisplayFolder(canonical)))
			continue
		}
		// 真正无索引且无分片的空空间才写入空索引缓存，避免切换和移动弹窗重复扫描
		e.SetCachedFolderIndexForEpoch(epoch, canonical, MasterIndex{
			Version:      1,
			NextSeq:      "0000000001",
			LastUpdated:  time.Now(),
			Files:        make(map[string]FileNode),
			ThumbVolumes: make(map[string]ThumbVolumeInfo),
			ActiveThumb:  "01",
		})
		loadedCount++
	}
	if loadedCount > 0 && e.AccountEpoch() == epoch {
		e.LogDebug("INDEX", fmt.Sprintf("已预加载 %d 个空间的云端索引", loadedCount))
	}
}

var cipherKeyMu sync.RWMutex

func (e *StorageEngine) UpdateCipherKey(email string) {
	hasher := sha256.New()
	hasher.Write([]byte("QQMailDrive-MasterKey-2026-Salt"))
	hasher.Write([]byte(email))
	sum := hasher.Sum(nil)
	cipherKeyMu.Lock()
	e.cipherKey = sum
	cipherKeyMu.Unlock()
}

func (e *StorageEngine) LogWithLevel(level LogLevel, module, msg string) {
	timeStr := time.Now().Format("15:04:05")
	entry := fmt.Sprintf("[%s] [%s] [%s] %s", timeStr, level, module, msg)
	const maxLogCap = 20000
	e.logsLock.Lock()
	e.globalLogs = append(e.globalLogs, entry)
	if len(e.globalLogs) > maxLogCap+2048 {
		compacted := make([]string, maxLogCap, maxLogCap+2048)
		copy(compacted, e.globalLogs[len(e.globalLogs)-maxLogCap:])
		e.globalLogs = compacted
	}
	e.structuredLogs = append(e.structuredLogs, LogEntry{
		Timestamp: time.Now(),
		TimeStr:   timeStr,
		Level:     level,
		Module:    module,
		Message:   msg,
	})
	if len(e.structuredLogs) > maxLogCap+2048 {
		compacted := make([]LogEntry, maxLogCap, maxLogCap+2048)
		copy(compacted, e.structuredLogs[len(e.structuredLogs)-maxLogCap:])
		e.structuredLogs = compacted
	}
	e.logsLock.Unlock()
}

func (e *StorageEngine) LogDebug(module, msg string) { e.LogWithLevel(LogLevelDebug, module, msg) }
func (e *StorageEngine) LogInfo(module, msg string)  { e.LogWithLevel(LogLevelInfo, module, msg) }
func (e *StorageEngine) LogWarn(module, msg string)  { e.LogWithLevel(LogLevelWarn, module, msg) }
func (e *StorageEngine) LogError(module, msg string) { e.LogWithLevel(LogLevelError, module, msg) }

func (e *StorageEngine) ClearLogs() {
	e.logsLock.Lock()
	e.globalLogs = nil
	e.structuredLogs = nil
	e.logsLock.Unlock()
}

func (e *StorageEngine) Log(msg string) {
	level := LogLevelInfo
	module := "SYSTEM"
	if strings.Contains(msg, "❌") || strings.Contains(msg, "失败") || strings.Contains(msg, "错误") {
		level = LogLevelError
	} else if strings.Contains(msg, "⚠️") || strings.Contains(msg, "超时") || strings.Contains(msg, "重试") {
		level = LogLevelWarn
	} else if strings.Contains(msg, "🔍") || strings.Contains(msg, "探针") || strings.Contains(msg, "TTFB") || strings.Contains(msg, "握手") {
		level = LogLevelDebug
	}

	if strings.Contains(msg, "IMAP") || strings.Contains(msg, "链路") || strings.Contains(msg, "连接池") {
		module = "IMAP"
	} else if strings.Contains(msg, "下载") || strings.Contains(msg, "拉取") || strings.Contains(msg, "落盘") {
		module = "DOWNLOAD"
	} else if strings.Contains(msg, "上传") || strings.Contains(msg, "切片") || strings.Contains(msg, "Deflate") {
		module = "UPLOAD"
	} else if strings.Contains(msg, "预览") || strings.Contains(msg, "推流") {
		module = "PREVIEW"
	} else if strings.Contains(msg, "索引") || strings.Contains(msg, "主索引") {
		module = "INDEX"
	}

	e.LogWithLevel(level, module, msg)
}

func (e *StorageEngine) GetGlobalLogs() []string {
	e.logsLock.RLock()
	defer e.logsLock.RUnlock()
	res := make([]string, len(e.globalLogs))
	copy(res, e.globalLogs)
	return res
}

func (e *StorageEngine) GetStructuredLogs(level LogLevel, module string, limit int) []LogEntry {
	e.logsLock.RLock()
	defer e.logsLock.RUnlock()
	var res []LogEntry
	for _, l := range e.structuredLogs {
		if level != "" && level != "ALL" && l.Level != level {
			continue
		}
		if module != "" && module != "ALL" && !strings.EqualFold(l.Module, module) {
			continue
		}
		res = append(res, l)
	}
	if limit > 0 && len(res) > limit {
		res = res[len(res)-limit:]
	}
	return res
}

func (e *StorageEngine) logTask(task *TransferTask, msg string) {
	level := LogLevelInfo
	module := "TRANSFER"
	if strings.Contains(msg, "❌") || strings.Contains(msg, "失败") {
		level = LogLevelError
	} else if strings.Contains(msg, "⚠️") || strings.Contains(msg, "重试") {
		level = LogLevelWarn
	} else if strings.Contains(msg, "🔍") || strings.Contains(msg, "探针") {
		level = LogLevelDebug
	}
	timeStr := time.Now().Format("15:04:05")
	taskName := ""
	if task != nil {
		e.tasksLock.Lock()
		if task.Type == "download" || task.Type == "preview" {
			module = "DOWNLOAD"
		} else if task.Type == "upload" {
			module = "UPLOAD"
		}
		entry := fmt.Sprintf("[%s] [%s] [%s] %s", timeStr, level, module, msg)
		task.Logs = append(task.Logs, entry)
		if len(task.Logs) > 100 {
			task.Logs = task.Logs[len(task.Logs)-100:]
		}
		taskName = task.FileName
		e.tasksLock.Unlock()
	}
	if taskName != "" {
		e.LogWithLevel(level, module, fmt.Sprintf("[%s] %s", taskName, msg))
	} else {
		e.LogWithLevel(level, module, msg)
	}
}

// indexCaseInsensitiveASCII 在不拷贝 67MB 原文的前提下零分配大小写无关查找 ASCII 报头标记
func indexCaseInsensitiveASCII(haystack, needleLower []byte) int {
	nLen := len(needleLower)
	if nLen == 0 || len(haystack) < nLen {
		return -1
	}
	limit := len(haystack) - nLen
	first := needleLower[0]
	for i := 0; i <= limit; i++ {
		c := haystack[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != first {
			continue
		}
		matched := true
		for j := 1; j < nLen; j++ {
			b := haystack[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != needleLower[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}

func hasPrefixCaseInsensitiveASCII(data, prefixLower []byte) bool {
	if len(data) < len(prefixLower) {
		return false
	}
	for i := 0; i < len(prefixLower); i++ {
		b := data[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != prefixLower[i] {
			return false
		}
	}
	return true
}

func extractAttachmentFromMIME(msg []byte) []byte {
	prefix := []byte("content-transfer-encoding:")
	b64Token := []byte("base64")
	magicBytes := []byte(MagicBytes)

	var candidates [][]byte
	searchPos := 0

	for searchPos < len(msg) {
		idx := indexCaseInsensitiveASCII(msg[searchPos:], prefix)
		if idx == -1 {
			break
		}
		actualIdx := searchPos + idx
		pos := actualIdx + len(prefix)
		for pos < len(msg) && (msg[pos] == ' ' || msg[pos] == '\t') {
			pos++
		}
		if hasPrefixCaseInsensitiveASCII(msg[pos:], b64Token) {
			sub := msg[pos:]
			sepIdx := bytes.Index(sub, []byte("\r\n\r\n"))
			sepLen := 4
			if sepIdx == -1 {
				sepIdx = bytes.Index(sub, []byte("\n\n"))
				sepLen = 2
			}
			if sepIdx != -1 {
				bodyStart := pos + sepIdx + sepLen
				if bodyStart < len(msg) {
					bodySub := msg[bodyStart:]
					rawB64 := bodySub
					nextAdvance := len(msg)
					if boundaryIdx := bytes.Index(bodySub, []byte("\n--")); boundaryIdx != -1 {
						rawB64 = bodySub[:boundaryIdx]
						nextAdvance = bodyStart + boundaryIdx + 1
					}

					// 优先零额外 67MB 拷贝直解（Go 标准库 base64.Decode 原生跳过 \r 和 \n）
					rawTrimmed := bytes.TrimSpace(rawB64)
					if len(rawTrimmed) > 0 {
						decoded := make([]byte, base64.StdEncoding.DecodedLen(len(rawTrimmed)))
						n, err := base64.StdEncoding.Decode(decoded, rawTrimmed)
						if err != nil {
							// 极少数脏字符兜底过滤
							cleanB64 := make([]byte, 0, len(rawTrimmed))
							for _, b := range rawTrimmed {
								if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '/' || b == '=' {
									cleanB64 = append(cleanB64, b)
								}
							}
							if len(cleanB64) > 0 {
								decoded = make([]byte, base64.StdEncoding.DecodedLen(len(cleanB64)))
								n, err = base64.StdEncoding.Decode(decoded, cleanB64)
							}
						}
						if err == nil && n > 0 {
							dec := decoded[:n]
							if !bytes.HasPrefix(dec, []byte(MagicThumbnailBytes)) {
								if bytes.HasPrefix(dec, magicBytes) {
									return dec
								}
								candidates = append(candidates, dec)
							}
						}
					}
					searchPos = nextAdvance
					continue
				}
			}
		}
		searchPos = pos + 6
	}

	var largest []byte
	for _, c := range candidates {
		if len(c) > len(largest) {
			largest = c
		}
	}
	return largest
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}


const sessionTargetFolder = "QMD_收到的文件"

// hasIsolatedIMAPCredentials 判断是否具备独立短连接所需的 IMAP 凭证（不依赖共享主连接当前是否在线）
func (e *StorageEngine) hasIsolatedIMAPCredentials() bool {
	if e == nil || e.imapClient == nil {
		return false
	}
	srv, em, code := e.imapClient.GetCredentials()
	return strings.TrimSpace(srv) != "" && strings.TrimSpace(em) != "" && strings.TrimSpace(code) != ""
}

// SaveCloudSession 兼容接口：仅保存 sid 时复用完整会话落云通道
func (e *StorageEngine) SaveCloudSession(sid string) error {
	return e.SaveCloudSessionData(PersistedWebmailSession{
		Version: 2,
		Sid:     sid,
		SavedAt: time.Now().Unix(),
	})
}

// SaveCloudSessionData 将当前有效 Webmail 完整会话（sid + 登录态 Cookie）以 AES-256 加密存入「收到的文件」系统专属邮件 [QMD:SESSION]
// 使用独立短连接，不依赖共享主连接在线状态、绝不切换主连接选区；先写新再删旧，防写入失败丢失旧会话
func (e *StorageEngine) SaveCloudSessionData(sess PersistedWebmailSession) error {
	rawPayload, err := MarshalPersistedSessionPayload(sess)
	if err != nil {
		return err
	}
	if !e.hasIsolatedIMAPCredentials() {
		return fmt.Errorf("IMAP 账号凭证未配置")
	}

	encData, err := e.EncryptData(rawPayload)
	if err != nil {
		return err
	}

	subject := fmt.Sprintf("[QMD:SESSION]|%d", time.Now().Unix())
	meta := base64.StdEncoding.EncodeToString([]byte(`{"type":"webmail_session","v":2}`))
	mimeData := e.BuildMIMEMessage(subject, meta, "session.dat", encData)

	isoCli := e.imapClient.NewIsolatedClient()
	if isoCli == nil {
		return fmt.Errorf("无法创建独立 IMAP 连接")
	}
	if err := isoCli.Connect(); err != nil {
		return err
	}
	defer isoCli.Close()

	if err := isoCli.EnsureAndSelectFolder(sessionTargetFolder); err != nil {
		e.LogError("SYSTEM", fmt.Sprintf("进入「收到的文件」失败: %v", err))
		return err
	}

	// 1. 先直接写入最新云端会话（不前置扫目录，毫秒级落云，即使扫码后立刻关闭 exe 也不会丢失）
	if err := isoCli.AppendDirectMessage(sessionTargetFolder, subject, meta, mimeData); err != nil {
		if strings.Contains(err.Error(), "OVERQUOTA") {
			e.LogWarn("WEBMAIL", "邮箱容量已满 (OVERQUOTA)，暂缓云端保存会话")
		}
		return err
	}

	e.LogInfo("WEBMAIL", fmt.Sprintf("Webmail 会话已同步至云端 (%s, Cookie=%d条)", subject, len(sess.Cookies)))

	// 2. 新会话安全落云后，后台异步清理旧会话邮件（严格按时间戳+UID 保留最新 1 封）
	go func() {
		cleanCli := e.imapClient.NewIsolatedClient()
		if cleanCli == nil || cleanCli.Connect() != nil {
			return
		}
		defer cleanCli.Close()
		if cleanCli.SelectFolderOnly(sessionTargetFolder) != nil {
			return
		}
		headers, hErr := cleanCli.FetchHeadersBySubjectPrefix("QMD:SESSION", "[QMD:SESSION]|")
		if hErr != nil || len(headers) <= 1 {
			return
		}
		type sessMail struct {
			ts  int64
			uid uint32
		}
		var list []sessMail
		for _, h := range headers {
			if strings.HasPrefix(h.Subject, "[QMD:SESSION]|") && h.UID > 0 {
				var ts int64
				parts := strings.Split(h.Subject, "|")
				if len(parts) >= 2 {
					ts, _ = strconv.ParseInt(parts[1], 10, 64)
				}
				list = append(list, sessMail{ts: ts, uid: h.UID})
			}
		}
		if len(list) <= 1 {
			return
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].ts != list[j].ts {
				return list[i].ts > list[j].ts
			}
			return list[i].uid > list[j].uid
		})
		var oldUIDs []uint32
		for i := 1; i < len(list); i++ {
			oldUIDs = append(oldUIDs, list[i].uid)
		}
		if len(oldUIDs) > 0 {
			_ = cleanCli.DeleteAndExpungeByUIDs(sessionTargetFolder, oldUIDs)
		}
	}()
	return nil
}

// LoadCloudSession 兼容接口：从云端读取会话并返回 sid
func (e *StorageEngine) LoadCloudSession() (string, error) {
	sess, err := e.LoadCloudSessionData()
	if err != nil || sess == nil {
		return "", err
	}
	return sess.Sid, nil
}

// LoadCloudSessionData 从系统专属「收到的文件」独立邮件 [QMD:SESSION] 中检索并解密恢复完整会话（尾窗优先 + 独立短连接）
func (e *StorageEngine) LoadCloudSessionData() (*PersistedWebmailSession, error) {
	if !e.hasIsolatedIMAPCredentials() {
		return nil, fmt.Errorf("IMAP 账号凭证未配置")
	}

	isoCli := e.imapClient.NewIsolatedClient()
	if isoCli == nil {
		return nil, fmt.Errorf("无法创建独立 IMAP 连接")
	}
	if err := isoCli.Connect(); err != nil {
		return nil, err
	}
	defer isoCli.Close()

	if err := isoCli.SelectFolderOnly(sessionTargetFolder); err != nil {
		return nil, err
	}

	latest, err := isoCli.FetchLatestBySubjectPrefixes([]string{"[QMD:SESSION]|"}, 20)
	if err != nil {
		return nil, err
	}
	targetHeader, ok := latest["[QMD:SESSION]|"]
	if !ok || targetHeader.SeqNum == 0 {
		return nil, fmt.Errorf("未在「收到的文件」中找到有效会话邮件")
	}

	rawMsg, err := isoCli.FetchRawMessageBody(targetHeader.SeqNum)
	if err != nil {
		return nil, err
	}

	encData := extractAttachmentFromMIME(rawMsg)
	plainBytes, err := e.DecryptData(encData)
	if err != nil {
		return nil, err
	}

	sess, err := ParsePersistedSessionPayload(plainBytes)
	if err != nil {
		return nil, err
	}

	e.LogInfo("WEBMAIL", fmt.Sprintf("已从云端读取 Webmail 会话 (%s, v%d, Cookie=%d条)", maskSidForLog(sess.Sid), sess.Version, len(sess.Cookies)))
	return sess, nil
}

// LoadCloudConfigAndSession 单次独立 IMAP 连接、单趟尾窗扫描同时拉取 [QMD:CONFIG] 与 [QMD:SESSION]，消除启动与切号时的二次重复扫目录
func (e *StorageEngine) LoadCloudConfigAndSession() (*CloudConfigData, *PersistedWebmailSession, error) {
	if !e.hasIsolatedIMAPCredentials() {
		return nil, nil, fmt.Errorf("IMAP 账号凭证未配置")
	}

	isoCli := e.imapClient.NewIsolatedClient()
	if isoCli == nil {
		return nil, nil, fmt.Errorf("无法创建独立 IMAP 连接")
	}
	if err := isoCli.Connect(); err != nil {
		return nil, nil, err
	}
	defer isoCli.Close()

	if err := isoCli.SelectFolderOnly(sessionTargetFolder); err != nil {
		return nil, nil, err
	}

	latest, err := isoCli.FetchLatestBySubjectPrefixes([]string{"[QMD:CONFIG]|", "[QMD:SESSION]|"}, 20)
	if err != nil {
		return nil, nil, err
	}

	var cloudCfg *CloudConfigData
	if cfgH, ok := latest["[QMD:CONFIG]|"]; ok && cfgH.SeqNum > 0 {
		if rawMsg, rErr := isoCli.FetchRawMessageBody(cfgH.SeqNum); rErr == nil {
			encData := extractAttachmentFromMIME(rawMsg)
			if plainBytes, dErr := e.DecryptData(encData); dErr == nil {
				var parsed CloudConfigData
				if json.Unmarshal(plainBytes, &parsed) == nil {
					cloudCfg = &parsed
					e.LogInfo("CONFIG", fmt.Sprintf("已拉取云端配置 (ts=%d, 分片=%dB, 并发=%d, 延时=%dms, 设备=%d)",
						parsed.UpdatedTime, parsed.ChunkSizeBytes, parsed.ChunkDownloadConcurrency, parsed.RequestDelayMS, len(parsed.DownloadDirs)))
				}
			}
		}
	}

	var cloudSess *PersistedWebmailSession
	if sessH, ok := latest["[QMD:SESSION]|"]; ok && sessH.SeqNum > 0 {
		if rawMsg, rErr := isoCli.FetchRawMessageBody(sessH.SeqNum); rErr == nil {
			encData := extractAttachmentFromMIME(rawMsg)
			if plainBytes, dErr := e.DecryptData(encData); dErr == nil {
				if parsed, pErr := ParsePersistedSessionPayload(plainBytes); pErr == nil {
					cloudSess = parsed
					e.LogInfo("WEBMAIL", fmt.Sprintf("已从云端读取 Webmail 会话 (%s, v%d, Cookie=%d条)", maskSidForLog(parsed.Sid), parsed.Version, len(parsed.Cookies)))
				}
			}
		}
	}

	return cloudCfg, cloudSess, nil
}

// DeleteCloudSession 清除「收到的文件」中的会话邮件（使用独立短连接 + UID 安全删除，不依赖主连接在线）
func (e *StorageEngine) DeleteCloudSession() {
	if !e.hasIsolatedIMAPCredentials() {
		return
	}

	isoCli := e.imapClient.NewIsolatedClient()
	if isoCli == nil || isoCli.Connect() != nil {
		return
	}
	defer isoCli.Close()

	if err := isoCli.SelectFolderOnly(sessionTargetFolder); err != nil {
		return
	}

	headers, err := isoCli.FetchHeadersBySubjectPrefix("QMD:SESSION", "[QMD:SESSION]|")
	if err != nil {
		return
	}
	var toDelUIDs []uint32
	var toDelSeqs []uint32
	for _, h := range headers {
		if strings.HasPrefix(h.Subject, "[QMD:SESSION]|") {
			if h.UID > 0 {
				toDelUIDs = append(toDelUIDs, h.UID)
			} else {
				toDelSeqs = append(toDelSeqs, h.SeqNum)
			}
		}
	}
	if len(toDelUIDs) > 0 {
		_ = isoCli.DeleteAndExpungeByUIDs(sessionTargetFolder, toDelUIDs)
		e.LogDebug("WEBMAIL", "已清除云端旧会话")
	} else if len(toDelSeqs) > 0 {
		_ = isoCli.DeleteAndExpunge(toDelSeqs)
		e.LogDebug("WEBMAIL", "已清除云端旧会话")
	}
}

// SaveCloudConfig 将所有网盘核心配置参数以 AES-256 加密存入「收到的文件」系统专属邮件 [QMD:CONFIG]
// 使用独立短连接并加单飞锁，绝不切换共享主 e.imapClient，杜绝并发互删配置邮件；先写新再按 UID 删旧
func (e *StorageEngine) SaveCloudConfig(cfg Config) error {
	if e == nil {
		return fmt.Errorf("存储引擎未就绪")
	}
	epoch := e.AccountEpoch()
	e.cloudCfgSyncMu.Lock()
	defer e.cloudCfgSyncMu.Unlock()

	if e.AccountEpoch() != epoch {
		return fmt.Errorf("账号已切换，中止旧账号云端配置同步")
	}
	if e.cloudCfgSaveHook != nil {
		return e.cloudCfgSaveHook(cfg)
	}
	if e.imapClient == nil || !e.imapClient.IsConnected() {
		return fmt.Errorf("IMAP 未连接")
	}

	cid := GetComputerID()
	downloadDirs := make(map[string]string)
	configLock.RLock()
	if GlobalConfig.DownloadDirs != nil {
		for k, v := range GlobalConfig.DownloadDirs {
			downloadDirs[k] = v
		}
	}
	configLock.RUnlock()

	if cfg.DownloadDirs != nil {
		for k, v := range cfg.DownloadDirs {
			if v != "" {
				downloadDirs[k] = v
			}
		}
	}
	if cfg.DownloadDir != "" {
		downloadDirs[cid] = cfg.DownloadDir
	}

	cloudData := CloudConfigData{
		Version:                  1,
		UpdatedTime:              time.Now().Unix(),
		UserNick:                 cfg.UserNick,
		StorageFolder:            cfg.StorageFolder,
		ChunkSizeBytes:           cfg.ChunkSizeBytes,
		ChunkDownloadConcurrency: cfg.ChunkDownloadConcurrency,
		HTTPDownloadConcurrency:  cfg.HTTPDownloadConcurrency,
		HTTPUploadConcurrency:    cfg.HTTPUploadConcurrency,
		RequestDelayMS:           cfg.RequestDelayMS,
		FolderUploadMode:         cfg.FolderUploadMode,
		ThumbSizePX:              cfg.ThumbSizePX,
		ThumbLocalCache:          cfg.ThumbLocalCache,
		SMTPServer:               cfg.SMTPServer,
		DownloadDirs:             downloadDirs,
	}

	rawJSON, err := json.Marshal(cloudData)
	if err != nil {
		return fmt.Errorf("序列化云端配置失败: %w", err)
	}

	encData, err := e.EncryptData(rawJSON)
	if err != nil {
		return fmt.Errorf("加密云端配置失败: %w", err)
	}

	subject := fmt.Sprintf("[QMD:CONFIG]|%d", time.Now().Unix())
	meta := base64.StdEncoding.EncodeToString([]byte(`{"type":"cloud_config"}`))
	mimeData := e.BuildMIMEMessage(subject, meta, "config.dat", encData)

	isoCli := e.imapClient.NewIsolatedClient()
	if isoCli == nil {
		return fmt.Errorf("无法创建独立 IMAP 连接")
	}
	if err := isoCli.Connect(); err != nil {
		return err
	}
	defer isoCli.Close()

	if err := isoCli.EnsureAndSelectFolder(sessionTargetFolder); err != nil {
		e.LogError("SYSTEM", fmt.Sprintf("进入「收到的文件」失败: %v", err))
		return err
	}

	var oldUIDs []uint32
	if headers, hErr := isoCli.FetchHeadersBySubjectPrefix("QMD:CONFIG", "[QMD:CONFIG]|"); hErr == nil {
		for _, h := range headers {
			if strings.HasPrefix(h.Subject, "[QMD:CONFIG]|") && h.UID > 0 {
				oldUIDs = append(oldUIDs, h.UID)
			}
		}
	}

	// 1. 先写入最新云端配置邮件
	if err := isoCli.AppendDirectMessage(sessionTargetFolder, subject, meta, mimeData); err != nil {
		if strings.Contains(err.Error(), "OVERQUOTA") {
			e.LogWarn("CONFIG", "本地配置已保存，但邮箱容量已满 (OVERQUOTA)，云端备份写入失败")
		} else {
			e.LogWarn("CONFIG", fmt.Sprintf("本地配置已保存，云端同步失败: %v", err))
		}
		return err
	}

	// 2. 新备份落盘后再按 UID 清理旧配置邮件
	if len(oldUIDs) > 0 {
		_ = isoCli.DeleteAndExpungeByUIDs(sessionTargetFolder, oldUIDs)
	}
	e.LogInfo("CONFIG", fmt.Sprintf("配置已同步至云端 (%s, 下载目录=%s)", subject, cfg.DownloadDir))
	return nil
}

// ScheduleSaveCloudConfig 防抖合并云端配置同步：连续切空间或修改配置仅合并为最后一次异步写入，避免与缩略图抢锁及并发互删
func (e *StorageEngine) ScheduleSaveCloudConfig(cfg Config, delay time.Duration) {
	if e == nil {
		return
	}
	if delay <= 0 {
		delay = cloudConfigSyncDelay
	}
	epoch := e.AccountEpoch()

	e.cloudCfgMu.Lock()
	defer e.cloudCfgMu.Unlock()

	if e.cloudCfgTimer != nil {
		e.cloudCfgTimer.Stop()
	}
	e.cloudCfgSnapshot = cfg
	e.cloudCfgEpoch = epoch
	e.cloudCfgPending = true
	e.cloudCfgTimer = time.AfterFunc(delay, func() {
		e.cloudCfgMu.Lock()
		if !e.cloudCfgPending || e.cloudCfgEpoch != epoch || e.AccountEpoch() != epoch {
			e.cloudCfgMu.Unlock()
			return
		}
		snap := e.cloudCfgSnapshot
		e.cloudCfgPending = false
		e.cloudCfgTimer = nil
		e.cloudCfgMu.Unlock()

		_ = e.SaveCloudConfig(snap)
	})
}

// CancelPendingCloudConfigSync 取消待发送的云端配置防抖任务（切号时调用，严防旧账号配置串写到新账号）
func (e *StorageEngine) CancelPendingCloudConfigSync() bool {
	if e == nil {
		return false
	}
	e.cloudCfgMu.Lock()
	defer e.cloudCfgMu.Unlock()

	hadPending := e.cloudCfgPending
	if e.cloudCfgTimer != nil {
		e.cloudCfgTimer.Stop()
		e.cloudCfgTimer = nil
	}
	e.cloudCfgPending = false
	return hadPending
}

// FlushCloudConfigSync 优雅退出时立即落盘尚未发出的防抖云端配置
func (e *StorageEngine) FlushCloudConfigSync() error {
	if e == nil {
		return nil
	}
	e.cloudCfgMu.Lock()
	if !e.cloudCfgPending {
		if e.cloudCfgTimer != nil {
			e.cloudCfgTimer.Stop()
			e.cloudCfgTimer = nil
		}
		e.cloudCfgMu.Unlock()
		return nil
	}
	snap := e.cloudCfgSnapshot
	expectedEpoch := e.cloudCfgEpoch
	e.cloudCfgPending = false
	if e.cloudCfgTimer != nil {
		e.cloudCfgTimer.Stop()
		e.cloudCfgTimer = nil
	}
	e.cloudCfgMu.Unlock()

	if e.AccountEpoch() != expectedEpoch {
		return nil
	}
	return e.SaveCloudConfig(snap)
}

// CloseThumbClient 立即关闭缩略图专用复用连接（空闲超时或程序退出时调用）
func (e *StorageEngine) CloseThumbClient() {
	if e == nil {
		return
	}
	if c := e.thumbClientRef.Swap(nil); c != nil {
		c.Interrupt()
	}
	e.thumbConnMu.Lock()
	defer e.thumbConnMu.Unlock()
	if e.thumbIdleTimer != nil {
		e.thumbIdleTimer.Stop()
		e.thumbIdleTimer = nil
	}
	if e.thumbClient != nil {
		e.thumbClient.Close()
		e.thumbClient = nil
		e.thumbClientEpoch = 0
	}
}

// CloseThumbClientAndClearCache 切号时强制断开旧缩略图连接并清空全部目录头与邮箱名缓存，杜绝跨号串用
func (e *StorageEngine) CloseThumbClientAndClearCache() {
	if e == nil {
		return
	}
	if c := e.thumbClientRef.Swap(nil); c != nil {
		c.Interrupt()
	}
	e.thumbConnMu.Lock()
	defer e.thumbConnMu.Unlock()
	if e.thumbIdleTimer != nil {
		e.thumbIdleTimer.Stop()
		e.thumbIdleTimer = nil
	}
	if e.thumbClient != nil {
		e.thumbClient.Close()
		e.thumbClient = nil
		e.thumbClientEpoch = 0
	}
	e.thumbHeadersCache = make(map[string]thumbHeaderCacheEntry)
	e.thumbReceivedBox = ""
	e.thumbReceivedEp = 0
}

func (e *StorageEngine) resetThumbIdleTimerLocked(cli *IMAPClient) {
	if e.thumbIdleTimer != nil {
		e.thumbIdleTimer.Stop()
	}
	e.thumbIdleTimer = time.AfterFunc(thumbClientIdleTimeout, func() {
		e.thumbConnMu.Lock()
		defer e.thumbConnMu.Unlock()
		if e.thumbClient != nil && e.thumbClient == cli {
			e.thumbClientRef.CompareAndSwap(cli, nil)
			e.thumbClient.Close()
			e.thumbClient = nil
			e.thumbClientEpoch = 0
			e.thumbIdleTimer = nil
		}
	})
}

func (e *StorageEngine) ensureThumbClientLocked(reqEpoch int64) (*IMAPClient, error) {
	if e.thumbClient != nil && e.thumbClient.IsConnected() && e.thumbClientEpoch == reqEpoch {
		return e.thumbClient, nil
	}
	if e.thumbClient != nil {
		e.thumbClientRef.CompareAndSwap(e.thumbClient, nil)
		e.thumbClient.Close()
		e.thumbClient = nil
		e.thumbClientEpoch = 0
	}
	if e.imapClient == nil {
		return nil, fmt.Errorf("IMAP 未初始化")
	}
	isoCli := e.imapClient.NewIsolatedClient()
	if isoCli == nil {
		return nil, fmt.Errorf("无法创建缩略图通道")
	}
	if err := isoCli.Connect(); err != nil {
		return nil, err
	}
	e.thumbClient = isoCli
	e.thumbClientEpoch = reqEpoch
	e.thumbClientRef.Store(isoCli)
	return isoCli, nil
}

func (e *StorageEngine) resolveThumbTargetBoxLocked(cli *IMAPClient, node *FileNode, reqEpoch int64) string {
	cfgSnap := GetConfigSnapshot()
	targetBox := cfgSnap.StorageFolder
	if node.IsSharedIn || node.ShareID != "" {
		if ToDisplayFolder(targetBox) == "收到的文件" && targetBox != "" {
			e.thumbReceivedBox = targetBox
			e.thumbReceivedEp = reqEpoch
			return targetBox
		}
		if e.thumbReceivedBox != "" && e.thumbReceivedEp == reqEpoch {
			return e.thumbReceivedBox
		}
		if recvBox := cli.FindActualMailboxName("收到的文件"); recvBox != "" {
			e.thumbReceivedBox = recvBox
			e.thumbReceivedEp = reqEpoch
			return recvBox
		}
		return "QMD_收到的文件"
	}
	return targetBox
}

func (e *StorageEngine) getThumbHeadersLocked(cli *IMAPClient, targetBox string, reqEpoch int64, forceRefresh bool) ([]MailHeaderSummary, bool, error) {
	if e.thumbHeadersCache == nil {
		e.thumbHeadersCache = make(map[string]thumbHeaderCacheEntry)
	}
	if !forceRefresh {
		if entry, ok := e.thumbHeadersCache[targetBox]; ok && entry.epoch == reqEpoch && time.Since(entry.fetchedAt) < thumbHeadersCacheTTL {
			return entry.headers, true, nil
		}
	}
	headers, err := cli.FetchAllHeadersFast()
	if err != nil {
		return nil, false, err
	}
	if e.AccountEpoch() == reqEpoch {
		e.thumbHeadersCache[targetBox] = thumbHeaderCacheEntry{
			headers:   headers,
			fetchedAt: time.Now(),
			epoch:     reqEpoch,
		}
	}
	return headers, false, nil
}

func (e *StorageEngine) locateFirstChunkSeqAndUID(node *FileNode, headers []MailHeaderSummary) (uint32, uint32) {
	seqs := e.LocateChunkSeqsForNode(node, headers)
	if len(seqs) == 0 {
		return 0, 0
	}
	firstSeq := seqs[0]
	for _, h := range headers {
		if h.SeqNum == firstSeq {
			return firstSeq, h.UID
		}
	}
	return firstSeq, 0
}

// FetchThumbnailForNode 使用单飞合并 + 专用复用长连接 + 目录头短时缓存 + UID 拉取缩略图，彻底消除并发建连与全目录重复扫描风暴
func (e *StorageEngine) FetchThumbnailForNode(node *FileNode) ThumbFetchResult {
	if e == nil || node == nil || node.IsDir {
		return ThumbFetchResult{StatusCode: 404, ErrMsg: "未找到媒体文件"}
	}

	// 1. 负向缓存速断 (0ms 瞬时阻断)
	if e.HasNoThumb(node.SHA256) {
		return ThumbFetchResult{StatusCode: 404, ErrMsg: "未找到缩略图数据", NotFound: true}
	}

	// 2. 正向缓存命中
	if cachedBytes, ok := e.GetCachedThumb(node.SHA256); ok && len(cachedBytes) > 0 {
		return ThumbFetchResult{Data: cachedBytes, StatusCode: 200}
	}

	// 3. 同文件并发单飞合并（同一 SHA256/路径并发请求只走一次云端通道）
	sfKey := node.SHA256
	if sfKey == "" {
		sfKey = node.VirtualPath
	}
	if sfKey == "" {
		sfKey = node.ID
	}

	e.thumbInflightMu.Lock()
	if e.thumbInflight == nil {
		e.thumbInflight = make(map[string]*thumbInflightCall)
	}
	if existing, ok := e.thumbInflight[sfKey]; ok {
		e.thumbInflightMu.Unlock()
		<-existing.done
		return existing.res
	}
	call := &thumbInflightCall{done: make(chan struct{})}
	e.thumbInflight[sfKey] = call
	e.thumbInflightMu.Unlock()

	defer func() {
		e.thumbInflightMu.Lock()
		delete(e.thumbInflight, sfKey)
		e.thumbInflightMu.Unlock()
		close(call.done)
	}()

	if e.thumbFetchHook != nil {
		call.res = e.thumbFetchHook(node)
		return call.res
	}

	call.res = e.fetchThumbnailOverSharedConn(node)
	return call.res
}

func (e *StorageEngine) fetchThumbnailOverSharedConn(node *FileNode) ThumbFetchResult {
	if e.imapClient == nil || !e.imapClient.IsConnected() {
		return ThumbFetchResult{StatusCode: 503, ErrMsg: "云端连接未就绪"}
	}

	reqEpoch := e.AccountEpoch()
	e.thumbConnMu.Lock()
	defer e.thumbConnMu.Unlock()

	// 排队获取锁后二次检查缓存，避免重复回源
	if e.HasNoThumb(node.SHA256) {
		return ThumbFetchResult{StatusCode: 404, ErrMsg: "未找到缩略图数据", NotFound: true}
	}
	if cachedBytes, ok := e.GetCachedThumb(node.SHA256); ok && len(cachedBytes) > 0 {
		return ThumbFetchResult{Data: cachedBytes, StatusCode: 200}
	}
	if e.AccountEpoch() != reqEpoch {
		return ThumbFetchResult{StatusCode: 503, ErrMsg: "账号已切换"}
	}

	if e.thumbIdleTimer != nil {
		e.thumbIdleTimer.Stop()
		e.thumbIdleTimer = nil
	}

	cli, err := e.ensureThumbClientLocked(reqEpoch)
	if err != nil {
		return ThumbFetchResult{StatusCode: 503, ErrMsg: "云端缩略图通道暂不可用"}
	}
	defer func() {
		if e.thumbClient != nil {
			e.resetThumbIdleTimerLocked(e.thumbClient)
		}
	}()

	targetBox := e.resolveThumbTargetBoxLocked(cli, node, reqEpoch)
	if targetBox != "" {
		if err := cli.SelectFolderOnly(targetBox); err != nil {
			// 若复用连接已静默断开，重建一次再试
			e.thumbClientRef.CompareAndSwap(cli, nil)
			cli.Close()
			e.thumbClient = nil
			e.thumbClientEpoch = 0
			cli, err = e.ensureThumbClientLocked(reqEpoch)
			if err != nil {
				return ThumbFetchResult{StatusCode: 503, ErrMsg: "云端缩略图通道暂不可用"}
			}
			if err := cli.SelectFolderOnly(targetBox); err != nil {
				return ThumbFetchResult{StatusCode: 503, ErrMsg: "目标空间暂不可访问"}
			}
		}
	}

	e.LogDebug("THUMB", fmt.Sprintf("拉取云端缩略图: %s", node.Name))

	headers, fromCache, err := e.getThumbHeadersLocked(cli, targetBox, reqEpoch, false)
	if err != nil {
		e.LogWarn("THUMB", fmt.Sprintf("缩略图读取目录失败 [%s]: %v", node.Name, err))
		return ThumbFetchResult{StatusCode: 500, ErrMsg: "读取邮件列表失败"}
	}

	firstSeq, firstUID := e.locateFirstChunkSeqAndUID(node, headers)
	if firstSeq == 0 && fromCache {
		// 缓存头未命中（可能是刚导入的新分享或刚上传的文件），强制刷新一次头缓存兜底
		if freshHeaders, _, freshErr := e.getThumbHeadersLocked(cli, targetBox, reqEpoch, true); freshErr == nil {
			headers = freshHeaders
			firstSeq, firstUID = e.locateFirstChunkSeqAndUID(node, headers)
		}
	}
	if firstSeq == 0 {
		e.LogDebug("THUMB", fmt.Sprintf("未找到缩略图源邮件 [%s]", node.Name))
		if e.AccountEpoch() == reqEpoch {
			e.MarkNoThumb(node.SHA256)
		}
		return ThumbFetchResult{StatusCode: 404, ErrMsg: "未找到分片邮件", NotFound: true}
	}

	var encThumb []byte
	var partFetchHadError bool
	for _, partID := range []string{"1", "1.2", "1.1"} {
		var partBytes []byte
		var pErr error
		if firstUID > 0 {
			partBytes, pErr = cli.FetchMessagePartByUIDWithRetries(firstUID, partID, 2)
		} else {
			partBytes, pErr = cli.FetchMessagePartWithRetries(firstSeq, partID, 2)
		}
		if pErr != nil {
			if !errors.Is(pErr, ErrIMAPPartEmpty) && !strings.Contains(pErr.Error(), "部件拒绝") {
				partFetchHadError = true
			}
			continue
		}
		if len(partBytes) > 0 {
			encThumb = e.ExtractThumbnailData(partBytes)
			if len(encThumb) > 0 {
				break
			}
		}
	}
	if len(encThumb) == 0 {
		if !partFetchHadError {
			e.LogDebug("THUMB", fmt.Sprintf("无缩略图: %s", node.Name))
			if e.AccountEpoch() == reqEpoch {
				e.MarkNoThumb(node.SHA256)
			}
			return ThumbFetchResult{StatusCode: 404, ErrMsg: "未找到缩略图数据", NotFound: true}
		}
		return ThumbFetchResult{StatusCode: 404, ErrMsg: "未找到缩略图数据"}
	}

	keys := e.ResolveDecryptionKeys(node)
	var thumbPlain []byte
	for _, k := range keys {
		if p, dErr := e.DecryptThumbnail(encThumb, k); dErr == nil && len(p) > 0 {
			thumbPlain = p
			break
		}
	}
	if len(thumbPlain) == 0 {
		e.LogDebug("THUMB", fmt.Sprintf("缩略图解密失败: %s", node.Name))
		if e.AccountEpoch() == reqEpoch {
			e.MarkNoThumb(node.SHA256)
		}
		return ThumbFetchResult{StatusCode: 404, ErrMsg: "未找到有效缩略图", NotFound: true}
	}

	if e.AccountEpoch() == reqEpoch {
		e.SaveCachedThumb(node.SHA256, thumbPlain)
	}
	e.LogDebug("THUMB", fmt.Sprintf("缩略图已拉取: %s (%d B)", node.Name, len(thumbPlain)))
	return ThumbFetchResult{Data: thumbPlain, StatusCode: 200}
}

// LoadCloudConfig 从「收到的文件」系统专属邮件 [QMD:CONFIG] 中检索并解密恢复最新云端配置（独立短连接）
func (e *StorageEngine) LoadCloudConfig() (*CloudConfigData, error) {
	if e == nil || e.imapClient == nil || !e.imapClient.IsConnected() {
		return nil, fmt.Errorf("IMAP 未连接")
	}

	isoCli := e.imapClient.NewIsolatedClient()
	if isoCli == nil {
		return nil, fmt.Errorf("无法创建独立 IMAP 连接")
	}
	if err := isoCli.Connect(); err != nil {
		return nil, err
	}
	defer isoCli.Close()

	if err := isoCli.SelectFolderOnly(sessionTargetFolder); err != nil {
		return nil, err
	}

	latest, err := isoCli.FetchLatestBySubjectPrefixes([]string{"[QMD:CONFIG]|"}, 20)
	if err != nil {
		return nil, err
	}
	targetHeader, ok := latest["[QMD:CONFIG]|"]
	if !ok || targetHeader.SeqNum == 0 {
		return nil, fmt.Errorf("未在「收到的文件」中找到云端配置备份邮件")
	}
	targetSeq := targetHeader.SeqNum

	rawMsg, err := isoCli.FetchRawMessageBody(targetSeq)
	if err != nil {
		return nil, err
	}

	encData := extractAttachmentFromMIME(rawMsg)
	plainBytes, err := e.DecryptData(encData)
	if err != nil {
		return nil, fmt.Errorf("解密云端配置失败: %w", err)
	}

	var cloudData CloudConfigData
	if err := json.Unmarshal(plainBytes, &cloudData); err != nil {
		return nil, fmt.Errorf("解析云端配置 JSON 失败: %w", err)
	}

	e.LogInfo("CONFIG", fmt.Sprintf("已拉取云端配置 (ts=%d, 分片=%dB, 并发=%d, 延时=%dms, 设备=%d)",
		cloudData.UpdatedTime, cloudData.ChunkSizeBytes, cloudData.ChunkDownloadConcurrency, cloudData.RequestDelayMS, len(cloudData.DownloadDirs)))
	return &cloudData, nil
}

var autoMigrateRunning atomic.Bool

// AutoMigrateSharedFilesToReceivedFolder 自动纠偏自愈：单次重入保护 + 独立连接扫描，绝不篡改全局 StorageFolder 或主索引
func (e *StorageEngine) AutoMigrateSharedFilesToReceivedFolder() {
	if e == nil || e.imapClient == nil || !e.imapClient.IsConnected() {
		return
	}
	if !autoMigrateRunning.CompareAndSwap(false, true) {
		return
	}
	defer autoMigrateRunning.Store(false)

	listCli := e.imapClient.NewIsolatedClient()
	if listCli == nil || listCli.Connect() != nil {
		return
	}
	defer listCli.Close()

	targetFolder := listCli.FindActualMailboxName("收到的文件")
	if targetFolder == "" {
		targetFolder = "QMD_收到的文件"
	}

	qmdList, err := listCli.ListQMDFolders()
	if err != nil {
		return
	}

	for _, raw := range qmdList {
		canonical := decodeModifiedUTF7(raw)
		if canonical == targetFolder || ToDisplayFolder(canonical) == "收到的文件" {
			continue
		}

		if err := listCli.SelectFolderOnly(canonical); err != nil {
			continue
		}
		tHeaders, hErr := listCli.FetchAllHeadersFast()
		if hErr != nil {
			continue
		}
		var bestIdx uint32
		var bestVer int64 = 0
		for _, th := range tHeaders {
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
		if bestIdx == 0 {
			continue
		}
		rawMsg, rErr := listCli.FetchRawMessageBody(bestIdx)
		if rErr != nil {
			continue
		}
		enc := extractAttachmentFromMIME(rawMsg)
		plain, dErr := e.DecryptData(enc)
		if dErr != nil {
			continue
		}
		var otherIdx MasterIndex
		if json.Unmarshal(plain, &otherIdx) != nil || len(otherIdx.Files) == 0 {
			continue
		}

		var sharedNodes []FileNode
		for p, fn := range otherIdx.Files {
			if p == "/收到的文件" || strings.HasPrefix(p, "/收到的文件/") {
				sharedNodes = append(sharedNodes, fn)
			}
		}
		if len(sharedNodes) == 0 {
			continue
		}

		e.LogInfo("ENGINE", fmt.Sprintf("发现 [%s] 中有 %d 项分享文件，迁移至「收到的文件」", ToDisplayFolder(canonical), len(sharedNodes)))
		var moveSeqs []uint32
		seqSeen := make(map[uint32]bool)
		for _, n := range sharedNodes {
			if !n.IsDir {
				for _, s := range e.LocateChunkSeqsForNode(&n, tHeaders) {
					if !seqSeen[s] {
						seqSeen[s] = true
						moveSeqs = append(moveSeqs, s)
					}
				}
			}
		}
		if len(moveSeqs) > 0 {
			if mErr := listCli.MoveMessages(moveSeqs, canonical, targetFolder); mErr != nil {
				e.LogWarn("ENGINE", fmt.Sprintf("分享纠偏移动分片失败: %v", mErr))
				continue
			}
		}
		if _, uErr := e.UpdateRemoteFolderIndex(targetFolder, func(dst *MasterIndex) error {
			for _, n := range sharedNodes {
				if n.VirtualPath == "/收到的文件" {
					continue
				}
				newP := strings.TrimPrefix(n.VirtualPath, "/收到的文件")
				if newP == "" {
					continue
				}
				n.VirtualPath = newP
				dst.Files[newP] = n
			}
			return nil
		}); uErr != nil {
			e.LogWarn("ENGINE", fmt.Sprintf("分享纠偏写入索引失败: %v", uErr))
			continue
		}
		if _, sErr := e.UpdateRemoteFolderIndex(canonical, func(src *MasterIndex) error {
			for _, n := range sharedNodes {
				delete(src.Files, n.VirtualPath)
			}
			return nil
		}); sErr != nil {
			e.LogWarn("ENGINE", fmt.Sprintf("分享纠偏清理原索引失败: %v", sErr))
		}
	}
}

// extractThumbnailFromMIME 从邮件 MIME 数据流中零拷贝定位并提取以 QQTHM01 为特征头的缩略图密文
func extractThumbnailFromMIME(msg []byte) []byte {
	prefix := []byte("content-transfer-encoding:")
	b64Token := []byte("base64")
	thumbMagic := []byte(MagicThumbnailBytes)

	searchPos := 0
	for searchPos < len(msg) {
		idx := indexCaseInsensitiveASCII(msg[searchPos:], prefix)
		if idx == -1 {
			break
		}
		pos := searchPos + idx + len(prefix)
		for pos < len(msg) && (msg[pos] == ' ' || msg[pos] == '\t') {
			pos++
		}
		if hasPrefixCaseInsensitiveASCII(msg[pos:], b64Token) {
			sub := msg[pos:]
			sepIdx := bytes.Index(sub, []byte("\r\n\r\n"))
			sepLen := 4
			if sepIdx == -1 {
				sepIdx = bytes.Index(sub, []byte("\n\n"))
				sepLen = 2
			}
			if sepIdx != -1 {
				bodyStart := pos + sepIdx + sepLen
				if bodyStart < len(msg) {
					bodySub := msg[bodyStart:]
					rawB64 := bodySub
					if boundaryIdx := bytes.Index(bodySub, []byte("\n--")); boundaryIdx != -1 {
						rawB64 = bodySub[:boundaryIdx]
					}
					cleanB64 := make([]byte, 0, len(rawB64))
					for _, b := range rawB64 {
						if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '/' || b == '=' {
							cleanB64 = append(cleanB64, b)
						}
					}
					if len(cleanB64) > 0 {
						dec := make([]byte, base64.StdEncoding.DecodedLen(len(cleanB64)))
						if nDec, err := base64.StdEncoding.Decode(dec, cleanB64); err == nil {
							dec = dec[:nDec]
							if bytes.HasPrefix(dec, thumbMagic) {
								return dec
							}
						}
					}
				}
			}
		}
		searchPos = pos + 6
	}
	return nil
}

func isMediaExt(name string) bool {
	lower := strings.ToLower(name)
	exts := []string{".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".mp4", ".mkv", ".mov", ".avi", ".flv", ".webm", ".ts"}
	for _, ext := range exts {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func isInboxFolder(folder string) bool {
	f := strings.TrimSpace(strings.ToUpper(folder))
	return f == "INBOX" || f == "收件箱" || f == ""
}


// ExtractThumbnailData 从邮件正文或 MIME 数据流中精准解析出以 QQTHM01 为特征头的缩略图密文
func (e *StorageEngine) ExtractThumbnailData(partBytes []byte) []byte {
	if len(partBytes) == 0 {
		return nil
	}
	thumbMagic := []byte(MagicThumbnailBytes) // "QQTHM01"

	// 1. 若本身已经是二进制密文 (已包含 QQTHM01 特征头)
	if bytes.HasPrefix(partBytes, thumbMagic) {
		return partBytes
	}

	// 2. 先尝试从完整 MIME 结构中提取
	if enc := extractThumbnailFromMIME(partBytes); len(enc) > 0 && bytes.HasPrefix(enc, thumbMagic) {
		return enc
	}

	// 3. 处理 quoted-printable 软换行与 =3D，并精准定位 QQTHM01 的 Base64 特征头 (UVFUSE0wM)
	normBytes := bytes.ReplaceAll(partBytes, []byte("=\r\n"), nil)
	normBytes = bytes.ReplaceAll(normBytes, []byte("=\n"), nil)
	normBytes = bytes.ReplaceAll(normBytes, []byte("=3D"), []byte("="))

	stripHTMLTags := func(raw []byte) []byte {
		var out bytes.Buffer
		inTag := false
		for _, b := range raw {
			if b == '<' {
				inTag = true
				continue
			}
			if b == '>' {
				inTag = false
				continue
			}
			if !inTag {
				out.WriteByte(b)
			}
		}
		return out.Bytes()
	}

	extractByMagic := func(raw []byte) []byte {
		cleaned := stripHTMLTags(raw)
		magicIdx := bytes.Index(cleaned, []byte("UVFUSE0wM"))
		if magicIdx == -1 {
			return nil
		}
		var b64 []byte
		sawPad := false
		for i := magicIdx; i < len(cleaned); i++ {
			b := cleaned[i]
			if b == '=' {
				sawPad = true
				b64 = append(b64, b)
			} else if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '/' {
				if sawPad {
					break
				}
				b64 = append(b64, b)
			} else if b == '\r' || b == '\n' || b == ' ' || b == '\t' {
				continue
			} else {
				break
			}
		}
		if len(b64) > 8 {
			b64Str := string(b64)
			if dec, err := base64.StdEncoding.DecodeString(b64Str); err == nil && bytes.HasPrefix(dec, thumbMagic) {
				return dec
			}
			rawStr := strings.TrimRight(b64Str, "=")
			if rem := len(rawStr) % 4; rem == 1 && len(rawStr) > 1 {
				rawStr = rawStr[:len(rawStr)-1]
			}
			if dec, err := base64.RawStdEncoding.DecodeString(rawStr); err == nil && bytes.HasPrefix(dec, thumbMagic) {
				return dec
			}
		}
		return nil
	}

	if hit := extractByMagic(normBytes); len(hit) > 0 {
		return hit
	}

	// 解码常见 quoted-printable 转义字符
	normBytes = bytes.ReplaceAll(normBytes, []byte("=3C"), []byte("<"))
	normBytes = bytes.ReplaceAll(normBytes, []byte("=3c"), []byte("<"))
	normBytes = bytes.ReplaceAll(normBytes, []byte("=3E"), []byte(">"))
	normBytes = bytes.ReplaceAll(normBytes, []byte("=3e"), []byte(">"))
	normBytes = bytes.ReplaceAll(normBytes, []byte("=2B"), []byte("+"))
	normBytes = bytes.ReplaceAll(normBytes, []byte("=2b"), []byte("+"))
	normBytes = bytes.ReplaceAll(normBytes, []byte("=2F"), []byte("/"))
	normBytes = bytes.ReplaceAll(normBytes, []byte("=2f"), []byte("/"))
	if hit := extractByMagic(normBytes); len(hit) > 0 {
		return hit
	}

	// 若整段正文被 Webmail 以多行 Base64 编码包裹 (<pre>UVFUSE0wM...</pre>)，拼接连续 Base64 行后解码再提取
	var b64Block bytes.Buffer
	flushB64Block := func() []byte {
		if b64Block.Len() > 32 {
			s := b64Block.String()
			var outerDec []byte
			if d, err := base64.StdEncoding.DecodeString(s); err == nil {
				outerDec = d
			} else {
				raw := strings.TrimRight(s, "=")
				if rem := len(raw) % 4; rem == 1 && len(raw) > 1 {
					raw = raw[:len(raw)-1]
				}
				if d2, err2 := base64.RawStdEncoding.DecodeString(raw); err2 == nil {
					outerDec = d2
				}
			}
			if len(outerDec) > 0 {
				if hit := extractByMagic(outerDec); len(hit) > 0 {
					return hit
				}
			}
		}
		b64Block.Reset()
		return nil
	}
	isB64Line := func(ln []byte) bool {
		if len(ln) == 0 || bytes.HasPrefix(ln, []byte("--")) || bytes.Contains(ln, []byte(":")) || bytes.Contains(ln, []byte("<")) || bytes.Contains(ln, []byte(" ")) {
			return false
		}
		for _, c := range ln {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=') {
				return false
			}
		}
		return true
	}
	for _, line := range bytes.Split(normBytes, []byte("\n")) {
		trimmed := bytes.TrimSpace(line)
		if isB64Line(trimmed) {
			b64Block.Write(trimmed)
		} else if hit := flushB64Block(); len(hit) > 0 {
			return hit
		}
	}
	if hit := flushB64Block(); len(hit) > 0 {
		return hit
	}

	// 4. 兜底剥离可能存在的 HTML 标签 (如 Webmail 自动包裹的 <pre>...</pre> 或 <div>...</div>)
	var cleanBuf bytes.Buffer
	inTag := false
	for _, b := range normBytes {
		if b == '<' {
			inTag = true
			continue
		}
		if b == '>' {
			inTag = false
			continue
		}
		if !inTag {
			cleanBuf.WriteByte(b)
		}
	}

	// 4. 严格提取 Base64 字符流 (过滤一切换行与不可见字符)
	rawBytes := cleanBuf.Bytes()
	cleanB64 := make([]byte, len(rawBytes))
	cleanLen := 0
	for _, b := range rawBytes {
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '/' || b == '=' {
			cleanB64[cleanLen] = b
			cleanLen++
		}
	}
	cleanB64 = cleanB64[:cleanLen]
	if cleanLen > 0 {
		if dec, err := base64.StdEncoding.DecodeString(string(cleanB64)); err == nil {
			if bytes.HasPrefix(dec, thumbMagic) {
				return dec
			}
		}
	}

	return nil
}

// GetOrFetchEncryptedThumbnail 获取或自愈拉取指定文件的加密缩略图密文 (带 QQTHM01 魔法头)
func (e *StorageEngine) GetOrFetchEncryptedThumbnail(node *FileNode) []byte {
	if node == nil || !isMediaExt(node.Name) {
		return nil
	}
	if e.HasNoThumb(node.SHA256) {
		return nil
	}

	fileKey := e.DeriveFileKey(node.SHA256)
	if node.CipherKeyBase64 != "" {
		if k, err := base64.StdEncoding.DecodeString(node.CipherKeyBase64); err == nil && len(k) == 32 {
			fileKey = k
		}
	}

	// 1. 优先从本地缩略图缓存读取并加密
	if b, ok := e.GetCachedThumb(node.SHA256); ok && len(b) > 0 {
		if enc, encErr := e.EncryptThumbnail(b, fileKey); encErr == nil {
			return enc
		}
	}

	// 2. 本地不存在时，使用独立连接从目标空间分片 #1 邮件正文拉取（绝不切换主 e.imapClient 选区）
	if e.imapClient != nil && e.imapClient.IsConnected() {
		isoCli := e.imapClient.NewIsolatedClient()
		if isoCli == nil || isoCli.Connect() != nil {
			return nil
		}
		defer isoCli.Close()

		configLock.RLock()
		targetBox := GlobalConfig.StorageFolder
		configLock.RUnlock()
		if node.IsSharedIn || node.ShareID != "" {
			if recvBox := isoCli.FindActualMailboxName("收到的文件"); recvBox != "" {
				targetBox = recvBox
			}
		}
		if targetBox != "" {
			if err := isoCli.SelectFolderOnly(targetBox); err != nil {
				return nil
			}
		}
		headers, hErr := isoCli.FetchAllHeadersFast()
		if hErr != nil {
			e.LogWarn("THUMB", fmt.Sprintf("读取目录 [%s] 邮件头失败 [%s]: %v", targetBox, node.Name, hErr))
		} else {
			seqs := e.LocateChunkSeqsForNode(node, headers)
			if len(seqs) == 0 {
				e.LogDebug("THUMB", fmt.Sprintf("未在 [%s] 找到分片 #1 [%s] (扫描 %d 封, sha256=%s)", targetBox, node.Name, len(headers), node.SHA256))
			} else {
				for _, partID := range []string{"1", "1.2", "1.1"} {
					partBytes, pErr := isoCli.FetchMessagePart(seqs[0], partID)
					if pErr == nil && len(partBytes) > 0 {
						enc := e.ExtractThumbnailData(partBytes)
						if len(enc) > 0 {
							if decPlain, dErr := e.DecryptThumbnail(enc, fileKey); dErr == nil && len(decPlain) > 0 {
								e.SaveCachedThumb(node.SHA256, decPlain)
								return enc
							}
							e.MarkNoThumb(node.SHA256)
							return nil
						}
					}
				}
			}
		}
	}

	return nil
}

// qmdResidualDraftPrefixes 严格限定仅清理系统 Webmail 两步发信预建的 QMD 协议草稿，绝不触碰用户正常草稿
var qmdResidualDraftPrefixes = []string{
	"[QMD:DATA]|",
	"[QMD:SHARE:DATA]|",
	"[QMD:SHARE:MANIFEST]|",
}

// isQMDResidualDraftSubject 严格白名单判定某封草稿是否属于 QQMailDrive 系统残留草稿
func isQMDResidualDraftSubject(subject string, prefixes []string, keyword string) bool {
	subj := strings.TrimSpace(subject)
	if !strings.HasPrefix(subj, "[QMD:") {
		return false
	}
	if len(prefixes) == 0 {
		prefixes = qmdResidualDraftPrefixes
	}
	matchedPrefix := false
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(subj, p) {
			matchedPrefix = true
			break
		}
	}
	if !matchedPrefix {
		return false
	}
	if keyword != "" && !strings.Contains(subj, keyword) {
		return false
	}
	return true
}

// ScanQMDResidualDraftsWithClient 只读扫描草稿箱中符合条件的 QMD 残留草稿（支持按 excludeKeywords 排除进行中任务）
func ScanQMDResidualDraftsWithClient(cli *IMAPClient, prefixes []string, keyword string, excludeKeywords []string) (draftsBox string, uids []uint32, seqs []uint32, err error) {
	if cli == nil {
		return "", nil, nil, nil
	}
	draftsBox = cli.FindDraftsMailboxName()
	if draftsBox == "" {
		return "", nil, nil, nil
	}
	_ = cli.Noop()
	if selErr := cli.ForceSelectFolder(draftsBox); selErr != nil {
		// 若命中旧缓存导致选区失败，清缓存后重新发现一次草稿箱目录名
		cli.InvalidateDraftsMailboxCache()
		refreshed := cli.FindDraftsMailboxName()
		if refreshed == "" || refreshed == draftsBox {
			return draftsBox, nil, nil, selErr
		}
		draftsBox = refreshed
		if selErr2 := cli.ForceSelectFolder(draftsBox); selErr2 != nil {
			return draftsBox, nil, nil, selErr2
		}
	}
	if cli.IsSelectedMailboxEmpty() {
		return draftsBox, nil, nil, nil
	}
	headers, hErr := cli.FetchSubjectsAndUIDsFast()
	if hErr != nil {
		return draftsBox, nil, nil, hErr
	}

	for _, h := range headers {
		if !isQMDResidualDraftSubject(h.Subject, prefixes, keyword) {
			continue
		}
		skip := false
		for _, ex := range excludeKeywords {
			if ex != "" && strings.Contains(h.Subject, ex) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		if h.UID > 0 {
			uids = append(uids, h.UID)
		} else if h.SeqNum > 0 {
			seqs = append(seqs, h.SeqNum)
		}
	}
	return draftsBox, uids, seqs, nil
}

// CleanupQMDResidualDraftsWithClient 使用指定独立连接按不可变 UID 物理清除草稿箱中匹配的 QMD 系统残留草稿
func CleanupQMDResidualDraftsWithClient(cli *IMAPClient, prefixes []string, keyword string) (int, error) {
	draftsBox, uids, seqs, err := ScanQMDResidualDraftsWithClient(cli, prefixes, keyword, nil)
	if err != nil || draftsBox == "" {
		return 0, err
	}
	deleted := 0
	if len(uids) > 0 {
		if dErr := cli.DeleteAndExpungeByUIDs(draftsBox, uids); dErr != nil {
			return 0, dErr
		}
		deleted += len(uids)
	}
	if len(seqs) > 0 {
		if dErr := cli.DeleteAndExpunge(seqs); dErr != nil {
			return deleted, dErr
		}
		deleted += len(seqs)
	}
	return deleted, nil
}

// cleanupDraftsWithRetry 对草稿箱清理的建连/IMAP 瞬时故障执行阶梯重试，并输出告警日志，避免静默漏清
func cleanupDraftsWithRetry(
	maxAttempts int,
	retryBackoff func(attempt int) time.Duration,
	runOnce func() (int, error),
	onWarn func(msg string),
) (int, error) {
	if maxAttempts <= 0 {
		maxAttempts = 1
	}
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		deleted, err := runOnce()
		if err == nil {
			return deleted, nil
		}
		lastErr = err
		if attempt < maxAttempts {
			var wait time.Duration
			if retryBackoff != nil {
				wait = retryBackoff(attempt)
			}
			if onWarn != nil {
				onWarn(fmt.Sprintf("草稿箱清理第 %d/%d 次失败 (%v)，%v 后重试", attempt, maxAttempts, err, wait))
			}
			if wait > 0 {
				time.Sleep(wait)
			}
		}
	}
	if onWarn != nil && lastErr != nil {
		onWarn(fmt.Sprintf("草稿箱清理重试 %d 次后仍失败: %v", maxAttempts, lastErr))
	}
	return 0, lastErr
}

// runDelayedDraftCleanupPasses 按延时轮次执行多轮草稿清理（无论首轮是否删到草稿，均会复查以防延迟落库漏网）
func runDelayedDraftCleanupPasses(delays []time.Duration, cleanPass func() int) int {
	totalDeleted := 0
	for _, d := range delays {
		if d > 0 {
			time.Sleep(d)
		}
		totalDeleted += cleanPass()
	}
	return totalDeleted
}

// CleanupQMDResidualDrafts 通过独立短连接精准清理草稿箱中残留的 QMD 系统草稿（带重试与告警日志，绝不干扰主连接选区，绝不触碰普通用户草稿）
func (e *StorageEngine) CleanupQMDResidualDrafts(prefixes []string, keyword string) int {
	if e == nil || e.imapClient == nil {
		return 0
	}
	deleted, err := cleanupDraftsWithRetry(
		3,
		func(attempt int) time.Duration {
			return time.Duration(attempt) * 1500 * time.Millisecond
		},
		func() (int, error) {
			isoCli := e.imapClient.NewIsolatedClient()
			if isoCli == nil {
				return 0, fmt.Errorf("无法创建独立 IMAP 连接")
			}
			if cErr := isoCli.Connect(); cErr != nil {
				return 0, fmt.Errorf("独立 IMAP 连接失败: %w", cErr)
			}
			defer isoCli.Close()
			return CleanupQMDResidualDraftsWithClient(isoCli, prefixes, keyword)
		},
		func(msg string) {
			e.LogWarn("UPLOAD", fmt.Sprintf("%s (%s)", msg, keyword))
		},
	)
	if err != nil {
		return 0
	}
	if deleted > 0 {
		e.LogInfo("UPLOAD", fmt.Sprintf("已清理草稿箱中 %d 封残留系统草稿 (%s)", deleted, keyword))
	}
	return deleted
}

// cleanupUploadDraftsAsync 异步清理由 HTTP 协同上传产生的草稿箱残留（覆盖正常投递后未自动消稿、延迟落库、失败回退及取消场景）
func (e *StorageEngine) cleanupUploadDraftsAsync(fileID string, alreadyCleanedOnce bool) {
	if fileID == "" {
		return
	}
	prefixes := []string{"[QMD:DATA]|"}
	delays := []time.Duration{1500 * time.Millisecond, 3000 * time.Millisecond}
	if alreadyCleanedOnce {
		// 首轮已通过归档连接同步清理过，仅执行延迟复查补漏（防腾讯草稿延迟落库）
		delays = []time.Duration{3000 * time.Millisecond}
	}
	runDelayedDraftCleanupPasses(delays, func() int {
		return e.CleanupQMDResidualDrafts(prefixes, fileID)
	})
}

// isQMDResidualInboxDataSubject 严格白名单判定收件箱邮件是否属于 QMD HTTP 上传产生的 [QMD:DATA]| 分片，绝不触碰普通用户邮件
func isQMDResidualInboxDataSubject(subject, fileID string, partTags []string) bool {
	subj := strings.TrimSpace(subject)
	if !strings.HasPrefix(subj, "[QMD:DATA]|") {
		return false
	}
	if fileID != "" && !strings.Contains(subj, fileID) {
		return false
	}
	if len(partTags) > 0 {
		matchedTag := false
		for _, tag := range partTags {
			if tag != "" && strings.Contains(subj, tag) {
				matchedTag = true
				break
			}
		}
		if !matchedTag {
			return false
		}
	}
	return true
}

// ScanQMDResidualInboxChunksWithClient 只读扫描收件箱中残留的 [QMD:DATA]| 系统分片（支持按 excludeKeywords 排除正在上传的任务）
func ScanQMDResidualInboxChunksWithClient(cli *IMAPClient, fileID string, partTags []string, excludeKeywords []string) (uids []uint32, seqs []uint32, err error) {
	if cli == nil {
		return nil, nil, nil
	}
	_ = cli.Noop()
	if selErr := cli.ForceSelectFolder("INBOX"); selErr != nil {
		return nil, nil, selErr
	}
	if cli.IsSelectedMailboxEmpty() {
		return nil, nil, nil
	}
	headers, hErr := cli.FetchSubjectsAndUIDsFast()
	if hErr != nil {
		return nil, nil, hErr
	}

	for _, h := range headers {
		if !isQMDResidualInboxDataSubject(h.Subject, fileID, partTags) {
			continue
		}
		excluded := false
		for _, ex := range excludeKeywords {
			if ex != "" && strings.Contains(h.Subject, ex) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		if h.UID > 0 {
			uids = append(uids, h.UID)
		} else if h.SeqNum > 0 {
			seqs = append(seqs, h.SeqNum)
		}
	}
	return uids, seqs, nil
}

// CleanupQMDResidualInboxChunksWithClient 按不可变 UID 物理清除收件箱中匹配的迟到/残留 [QMD:DATA]| 分片
func CleanupQMDResidualInboxChunksWithClient(cli *IMAPClient, fileID string, partTags []string) (int, error) {
	uids, seqs, err := ScanQMDResidualInboxChunksWithClient(cli, fileID, partTags, nil)
	if err != nil {
		return 0, err
	}
	deleted := 0
	if len(uids) > 0 {
		if dErr := cli.DeleteAndExpungeByUIDs("INBOX", uids); dErr != nil {
			return 0, dErr
		}
		deleted += len(uids)
	}
	if len(seqs) > 0 {
		if dErr := cli.DeleteAndExpunge(seqs); dErr != nil {
			return deleted, dErr
		}
		deleted += len(seqs)
	}
	return deleted, nil
}

// cleanupLateInboxChunksAsync 在 HTTP 分片归档超时并由 IMAP 兜底补传后，异步延时清理迟到落入收件箱的重复分片
func (e *StorageEngine) cleanupLateInboxChunksAsync(fileID string, partTags []string) {
	if e == nil || e.imapClient == nil || fileID == "" || len(partTags) == 0 {
		return
	}
	expected := len(partTags)
	totalDeleted := 0
	for _, waitDur := range []time.Duration{30 * time.Second, 60 * time.Second} {
		time.Sleep(waitDur)
		isoCli := e.imapClient.NewIsolatedClient()
		if isoCli == nil || isoCli.Connect() != nil {
			continue
		}
		deleted, err := CleanupQMDResidualInboxChunksWithClient(isoCli, fileID, partTags)
		isoCli.Close()
		if err != nil {
			e.LogDebug("UPLOAD", fmt.Sprintf("迟到收件箱分片清理跳过 (%s): %v", fileID, err))
			continue
		}
		if deleted > 0 {
			totalDeleted += deleted
			e.LogInfo("UPLOAD", fmt.Sprintf("已清理收件箱中 %d 封迟到的重复 HTTP 分片 (%s)", deleted, fileID))
		}
		if totalDeleted >= expected {
			return
		}
	}
}
