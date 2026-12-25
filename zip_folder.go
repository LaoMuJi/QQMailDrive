package main

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// sanitizeZipEntryRelPath 严格清洗 ZIP 内部相对路径，阻断绝对路径、盘符与 ../ 路径穿越
func sanitizeZipEntryRelPath(raw string) (string, error) {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	s = strings.TrimPrefix(s, "/")
	s = strings.TrimSuffix(s, "/")
	if s == "" {
		return "", fmt.Errorf("空路径")
	}
	if strings.Contains(s, "\x00") {
		return "", fmt.Errorf("包含非法空字符")
	}
	if len(s) >= 2 && s[1] == ':' {
		return "", fmt.Errorf("不允许盘符绝对路径: %q", raw)
	}
	parts := strings.Split(s, "/")
	cleanParts := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return "", fmt.Errorf("检测到非法路径穿越: %q", raw)
		}
		cleanParts = append(cleanParts, p)
	}
	if len(cleanParts) == 0 {
		return "", fmt.Errorf("无效相对路径: %q", raw)
	}
	return strings.Join(cleanParts, "/"), nil
}

// zipMethodForFile 自适应决定 ZIP 内单文件压缩方式：
// 媒体（视频/音频/现代压缩图）、PDF 与归档包采用 Store（无压缩直存，省 CPU 且支持 HTTP 206 Range 局部直读预览）；
// 文本/代码/配置等高压缩收益文件采用 Deflate 节省体积。
func zipMethodForFile(fileName string) uint16 {
	ext := strings.ToLower(filepath.Ext(fileName))
	storeExts := map[string]bool{
		// 视频
		".mp4": true, ".mkv": true, ".avi": true, ".mov": true, ".wmv": true,
		".flv": true, ".f4v": true, ".webm": true, ".m4v": true, ".ts": true,
		".mts": true, ".m2ts": true, ".rmvb": true, ".3gp": true,
		// 音频（Store 保障音频 Range 拖动流畅）
		".mp3": true, ".aac": true, ".m4a": true, ".ogg": true, ".opus": true,
		".flac": true, ".alac": true, ".ape": true, ".wma": true, ".wav": true,
		// 压缩图片
		".jpg": true, ".jpeg": true, ".png": true, ".webp": true, ".avif": true,
		".heic": true, ".heif": true, ".gif": true,
		// PDF（内置压缩流，Store 可支持范围预览）
		".pdf": true,
		// 归档与安装包
		".zip": true, ".rar": true, ".7z": true, ".gz": true, ".tgz": true,
		".bz2": true, ".xz": true, ".zst": true, ".apk": true, ".ipa": true,
		".jar": true, ".dmg": true, ".cab": true, ".deb": true, ".rpm": true,
		// Office（底层已是 ZIP）
		".docx": true, ".xlsx": true, ".pptx": true, ".epub": true,
	}
	if storeExts[ext] {
		return zip.Store
	}
	if isDeflateCompressible(fileName, nil) {
		return zip.Deflate
	}
	return zip.Store
}

// ZipDownloadName 返回 ZIP 文件夹落地时的真实文件名（确保带 .zip 后缀，避免重复 .zip.zip）
func ZipDownloadName(name string) string {
	safe := sanitizeShareFileName(name)
	if strings.HasSuffix(strings.ToLower(safe), ".zip") {
		return safe
	}
	return safe + ".zip"
}

// ChunkFetcherFunc 按 1-indexed 分片序号拉取并解密单分片原始字节
type ChunkFetcherFunc func(chunkIdx int) ([]byte, error)

// ChunkedZipReaderAt 跨加密切片的按需随机读适配器（方案 B 核心）：
// 实现 io.ReaderAt，任意字节区间 [off, off+len(p)) 精确映射到跨越的 1~2 个切片并按片本地缓存，无需下载整个 ZIP。
type ChunkedZipReaderAt struct {
	totalSize    int64
	rawChunkSize int64
	cacheDir     string
	fetcher      ChunkFetcherFunc
	mu           sync.Mutex
	chunkLocks   map[int]*sync.Mutex
}

func NewChunkedZipReaderAt(totalSize, rawChunkSize int64, cacheDir string, fetcher ChunkFetcherFunc) *ChunkedZipReaderAt {
	if rawChunkSize <= 0 {
		rawChunkSize = RawChunkSizeFromTarget(52428799)
	}
	return &ChunkedZipReaderAt{
		totalSize:    totalSize,
		rawChunkSize: rawChunkSize,
		cacheDir:     cacheDir,
		fetcher:      fetcher,
		chunkLocks:   make(map[int]*sync.Mutex),
	}
}

func (r *ChunkedZipReaderAt) getChunkLock(chunkIdx int) *sync.Mutex {
	r.mu.Lock()
	defer r.mu.Unlock()
	lk, ok := r.chunkLocks[chunkIdx]
	if !ok {
		lk = &sync.Mutex{}
		r.chunkLocks[chunkIdx] = lk
	}
	return lk
}

func (r *ChunkedZipReaderAt) chunkCachePath(chunkIdx int) string {
	return filepath.Join(r.cacheDir, fmt.Sprintf("chunk_%06d.bin", chunkIdx))
}

func (r *ChunkedZipReaderAt) ensureChunkCached(chunkIdx int) (string, error) {
	cPath := r.chunkCachePath(chunkIdx)
	if st, err := os.Stat(cPath); err == nil && !st.IsDir() {
		return cPath, nil
	}

	lk := r.getChunkLock(chunkIdx)
	lk.Lock()
	defer lk.Unlock()

	// Double-check 防止并发重复拉片
	if st, err := os.Stat(cPath); err == nil && !st.IsDir() {
		return cPath, nil
	}
	if r.fetcher == nil {
		return "", fmt.Errorf("未配置分片拉取器")
	}

	data, err := r.fetcher(chunkIdx)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(r.cacheDir, 0755); err != nil {
		return "", err
	}
	tmpPath := fmt.Sprintf("%s.tmp.%d", cPath, time.Now().UnixNano())
	if err := os.WriteFile(tmpPath, data, 0644); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, cPath); err != nil {
		_ = os.Remove(tmpPath)
		if wErr := os.WriteFile(cPath, data, 0644); wErr != nil {
			return "", wErr
		}
	}
	return cPath, nil
}

func (r *ChunkedZipReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("负偏移量无效: %d", off)
	}
	if off >= r.totalSize {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	want := int64(len(p))
	hitEOF := false
	if off+want > r.totalSize {
		want = r.totalSize - off
		hitEOF = true
	}

	var totalRead int64
	for totalRead < want {
		curOff := off + totalRead
		chunkIdx := int(curOff/r.rawChunkSize) + 1
		inChunkOff := curOff % r.rawChunkSize
		remainInChunk := r.rawChunkSize - inChunkOff
		toRead := want - totalRead
		if toRead > remainInChunk {
			toRead = remainInChunk
		}

		cPath, err := r.ensureChunkCached(chunkIdx)
		if err != nil {
			return int(totalRead), err
		}

		f, err := os.Open(cPath)
		if err != nil {
			return int(totalRead), err
		}
		n, rErr := f.ReadAt(p[totalRead:totalRead+toRead], inChunkOff)
		_ = f.Close()

		totalRead += int64(n)
		if rErr != nil && rErr != io.EOF {
			return int(totalRead), rErr
		}
		if int64(n) < toRead {
			// 分片实际大小小于预期，直接返回 EOF
			return int(totalRead), io.EOF
		}
	}

	if hitEOF {
		return int(totalRead), io.EOF
	}
	return int(totalRead), nil
}

// BuildZipEntriesFromReader 解析标准 zip.Reader，自动补齐隐式中间子目录。
// resolveOffsets=false 时仅读取末尾 Central Directory（严禁调用 f.DataOffset()，防止浏览目录触发拉取前序所有分片）；
// resolveOffsets=true 仅用于本地完整 ZIP 文件（如刚打包完成）一次性记录全部 DataOffset。
func BuildZipEntriesFromReader(zr *zip.Reader, resolveOffsets bool) ([]ZipEntryInfo, int) {
	if zr == nil {
		return nil, 0
	}
	dirMap := make(map[string]ZipEntryInfo)
	fileMap := make(map[string]ZipEntryInfo)

	ensureParents := func(relPath string, modTime time.Time) {
		parts := strings.Split(relPath, "/")
		cur := ""
		for i := 0; i < len(parts)-1; i++ {
			parent := cur
			if cur == "" {
				cur = parts[i]
			} else {
				cur = cur + "/" + parts[i]
			}
			if _, ok := dirMap[cur]; !ok {
				dirMap[cur] = ZipEntryInfo{
					Path:    cur,
					Name:    parts[i],
					Parent:  parent,
					IsDir:   true,
					ModTime: modTime,
				}
			}
		}
	}

	for _, f := range zr.File {
		isDir := f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/")
		cleanRel, err := sanitizeZipEntryRelPath(f.Name)
		if err != nil {
			continue
		}
		// 跳过 macOS 元数据垃圾目录
		if cleanRel == "__MACOSX" || strings.HasPrefix(cleanRel, "__MACOSX/") {
			continue
		}

		parent := ""
		if idx := strings.LastIndex(cleanRel, "/"); idx != -1 {
			parent = cleanRel[:idx]
		}
		name := path.Base(cleanRel)
		modTime := f.Modified
		if modTime.IsZero() {
			modTime = time.Now()
		}

		ensureParents(cleanRel, modTime)

		if isDir {
			if _, ok := dirMap[cleanRel]; !ok {
				dirMap[cleanRel] = ZipEntryInfo{
					Path:    cleanRel,
					Name:    name,
					Parent:  parent,
					IsDir:   true,
					ModTime: modTime,
				}
			}
			continue
		}

		var dataOff int64 = -1
		if resolveOffsets {
			off, err := f.DataOffset()
			if err != nil {
				continue
			}
			dataOff = off
		}

		fileMap[cleanRel] = ZipEntryInfo{
			Path:           cleanRel,
			Name:           name,
			Parent:         parent,
			IsDir:          false,
			Size:           int64(f.UncompressedSize64),
			CompressedSize: int64(f.CompressedSize64),
			Method:         f.Method,
			ModTime:        modTime,
			DataOffset:     dataOff,
			CRC32:          f.CRC32,
		}
	}

	// 计算每个内部子目录的聚合大小与包含文件数（便于前端展示目录大小与统计）
	dirSizes := make(map[string]int64)
	for _, fe := range fileMap {
		p := fe.Parent
		for p != "" {
			dirSizes[p] += fe.Size
			if idx := strings.LastIndex(p, "/"); idx != -1 {
				p = p[:idx]
			} else {
				p = ""
			}
		}
	}

	entries := make([]ZipEntryInfo, 0, len(dirMap)+len(fileMap))
	for p, de := range dirMap {
		de.Size = dirSizes[p]
		entries = append(entries, de)
	}
	for _, fe := range fileMap {
		entries = append(entries, fe)
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Path) < strings.ToLower(entries[j].Path)
	})

	return entries, len(fileMap)
}

// zipCacheKeyForNode 为 ZIP 文件夹节点生成稳定的本地缓存子目录键
func zipCacheKeyForNode(node *FileNode) string {
	if node == nil {
		return "unknown"
	}
	idPart := sanitizeShareFileName(node.ID)
	hashPart := ""
	if len(node.SHA256) >= 12 {
		hashPart = node.SHA256[:12]
	}
	if hashPart != "" {
		return idPart + "_" + hashPart
	}
	return idPart
}

// findLocalCompleteZipPath 若本地下载目录已有完整的该 ZIP 文件夹文件且存在 .done 标记，可直接零流量读取
func (e *StorageEngine) findLocalCompleteZipPath(node *FileNode) string {
	if node == nil {
		return ""
	}
	configLock.RLock()
	downloadDir := strings.TrimSpace(GlobalConfig.DownloadDir)
	configLock.RUnlock()
	if downloadDir == "" {
		downloadDir = "downloads"
	}
	zipName := ZipDownloadName(node.Name)
	candidate, err := safeJoinUnderDir(downloadDir, zipName)
	if err != nil {
		return ""
	}
	if _, doneErr := os.Stat(candidate + ".done"); doneErr == nil {
		if fi, stErr := os.Stat(candidate); stErr == nil && (node.Size == 0 || fi.Size() == node.Size) {
			return candidate
		}
	}
	return ""
}

// resolveNodeEffectiveRawChunkSize 计算该 ZIP 节点上传时真实使用的原始分片步长
func (e *StorageEngine) resolveNodeEffectiveRawChunkSize(node *FileNode) int64 {
	chunkSize := node.ChunkSizeBytes
	if chunkSize <= 0 {
		configLock.RLock()
		chunkSize = GlobalConfig.ChunkSizeBytes
		configLock.RUnlock()
	}
	if chunkSize <= 0 {
		chunkSize = 52428799
	}
	return RawChunkSizeFromTarget(chunkSize)
}

// OpenChunkedZipReaderAt 为指定云端 ZIP 文件夹构建方案 B 按需局部拉片读取器
func (e *StorageEngine) OpenChunkedZipReaderAt(node FileNode) (*ChunkedZipReaderAt, error) {
	if node.Size <= 0 {
		return nil, fmt.Errorf("ZIP 文件夹体积为空")
	}

	cacheDir := filepath.Join("temp", "zip_chunks", zipCacheKeyForNode(&node))
	rawChunkSize := e.resolveNodeEffectiveRawChunkSize(&node)

	// 延迟解析分片布局（只有真正缓存未命中需要联网拉片时才会触发 IMAP/HTTP 定位）
	var (
		initOnce      sync.Once
		initErr       error
		chunkSeqs     []uint32
		resolvedRawSz int64
		targetBox     string
		wmMap         map[int]WebmailMailItem
	)

	ensureLayout := func() error {
		initOnce.Do(func() {
			cfg := GetConfigSnapshot()
			targetBox = cfg.StorageFolder
			if node.IsSharedIn || node.ShareID != "" {
				if e.imapClient != nil {
					if recvBox := e.imapClient.FindActualMailboxName("收到的文件"); recvBox != "" {
						targetBox = recvBox
					} else {
						targetBox = "QMD_收到的文件"
					}
				}
			}

			// 优先通过独立短连接解析分片布局，绝不干扰主连接选区
			if e.imapClient == nil {
				initErr = fmt.Errorf("IMAP 客户端未初始化")
				return
			}
			isoCli := e.imapClient.NewIsolatedClient()
			if isoCli == nil {
				initErr = fmt.Errorf("无法创建独立 IMAP 连接")
				return
			}
			if cErr := isoCli.Connect(); cErr != nil {
				initErr = fmt.Errorf("连接云端邮箱失败: %w", cErr)
				return
			}
			defer isoCli.Close()

			if targetBox != "" {
				if sErr := isoCli.SelectFolderOnly(targetBox); sErr != nil {
					initErr = fmt.Errorf("选择云端目录 [%s] 失败: %w", targetBox, sErr)
					return
				}
			}
			headers, hErr := isoCli.FetchAllHeadersFast()
			if hErr != nil {
				initErr = fmt.Errorf("读取云端分片列表失败: %w", hErr)
				return
			}
			seqs, rSz, _, missing := e.ResolveChunkLayoutForNode(&node, headers)
			if len(seqs) == 0 || len(missing) > 0 {
				initErr = fmt.Errorf("云端分片不完整或未找到 (missing=%v)", missing)
				return
			}
			chunkSeqs = seqs
			if rSz > 0 {
				resolvedRawSz = rSz
			}

			// 若 HTTP 网页通道可用，提前拉取 Webmail 分片映射（免 Base64 33% 膨胀）
			if GlobalWebmailClient != nil && GlobalWebmailClient.IsSessionValid() && cfg.HTTPDownloadConcurrency > 0 {
				hash12 := ""
				if len(node.SHA256) >= 12 {
					hash12 = node.SHA256[:12]
				}
				if m, wErr := GlobalWebmailClient.LocateWebmailChunkMap(targetBox, hash12, node.ID); wErr == nil && len(m) > 0 {
					wmMap = m
				}
			}
		})
		return initErr
	}

	// 若节点缺少 ChunkSizeBytes（极端老数据），提前同步一次布局修正步长
	if node.ChunkSizeBytes <= 0 && node.TotalChunks > 1 {
		if err := ensureLayout(); err == nil && resolvedRawSz > 0 {
			rawChunkSize = resolvedRawSz
		}
	}

	fetcher := func(chunkIdx int) ([]byte, error) {
		// 优先命中本地已完整下载的 .zip 文件（零网络流量）
		if localZip := e.findLocalCompleteZipPath(&node); localZip != "" {
			if f, err := os.Open(localZip); err == nil {
				defer f.Close()
				off := int64(chunkIdx-1) * rawChunkSize
				length := rawChunkSize
				if off+length > node.Size {
					length = node.Size - off
				}
				if length > 0 {
					buf := make([]byte, length)
					n, rErr := f.ReadAt(buf, off)
					if rErr == nil || (rErr == io.EOF && n > 0) {
						return buf[:n], nil
					}
				}
			}
		}

		if err := ensureLayout(); err != nil {
			return nil, err
		}
		if chunkIdx < 1 || chunkIdx > len(chunkSeqs) {
			return nil, fmt.Errorf("分片序号 #%d 超出范围 (总计 %d 片)", chunkIdx, len(chunkSeqs))
		}

		var rawMsg []byte
		var fetchErr error

		// 1. 优先走 HTTP Webmail 极速单分片直下（免 Base64）
		if wmMap != nil {
			if wmItem, ok := wmMap[chunkIdx]; ok && GlobalWebmailClient != nil && GlobalWebmailClient.IsSessionValid() {
				e.LogDebug("PREVIEW", fmt.Sprintf("ZIP 拉片(HTTP): %s #%d/%d", node.Name, chunkIdx, len(chunkSeqs)))
				rawMsg, fetchErr = GlobalWebmailClient.DownloadAttachmentBytesWithProgress(wmItem.MailID, wmItem.AttachFileID, wmItem.AttachName, nil)
				if fetchErr != nil {
					e.LogWarn("PREVIEW", fmt.Sprintf("ZIP HTTP 拉片 #%d 失败(%v)，回退 IMAP", chunkIdx, fetchErr))
					rawMsg = nil
				}
			}
		}

		// 2. 回退独立短连接 IMAP 拉取单分片
		if len(rawMsg) == 0 {
			isoCli := e.imapClient.NewIsolatedClient()
			if isoCli == nil {
				return nil, fmt.Errorf("无法创建独立 IMAP 拉片连接")
			}
			if cErr := isoCli.Connect(); cErr != nil {
				return nil, fmt.Errorf("连接 IMAP 拉片失败: %w", cErr)
			}
			defer isoCli.Close()

			if targetBox != "" {
				if sErr := isoCli.SelectFolderOnly(targetBox); sErr != nil {
					return nil, fmt.Errorf("选择目录 [%s] 失败: %w", targetBox, sErr)
				}
			}
			e.LogDebug("PREVIEW", fmt.Sprintf("ZIP 拉片(IMAP): %s #%d/%d", node.Name, chunkIdx, len(chunkSeqs)))
			rawMsg, fetchErr = isoCli.FetchRawMessageBody(chunkSeqs[chunkIdx-1])
			if fetchErr != nil {
				return nil, fmt.Errorf("拉取分片 #%d 失败: %w", chunkIdx, fetchErr)
			}
		}

		var encAttachment []byte
		if bytes.HasPrefix(rawMsg, []byte(MagicBytes)) {
			encAttachment = rawMsg
		} else {
			encAttachment = extractAttachmentFromMIME(rawMsg)
		}
		if len(encAttachment) == 0 {
			return nil, fmt.Errorf("分片 #%d 附件为空", chunkIdx)
		}
		plain, err := e.DecryptNodeData(encAttachment, &node)
		if err != nil {
			return nil, fmt.Errorf("分片 #%d 解密失败: %w", chunkIdx, err)
		}
		decompressed, decErr := decompressDeflateStream(plain)
		if decErr != nil {
			decompressed = plain
		}
		return decompressed, nil
	}

	return NewChunkedZipReaderAt(node.Size, rawChunkSize, cacheDir, fetcher), nil
}

// GetZipFolderEntries 获取 ZIP 文件夹内部完整目录树（优先命中本地 JSON 缓存，否则仅按需拉取末尾切片解析 Central Directory）
func (e *StorageEngine) GetZipFolderEntries(node FileNode) ([]ZipEntryInfo, error) {
	cacheDir := filepath.Join("temp", "zip_chunks", zipCacheKeyForNode(&node))
	entriesCachePath := filepath.Join(cacheDir, "entries.json")

	if data, err := os.ReadFile(entriesCachePath); err == nil && len(data) > 0 {
		var cached []ZipEntryInfo
		if json.Unmarshal(data, &cached) == nil {
			return cached, nil
		}
	}

	readerAt, err := e.OpenChunkedZipReaderAt(node)
	if err != nil {
		return nil, err
	}

	zr, err := zip.NewReader(readerAt, node.Size)
	if err != nil {
		return nil, fmt.Errorf("解析 ZIP 目录结构失败: %w", err)
	}

	entries, _ := BuildZipEntriesFromReader(zr, false)

	if err := os.MkdirAll(cacheDir, 0755); err == nil {
		if jBytes, jErr := json.Marshal(entries); jErr == nil {
			tmpPath := entriesCachePath + ".tmp"
			if os.WriteFile(tmpPath, jBytes, 0644) == nil {
				_ = os.Rename(tmpPath, entriesCachePath)
			}
		}
	}
	return entries, nil
}

// SaveZipEntriesCache 上传打包完成后立即写入本地目录树缓存，首次点开直接零延迟秒开
func SaveZipEntriesCache(node FileNode, entries []ZipEntryInfo) {
	if len(entries) == 0 {
		return
	}
	cacheDir := filepath.Join("temp", "zip_chunks", zipCacheKeyForNode(&node))
	if err := os.MkdirAll(cacheDir, 0755); err != nil {
		return
	}
	if jBytes, err := json.Marshal(entries); err == nil {
		entriesCachePath := filepath.Join(cacheDir, "entries.json")
		tmpPath := entriesCachePath + ".tmp"
		if os.WriteFile(tmpPath, jBytes, 0644) == nil {
			_ = os.Rename(tmpPath, entriesCachePath)
		}
	}
}

// RemoveZipFolderCache 删除节点时清理其本地分片与目录缓存
func RemoveZipFolderCache(node *FileNode) {
	if node == nil || !node.IsZipFolder {
		return
	}
	cacheDir := filepath.Join("temp", "zip_chunks", zipCacheKeyForNode(node))
	_ = os.RemoveAll(cacheDir)
}

// detectPreviewContentType 统一推导预览 MIME 类型（支持图片、视频、音频、PDF、纯文本/代码）
func detectPreviewContentType(fileName string) string {
	ext := strings.ToLower(filepath.Ext(fileName))
	switch ext {
	// 视频
	case ".mp4", ".m4v":
		return "video/mp4"
	case ".webm":
		return "video/webm"
	case ".mov":
		return "video/quicktime"
	case ".mkv":
		return "video/webm"
	// 音频
	case ".mp3":
		return "audio/mpeg"
	case ".wav":
		return "audio/wav"
	case ".ogg", ".oga":
		return "audio/ogg"
	case ".m4a", ".aac":
		return "audio/mp4"
	case ".flac":
		return "audio/flac"
	case ".opus":
		return "audio/opus"
	// 图片
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".png":
		return "image/png"
	case ".webp":
		return "image/webp"
	case ".gif":
		return "image/gif"
	case ".bmp":
		return "image/bmp"
	case ".svg":
		return "image/svg+xml"
	// PDF
	case ".pdf":
		return "application/pdf"
	// 纯文本与代码（统一以 text/plain; charset=utf-8 返回，防浏览器把 HTML/SVG 当脚本执行引发 XSS）
	case ".txt", ".md", ".markdown", ".log", ".json", ".jsonl", ".yaml", ".yml",
		".toml", ".ini", ".conf", ".cfg", ".env", ".csv", ".tsv", ".xml", ".sql",
		".html", ".htm", ".css", ".scss", ".less", ".js", ".jsx", ".ts", ".tsx",
		".vue", ".svelte", ".go", ".py", ".java", ".kt", ".c", ".cpp", ".cc", ".h",
		".hpp", ".rs", ".rb", ".php", ".cs", ".swift", ".sh", ".bash", ".ps1",
		".bat", ".cmd", ".dockerfile", ".gitignore", ".properties":
		return "text/plain; charset=utf-8"
	default:
		ct := mime.TypeByExtension(ext)
		if ct == "" {
			return "application/octet-stream"
		}
		// 强制避免 text/html、xhtml、xml 等可执行文档触发同源脚本执行
		lowerCT := strings.ToLower(ct)
		if strings.HasPrefix(lowerCT, "text/html") ||
			strings.HasPrefix(lowerCT, "application/xhtml") ||
			strings.HasPrefix(lowerCT, "text/xml") ||
			strings.HasPrefix(lowerCT, "application/xml") ||
			strings.Contains(lowerCT, "+xml") {
			return "text/plain; charset=utf-8"
		}
		return ct
	}
}

// isTextPreviewExt 判断是否为文本/代码类预览后缀
func isTextPreviewExt(fileName string) bool {
	return strings.HasPrefix(detectPreviewContentType(fileName), "text/plain")
}

// ResolveZipEntryDataOffset 针对单个目标文件惰性解析其在 ZIP 中的精确 DataOffset（仅读取该文件所在分片的 30B Local Header，绝不触碰其他文件分片）
func ResolveZipEntryDataOffset(readerAt io.ReaderAt, zipSize int64, relPath string) (int64, error) {
	zr, err := zip.NewReader(readerAt, zipSize)
	if err != nil {
		return -1, err
	}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/") {
			continue
		}
		cleanRel, cErr := sanitizeZipEntryRelPath(f.Name)
		if cErr != nil {
			continue
		}
		if cleanRel == relPath {
			return f.DataOffset()
		}
	}
	return -1, fmt.Errorf("未在 ZIP 中找到条目: %s", relPath)
}

// OpenZipEntryStream 根据方案 B 按需读取 ZIP 内部指定文件：
// - Store 模式返回 io.ReadSeeker（原生支持 HTTP 206 Range 边下边播与视频拖动）；
// - Deflate 模式返回流式解压后的 io.ReadCloser（只拉取该条目跨越的 1~2 个分片）。
func OpenZipEntryStream(readerAt io.ReaderAt, zipSize int64, entry ZipEntryInfo) (readSeeker io.ReadSeeker, streamReader io.ReadCloser, err error) {
	if entry.IsDir {
		return nil, nil, fmt.Errorf("不能预览目录节点")
	}
	dataOff := entry.DataOffset
	if dataOff < 0 {
		resolved, rErr := ResolveZipEntryDataOffset(readerAt, zipSize, entry.Path)
		if rErr != nil {
			return nil, nil, rErr
		}
		dataOff = resolved
	}
	if entry.Method == zip.Store {
		sr := io.NewSectionReader(readerAt, dataOff, entry.Size)
		return sr, nil, nil
	}
	if entry.Method == zip.Deflate {
		sr := io.NewSectionReader(readerAt, dataOff, entry.CompressedSize)
		fr := flate.NewReader(sr)
		return nil, fr, nil
	}
	return nil, nil, fmt.Errorf("不支持的 ZIP 压缩算法: %d", entry.Method)
}

// PackMultipartFolderToZip 从 multipart 表单流式打包文件夹为本地临时标准 ZIP 文件
type ZipPackInputFile struct {
	RelPath string
	ModTime time.Time
	Reader  io.Reader
}

// CreateZipArchiveFromStream 通用打包工具：将目录列表与文件流写入临时 ZIP 并返回精确索引元数据
func CreateZipArchiveFromStream(ctx context.Context, destZipPath string, emptyDirs []string, nextFile func() (*ZipPackInputFile, error), onProgress func(writtenBytes int64)) (zipSize int64, fileCount int, entries []ZipEntryInfo, err error) {
	if err = os.MkdirAll(filepath.Dir(destZipPath), 0755); err != nil {
		return 0, 0, nil, err
	}
	outF, err := os.Create(destZipPath)
	if err != nil {
		return 0, 0, nil, err
	}
	cleanupOnErr := func() {
		_ = outF.Close()
		_ = os.Remove(destZipPath)
	}

	zw := zip.NewWriter(outF)
	addedDirs := make(map[string]bool)
	var writtenTotal int64

	addDirEntry := func(rel string) error {
		cleanDir, cErr := sanitizeZipEntryRelPath(rel)
		if cErr != nil {
			return nil
		}
		if addedDirs[cleanDir] {
			return nil
		}
		hdr := &zip.FileHeader{
			Name:     cleanDir + "/",
			Method:   zip.Store,
			Modified: time.Now(),
		}
		if _, wErr := zw.CreateHeader(hdr); wErr != nil {
			return wErr
		}
		addedDirs[cleanDir] = true
		return nil
	}

	for _, d := range emptyDirs {
		if ctx != nil && ctx.Err() != nil {
			cleanupOnErr()
			return 0, 0, nil, ctx.Err()
		}
		if err = addDirEntry(d); err != nil {
			cleanupOnErr()
			return 0, 0, nil, err
		}
	}

	buf := make([]byte, 256*1024)
	for {
		if ctx != nil && ctx.Err() != nil {
			cleanupOnErr()
			return 0, 0, nil, ctx.Err()
		}
		item, nErr := nextFile()
		if nErr == io.EOF {
			break
		}
		if nErr != nil {
			cleanupOnErr()
			return 0, 0, nil, nErr
		}
		if item == nil {
			continue
		}
		cleanRel, cErr := sanitizeZipEntryRelPath(item.RelPath)
		if cErr != nil {
			// 安全丢弃非法路径条目
			_, _ = io.Copy(io.Discard, item.Reader)
			continue
		}

		modTime := item.ModTime
		if modTime.IsZero() {
			modTime = time.Now()
		}
		hdr := &zip.FileHeader{
			Name:     cleanRel,
			Method:   zipMethodForFile(cleanRel),
			Modified: modTime,
		}
		w, wErr := zw.CreateHeader(hdr)
		if wErr != nil {
			cleanupOnErr()
			return 0, 0, nil, wErr
		}
		for {
			if ctx != nil && ctx.Err() != nil {
				cleanupOnErr()
				return 0, 0, nil, ctx.Err()
			}
			nr, rErr := item.Reader.Read(buf)
			if nr > 0 {
				if _, wrErr := w.Write(buf[:nr]); wrErr != nil {
					cleanupOnErr()
					return 0, 0, nil, wrErr
				}
				writtenTotal += int64(nr)
				if onProgress != nil {
					onProgress(writtenTotal)
				}
			}
			if rErr == io.EOF {
				break
			}
			if rErr != nil {
				cleanupOnErr()
				return 0, 0, nil, rErr
			}
		}
		fileCount++
	}

	if err = zw.Close(); err != nil {
		cleanupOnErr()
		return 0, 0, nil, err
	}
	fi, err := outF.Stat()
	if err != nil {
		cleanupOnErr()
		return 0, 0, nil, err
	}
	zipSize = fi.Size()

	// 直接基于刚写完的本地文件解析精确 DataOffset 与条目列表，零额外磁盘拷贝
	if _, err = outF.Seek(0, io.SeekStart); err == nil {
		if zr, zErr := zip.NewReader(outF, zipSize); zErr == nil {
			entries, fileCount = BuildZipEntriesFromReader(zr, true)
		}
	}
	_ = outF.Close()
	return zipSize, fileCount, entries, nil
}
