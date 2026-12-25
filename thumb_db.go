package main

import (
	"bytes"
	"encoding/gob"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// detectAllowedRasterImageMIME 仅允许安全的光栅图像格式（阻断 HTML/SVG/脚本等 XSS 载荷）
func detectAllowedRasterImageMIME(data []byte) (string, bool) {
	if len(data) == 0 {
		return "", false
	}
	if len(data) >= 12 && bytes.Equal(data[0:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")) {
		return "image/webp", true
	}
	ct := http.DetectContentType(data)
	switch ct {
	case "image/webp", "image/jpeg", "image/png", "image/gif":
		return ct, true
	default:
		return "", false
	}
}

const thumbDBFile = "cache/thumbs.db"

var (
	thumbDBMu        sync.RWMutex
	thumbDBLoaded    bool
	thumbDBDirty     bool
	thumbFlushTimer  *time.Timer
	thumbPersistLock sync.Mutex
	thumbDBMap       = make(map[string][]byte)
	thumbMemMap      = make(map[string][]byte)
	noThumbMap       = make(map[string]bool)
)

// HasNoThumb 判断此文件是否已被判定为无缩略图或解密损坏 (负缓存，0ms直接阻断后续重复拉取)
func (e *StorageEngine) HasNoThumb(sha256Key string) bool {
	if sha256Key == "" {
		return false
	}
	thumbDBMu.RLock()
	defer thumbDBMu.RUnlock()
	return noThumbMap[sha256Key]
}

// MarkNoThumb 记录此文件无有效缩略图 (负缓存命中)，防止向云端重复发起漫长无效的 IMAP 请求
func (e *StorageEngine) MarkNoThumb(sha256Key string) {
	if sha256Key == "" {
		return
	}
	thumbDBMu.Lock()
	noThumbMap[sha256Key] = true
	thumbDBMu.Unlock()
}

// loadThumbDBLocked 仅在文件不存在或成功解码时置位 thumbDBLoaded，防止瞬时读失败导致下次写入覆写清空整个本地缩略图库
func loadThumbDBLocked() {
	if thumbDBLoaded {
		return
	}
	data, err := os.ReadFile(filepath.FromSlash(thumbDBFile))
	if err != nil {
		if os.IsNotExist(err) {
			thumbDBLoaded = true
		}
		return
	}
	if len(data) == 0 {
		thumbDBLoaded = true
		return
	}
	var m map[string][]byte
	if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&m); err == nil && m != nil {
		thumbDBMap = m
		thumbDBLoaded = true
		return
	}
	// 磁盘库损坏时先备份再以空库就绪，避免每次读取反复失败或静默丢失旧文件
	dbPath := filepath.FromSlash(thumbDBFile)
	_ = os.Rename(dbPath, fmt.Sprintf("%s.corrupt.%d", dbPath, time.Now().Unix()))
	thumbDBMap = make(map[string][]byte)
	thumbDBLoaded = true
}

// FlushThumbDB 将脏数据快照在无全局读锁阻塞状态下异步/退出时原子落盘，彻底消除 O(N^2) 写放大
func FlushThumbDB() {
	thumbDBMu.Lock()
	if !thumbDBDirty || !thumbDBLoaded {
		thumbDBMu.Unlock()
		return
	}
	if thumbFlushTimer != nil {
		thumbFlushTimer.Stop()
		thumbFlushTimer = nil
	}
	snap := make(map[string][]byte, len(thumbDBMap))
	for k, v := range thumbDBMap {
		snap[k] = v
	}
	thumbDBDirty = false
	thumbDBMu.Unlock()

	thumbPersistLock.Lock()
	defer thumbPersistLock.Unlock()

	restoreDirty := func() {
		thumbDBMu.Lock()
		thumbDBDirty = true
		thumbDBMu.Unlock()
	}

	dbPath := filepath.FromSlash(thumbDBFile)
	_ = os.MkdirAll(filepath.Dir(dbPath), 0755)
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(snap); err != nil {
		restoreDirty()
		return
	}
	tmpPath := dbPath + ".tmp"
	if err := os.WriteFile(tmpPath, buf.Bytes(), 0644); err != nil {
		restoreDirty()
		return
	}
	for i := 0; i < 3; i++ {
		if err := os.Rename(tmpPath, dbPath); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = os.Remove(tmpPath)
	restoreDirty()
}

func scheduleThumbDBFlushLocked() {
	thumbDBDirty = true
	if thumbFlushTimer != nil {
		thumbFlushTimer.Reset(2 * time.Second)
		return
	}
	thumbFlushTimer = time.AfterFunc(2*time.Second, func() {
		FlushThumbDB()
	})
}

// ClearMemThumbs 清空进程内临时缩略图缓存（关闭本地缓存开关或切换账号时调用）
func (e *StorageEngine) ClearMemThumbs() {
	thumbDBMu.Lock()
	thumbMemMap = make(map[string][]byte)
	noThumbMap = make(map[string]bool)
	thumbDBMu.Unlock()
}

// EvictCachedThumb 清理指定哈希的缩略图缓存
func (e *StorageEngine) EvictCachedThumb(sha256Key string) {
	if sha256Key == "" {
		return
	}
	thumbDBMu.Lock()
	loadThumbDBLocked()
	delete(thumbMemMap, sha256Key)
	delete(noThumbMap, sha256Key)
	if thumbDBLoaded {
		if _, ok := thumbDBMap[sha256Key]; ok {
			delete(thumbDBMap, sha256Key)
			scheduleThumbDBFlushLocked()
		}
	}
	thumbDBMu.Unlock()
}

// GetCachedThumb 统一读取缩略图：加载后走 RLock 无阻塞读路径，极大提升多图网格并发渲染速度
func (e *StorageEngine) GetCachedThumb(sha256Key string) ([]byte, bool) {
	if sha256Key == "" {
		return nil, false
	}
	configLock.RLock()
	useLocalDB := GlobalConfig.IsThumbLocalCacheEnabled()
	configLock.RUnlock()

	if useLocalDB {
		thumbDBMu.RLock()
		loaded := thumbDBLoaded
		var b []byte
		var ok bool
		if loaded {
			b, ok = thumbDBMap[sha256Key]
		}
		thumbDBMu.RUnlock()

		if !loaded {
			thumbDBMu.Lock()
			loadThumbDBLocked()
			b, ok = thumbDBMap[sha256Key]
			thumbDBMu.Unlock()
		}
		if ok && len(b) > 0 {
			cp := make([]byte, len(b))
			copy(cp, b)
			return cp, true
		}
		return nil, false
	}

	thumbDBMu.RLock()
	b, ok := thumbMemMap[sha256Key]
	thumbDBMu.RUnlock()
	if ok && len(b) > 0 {
		cp := make([]byte, len(b))
		copy(cp, b)
		return cp, true
	}
	return nil, false
}

// SaveCachedThumb 统一写入缩略图：开启本地库时合并延迟落盘，关闭时仅存当前会话内存
func (e *StorageEngine) SaveCachedThumb(sha256Key string, data []byte) {
	if sha256Key == "" || len(data) == 0 {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)

	configLock.RLock()
	useLocalDB := GlobalConfig.IsThumbLocalCacheEnabled()
	configLock.RUnlock()

	thumbDBMu.Lock()
	delete(noThumbMap, sha256Key)
	if useLocalDB {
		loadThumbDBLocked()
		if thumbDBLoaded {
			thumbDBMap[sha256Key] = cp
			scheduleThumbDBFlushLocked()
		} else {
			thumbMemMap[sha256Key] = cp
		}
	} else {
		thumbMemMap[sha256Key] = cp
	}
	thumbDBMu.Unlock()
}

// SaveCachedThumbIfAbsent 仅当目标哈希尚无缓存且数据通过安全光栅图像校验时写入，防止外部恶意分享覆盖投毒已有文件缩略图
func (e *StorageEngine) SaveCachedThumbIfAbsent(sha256Key string, data []byte) bool {
	if sha256Key == "" || len(data) == 0 || len(data) > 512*1024 {
		return false
	}
	if _, ok := detectAllowedRasterImageMIME(data); !ok {
		return false
	}
	cp := make([]byte, len(data))
	copy(cp, data)

	configLock.RLock()
	useLocalDB := GlobalConfig.IsThumbLocalCacheEnabled()
	configLock.RUnlock()

	thumbDBMu.Lock()
	defer thumbDBMu.Unlock()
	if useLocalDB {
		loadThumbDBLocked()
		if thumbDBLoaded {
			if existing, ok := thumbDBMap[sha256Key]; ok && len(existing) > 0 {
				return false
			}
			delete(noThumbMap, sha256Key)
			thumbDBMap[sha256Key] = cp
			scheduleThumbDBFlushLocked()
			return true
		}
	}
	if existing, ok := thumbMemMap[sha256Key]; ok && len(existing) > 0 {
		return false
	}
	delete(noThumbMap, sha256Key)
	thumbMemMap[sha256Key] = cp
	return true
}
