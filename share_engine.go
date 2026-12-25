package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/mail"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	shareReceiverMu  sync.Mutex
	shareFirstSeenMu sync.Mutex
	shareFirstSeen   = make(map[string]time.Time)
)

const (
	maxShareFilesPerManifest = 5000
	maxShareDirsPerManifest  = 2000
	maxShareChunksPerFile    = 10000
	maxShareThumbDecodedLen  = 512 * 1024
)

// archiveConflictingNodeInMap 将占用了目标路径 vPath 的老节点按「改老保留新」重命名为带时间戳的防撞名称；
// 若老节点为普通虚拟文件夹，同步递归迁移其下全部子目录与子文件，杜绝子项脱节。
func archiveConflictingNodeInMap(files map[string]FileNode, vPath string) string {
	existingNode, exists := files[vPath]
	if !exists {
		return ""
	}

	dir := path.Dir(existingNode.VirtualPath)
	ext := ""
	if !existingNode.IsDir && !existingNode.IsZipFolder {
		ext = filepath.Ext(existingNode.Name)
	}
	base := strings.TrimSuffix(existingNode.Name, ext)
	timestampStr := time.Now().Format("20060102_150405")

	buildCandidate := func(suffix string) (string, string) {
		candName := fmt.Sprintf("%s_%s%s%s", base, timestampStr, suffix, ext)
		candPath := path.Join(dir, candName)
		if dir == "/" {
			candPath = "/" + candName
		}
		candPath = filepath.ToSlash(candPath)
		return candName, candPath
	}

	newOldName, newOldVPath := buildCandidate("")
	if _, clash := files[newOldVPath]; clash {
		for i := 1; i <= 999; i++ {
			cName, cPath := buildCandidate(fmt.Sprintf("_%d", i))
			if _, exists2 := files[cPath]; !exists2 {
				newOldName, newOldVPath = cName, cPath
				break
			}
		}
	}

	delete(files, vPath)
	existingNode.Name = newOldName
	existingNode.VirtualPath = newOldVPath
	files[newOldVPath] = existingNode

	if existingNode.IsDir {
		type childReloc struct {
			oldP string
			newP string
			node FileNode
		}
		var relocs []childReloc
		prefix := vPath + "/"
		for p, child := range files {
			if strings.HasPrefix(p, prefix) {
				relocs = append(relocs, childReloc{
					oldP: p,
					newP: newOldVPath + p[len(vPath):],
					node: child,
				})
			}
		}
		for _, r := range relocs {
			delete(files, r.oldP)
			r.node.VirtualPath = r.newP
			files[r.newP] = r.node
		}
	}

	return newOldName
}

// ensureDirRecursiveInMap 递归补齐父目录；若中途遇到同名非目录节点（文件/ZIP 文件夹），先安全归档再建目录
func ensureDirRecursiveInMap(files map[string]FileNode, vPath string) {
	parts := strings.Split(strings.Trim(vPath, "/"), "/")
	curDir := ""
	for i := 0; i < len(parts)-1; i++ {
		if parts[i] == "" {
			continue
		}
		curDir += "/" + parts[i]
		if existing, ok := files[curDir]; ok {
			if existing.IsDir {
				continue
			}
			archiveConflictingNodeInMap(files, curDir)
		}
		files[curDir] = FileNode{
			ID:          fmt.Sprintf("dir_%d_%d", time.Now().UnixNano(), i),
			Name:        parts[i],
			VirtualPath: curDir,
			IsDir:       true,
			StorageType: StorageTypeDir,
			ModTime:     time.Now(),
		}
	}
}

// archiveConflictingNodeLocked 调用方须已持有 e.indexLock 写锁。
func (e *StorageEngine) archiveConflictingNodeLocked(vPath string) string {
	return archiveConflictingNodeInMap(e.masterIndex.Files, vPath)
}

// ResolveSameNameConflict 同名文件/文件夹冲突处理规范：
// 1. 若全网盘已存在完全相同哈希的文件 -> 返回 duplicateNode (可直接秒传)
// 2. 若目标路径已存在同名但哈希不同的文件/文件夹 -> 按「改老保留新」将老项重命名为 "原名_YYYYMMDD_HHMMSS[_N].ext"
func (e *StorageEngine) ResolveSameNameConflict(vPath, newFileHash string) (duplicateNode *FileNode, finalVPath string) {
	e.indexLock.Lock()
	defer e.indexLock.Unlock()

	finalVPath = vPath

	// 1. 全局哈希去重比对 (全盘秒传检测)
	if newFileHash != "" {
		for _, f := range e.masterIndex.Files {
			if !f.IsDir && f.SHA256 != "" && strings.EqualFold(f.SHA256, newFileHash) {
				dup := f
				duplicateNode = &dup
				break
			}
		}
	}

	// 2. 目标路径同名检测
	existingNode, exists := e.masterIndex.Files[vPath]
	if !exists {
		return duplicateNode, finalVPath
	}

	// 若同名且哈希完全一致，直接走秒传逻辑
	if !existingNode.IsDir && existingNode.SHA256 != "" && strings.EqualFold(existingNode.SHA256, newFileHash) {
		duplicateNode = &existingNode
		return duplicateNode, finalVPath
	}

	// 若同名但内容不同 -> 严格执行【改老保留新】
	newOldName := e.archiveConflictingNodeLocked(vPath)
	e.LogInfo("ENGINE", fmt.Sprintf("同名冲突，旧项重命名为: %s", newOldName))
	return duplicateNode, finalVPath
}

// ensureDirRecursiveLocked 递归确保 vPath 所有父级目录存在；
// 若某级父路径已被非普通目录节点（如 ZIP 压缩文件夹或同名普通文件）占用，按「改老保留新」将其归档改名后再建普通目录。
func (e *StorageEngine) ensureDirRecursiveLocked(vPath string) {
	parts := strings.Split(strings.Trim(vPath, "/"), "/")
	cur := ""
	for i := 0; i < len(parts)-1; i++ {
		cur += "/" + parts[i]
		if existing, ok := e.masterIndex.Files[cur]; ok {
			if existing.IsDir {
				continue
			}
			newOldName := e.archiveConflictingNodeLocked(cur)
			e.LogInfo("ENGINE", fmt.Sprintf("父目录路径冲突，旧项 [%s] 自动重命名为: %s", cur, newOldName))
		}
		e.masterIndex.Files[cur] = FileNode{
			ID:          fmt.Sprintf("dir_%d_%d", time.Now().UnixNano(), i),
			Name:        parts[i],
			VirtualPath: cur,
			IsDir:       true,
			StorageType: StorageTypeDir,
			ModTime:     time.Now(),
		}
	}
}

// EnsureDirRecursive 递归确保虚拟路径的所有父级目录在主索引中存在
func (e *StorageEngine) EnsureDirRecursive(vPath string) {
	e.indexLock.Lock()
	defer e.indexLock.Unlock()
	e.ensureDirRecursiveLocked(vPath)
}

// MoveFileToFolder 支持跨隔离空间的单个文件/文件夹物理迁移（复用批量事务实现）
func (e *StorageEngine) MoveFileToFolder(vPath, targetFolder, targetDir string) error {
	return e.MoveFilesToFolder([]string{vPath}, targetFolder, targetDir)
}

// MoveFilesToFolder 批量跨隔离空间物理迁移（单次报头扫描 + 单次批量 COPY + 单次双端索引更新 + 仅清理源空间无引用分片，避免 O(N) 扫描与 2N 次索引提交）
func (e *StorageEngine) MoveFilesToFolder(paths []string, targetFolder, targetDir string) error {
	targetFolder = strings.TrimSpace(targetFolder)
	targetDir = strings.TrimSpace(targetDir)
	if targetDir == "" {
		targetDir = "/"
	}
	if targetDir != "/" && strings.HasSuffix(targetDir, "/") {
		targetDir = strings.TrimSuffix(targetDir, "/")
	}

	var cleanPaths []string
	seenPath := make(map[string]bool)
	for _, rawP := range paths {
		p := strings.TrimSpace(rawP)
		if p != "" && p != "/" && !seenPath[p] {
			seenPath[p] = true
			cleanPaths = append(cleanPaths, p)
		}
	}
	if len(cleanPaths) == 0 {
		return nil
	}

	canonicalTarget := ToCanonicalFolder(targetFolder)

	configLock.RLock()
	currentFolder := GlobalConfig.StorageFolder
	configLock.RUnlock()

	// 1. 若目标空间恰好是当前空间，则退化为本空间的普通内部移动（无需发起 IMAP LIST）
	if canonicalTarget == currentFolder || targetFolder == ToDisplayFolder(currentFolder) {
		return e.MoveItems(cleanPaths, targetDir)
	}

	actualTarget := e.imapClient.FindActualMailboxName(targetFolder)

	// 2. 提取全部待迁移根项及其子项，并计算源空间剩余节点引用计数（保护 CoW 副本与去重文件）
	type moveGroup struct {
		rootPath string
		rootNode FileNode
		nodes    []FileNode
	}

	e.indexLock.RLock()
	var groups []moveGroup
	var allNodesToMove []FileNode
	movingPaths := make(map[string]bool)

	for _, vPath := range cleanPaths {
		rootNode, exists := e.masterIndex.Files[vPath]
		if !exists {
			e.indexLock.RUnlock()
			return fmt.Errorf("原文件/目录不存在: %s", vPath)
		}
		grpNodes := []FileNode{rootNode}
		movingPaths[vPath] = true
		if rootNode.IsDir {
			prefix := vPath + "/"
			for p, child := range e.masterIndex.Files {
				if strings.HasPrefix(p, prefix) {
					grpNodes = append(grpNodes, child)
					movingPaths[p] = true
				}
			}
		}
		groups = append(groups, moveGroup{rootPath: vPath, rootNode: rootNode, nodes: grpNodes})
		allNodesToMove = append(allNodesToMove, grpNodes...)
	}

	remainingIDs := make(map[string]bool)
	remainingHashes := make(map[string]bool)
	for p, other := range e.masterIndex.Files {
		if movingPaths[p] || other.IsDir {
			continue
		}
		if other.ID != "" {
			remainingIDs[other.ID] = true
			if base := baseIDFromCopy(other.ID); base != "" {
				remainingIDs[base] = true
			}
		}
		if other.SHA256 != "" {
			remainingHashes[other.SHA256] = true
		}
	}
	e.indexLock.RUnlock()

	isSharedInSource := func(n FileNode) bool {
		if n.ID != "" {
			if remainingIDs[n.ID] {
				return true
			}
			if base := baseIDFromCopy(n.ID); base != "" && remainingIDs[base] {
				return true
			}
		}
		if n.SHA256 != "" && remainingHashes[n.SHA256] {
			return true
		}
		return false
	}

	e.LogInfo("ENGINE", fmt.Sprintf("批量跨空间移动 %d 个根项 (%d 总项): [%s] -> [%s]:%s",
		len(groups), len(allNodesToMove), ToDisplayFolder(currentFolder), ToDisplayFolder(targetFolder), targetDir))

	// 步骤 A: 单次拉取原空间报头，统一批量 COPY 至目标空间，并区分源空间无引用分片
	if err := e.imapClient.EnsureAndSelectFolder(currentFolder); err != nil {
		return fmt.Errorf("跨空间移动前选定原空间失败: %w", err)
	}

	var copySeqs []uint32
	var removableUIDs []uint32
	var removableSeqs []uint32
	if len(allNodesToMove) > 0 {
		headers, hErr := e.imapClient.FetchAllHeadersFast()
		if hErr != nil {
			return fmt.Errorf("跨空间移动前拉取原空间分片列表失败: %w", hErr)
		}
		seqToUID := make(map[uint32]uint32, len(headers))
		for _, h := range headers {
			if h.SeqNum > 0 {
				seqToUID[h.SeqNum] = h.UID
			}
		}

		allCopySet := make(map[uint32]bool)
		keepInSourceSet := make(map[uint32]bool)
		for _, n := range allNodesToMove {
			if n.IsDir {
				continue
			}
			cSeqs := e.LocateChunkSeqsForNode(&n, headers)
			shared := isSharedInSource(n)
			for _, s := range cSeqs {
				allCopySet[s] = true
				if shared {
					keepInSourceSet[s] = true
				}
			}
		}
		for s := range allCopySet {
			copySeqs = append(copySeqs, s)
			if !keepInSourceSet[s] {
				removableSeqs = append(removableSeqs, s)
				if uid := seqToUID[s]; uid > 0 {
					removableUIDs = append(removableUIDs, uid)
				}
			}
		}

		if len(copySeqs) > 0 {
			if err := e.imapClient.CopyMessages(copySeqs, currentFolder, actualTarget); err != nil {
				return fmt.Errorf("云端分片邮件复制至目标空间失败: %w", err)
			}
			e.LogDebug("ENGINE", fmt.Sprintf("已批量复制 %d 封分片至 [%s] (源空间保留共享引用 %d 封)", len(copySeqs), ToDisplayFolder(actualTarget), len(keepInSourceSet)))
		}
	}

	// 步骤 B: 单次事务批量更新目标空间主索引
	targetIdx, err := e.UpdateRemoteFolderIndex(actualTarget, func(targetIdx *MasterIndex) error {
		for _, grp := range groups {
			var newRootPath string
			destName := grp.rootNode.Name
			if targetDir == "/" {
				newRootPath = "/" + destName
			} else {
				newRootPath = targetDir + "/" + destName
			}
			if _, clash := targetIdx.Files[newRootPath]; clash {
				var nameWithoutExt, ext string
				if grp.rootNode.IsDir {
					nameWithoutExt = grp.rootNode.Name
				} else {
					ext = filepath.Ext(grp.rootNode.Name)
					nameWithoutExt = strings.TrimSuffix(grp.rootNode.Name, ext)
				}
				for i := 1; i <= 999; i++ {
					cand := fmt.Sprintf("%s (%d)%s", nameWithoutExt, i, ext)
					p := targetDir + "/" + cand
					if targetDir == "/" {
						p = "/" + cand
					}
					if _, exists := targetIdx.Files[p]; !exists {
						destName = cand
						newRootPath = p
						break
					}
				}
			}

			for _, n := range grp.nodes {
				targetNode := n
				if n.VirtualPath == grp.rootPath {
					targetNode.Name = destName
					targetNode.VirtualPath = newRootPath
				} else {
					subRel := n.VirtualPath[len(grp.rootPath)+1:]
					targetNode.VirtualPath = newRootPath + "/" + subRel
				}
				ensureDirRecursiveInMap(targetIdx.Files, targetNode.VirtualPath)
				targetIdx.Files[targetNode.VirtualPath] = targetNode
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("写入目标空间主索引失败: %w", err)
	}
	e.LogDebug("ENGINE", fmt.Sprintf("目标空间 [%s] 索引已批量更新 (%d 项, v%d)",
		ToDisplayFolder(actualTarget), len(allNodesToMove), targetIdx.Version))

	// 步骤 C: 单次从原空间主索引批量移除并同步云端
	e.indexLock.Lock()
	for p := range movingPaths {
		delete(e.masterIndex.Files, p)
	}
	e.masterIndex.Version++
	e.masterIndex.LastUpdated = time.Now()
	e.indexLock.Unlock()
	if err := e.SyncMasterIndexToCloud(); err != nil {
		return fmt.Errorf("目标空间已写入，但同步原空间主索引失败: %w", err)
	}
	e.LogDebug("ENGINE", fmt.Sprintf("原空间已批量移除 %d 项并同步索引", len(movingPaths)))

	// 步骤 D: 双端索引落云后，批量按 UID 清理源空间无引用分片
	if len(removableUIDs) > 0 && len(removableUIDs) == len(removableSeqs) {
		if delErr := e.imapClient.DeleteAndExpungeByUIDs(currentFolder, removableUIDs); delErr != nil {
			e.LogWarn("ENGINE", fmt.Sprintf("清理原空间已迁移分片失败(可稍后对账清理): %v", delErr))
		}
	} else if len(removableSeqs) > 0 {
		if err := e.imapClient.EnsureAndSelectFolder(currentFolder); err == nil {
			if delErr := e.imapClient.DeleteAndExpunge(removableSeqs); delErr != nil {
				e.LogWarn("ENGINE", fmt.Sprintf("清理原空间已迁移分片失败(可稍后对账清理): %v", delErr))
			}
		}
	}

	_ = e.imapClient.EnsureAndSelectFolder(currentFolder)
	e.LogInfo("ENGINE", fmt.Sprintf("批量跨空间移动完成: %d 项 -> [%s]:%s",
		len(groups), ToDisplayFolder(targetFolder), targetDir))
	return nil
}

// CopyFileToFolder 支持跨隔离空间的单个文件/文件夹物理复制（复用批量事务实现）
func (e *StorageEngine) CopyFileToFolder(vPath, targetFolder, targetDir string) error {
	return e.CopyFilesToFolder([]string{vPath}, targetFolder, targetDir)
}

// CopyFilesToFolder 批量跨隔离空间物理复制（单次报头扫描 + 单次批量 IMAP COPY + 单次目标主索引更新）
func (e *StorageEngine) CopyFilesToFolder(paths []string, targetFolder, targetDir string) error {
	targetFolder = strings.TrimSpace(targetFolder)
	targetDir = strings.TrimSpace(targetDir)
	if targetDir == "" {
		targetDir = "/"
	}
	if targetDir != "/" && strings.HasSuffix(targetDir, "/") {
		targetDir = strings.TrimSuffix(targetDir, "/")
	}

	var cleanPaths []string
	seenPath := make(map[string]bool)
	for _, rawP := range paths {
		p := strings.TrimSpace(rawP)
		if p != "" && p != "/" && !seenPath[p] {
			seenPath[p] = true
			cleanPaths = append(cleanPaths, p)
		}
	}
	if len(cleanPaths) == 0 {
		return nil
	}

	canonicalTarget := ToCanonicalFolder(targetFolder)

	configLock.RLock()
	currentFolder := GlobalConfig.StorageFolder
	configLock.RUnlock()

	if canonicalTarget == currentFolder || targetFolder == ToDisplayFolder(currentFolder) {
		return e.CopyItems(cleanPaths, targetDir)
	}

	actualTarget := e.imapClient.FindActualMailboxName(targetFolder)

	type copyGroup struct {
		rootPath string
		rootNode FileNode
		nodes    []FileNode
	}

	e.indexLock.RLock()
	var groups []copyGroup
	var allNodesToCopy []FileNode
	for _, vPath := range cleanPaths {
		rootNode, exists := e.masterIndex.Files[vPath]
		if !exists {
			e.indexLock.RUnlock()
			return fmt.Errorf("原文件/目录不存在: %s", vPath)
		}
		grpNodes := []FileNode{rootNode}
		if rootNode.IsDir {
			prefix := vPath + "/"
			for p, child := range e.masterIndex.Files {
				if strings.HasPrefix(p, prefix) {
					grpNodes = append(grpNodes, child)
				}
			}
		}
		groups = append(groups, copyGroup{rootPath: vPath, rootNode: rootNode, nodes: grpNodes})
		allNodesToCopy = append(allNodesToCopy, grpNodes...)
	}
	e.indexLock.RUnlock()

	e.LogInfo("ENGINE", fmt.Sprintf("批量跨空间复制 %d 个根项 (%d 总项): [%s] -> [%s]:%s",
		len(groups), len(allNodesToCopy), ToDisplayFolder(currentFolder), ToDisplayFolder(targetFolder), targetDir))

	if err := e.imapClient.EnsureAndSelectFolder(currentFolder); err != nil {
		return fmt.Errorf("跨空间复制前选定原空间失败: %w", err)
	}
	if len(allNodesToCopy) > 0 {
		headers, hErr := e.imapClient.FetchAllHeadersFast()
		if hErr != nil {
			return fmt.Errorf("跨空间复制前拉取原空间分片列表失败: %w", hErr)
		}
		var seqs []uint32
		seqMap := make(map[uint32]bool)
		for _, n := range allNodesToCopy {
			if !n.IsDir {
				for _, s := range e.LocateChunkSeqsForNode(&n, headers) {
					seqMap[s] = true
				}
			}
		}
		for s := range seqMap {
			seqs = append(seqs, s)
		}
		if len(seqs) > 0 {
			if err := e.imapClient.CopyMessages(seqs, currentFolder, actualTarget); err != nil {
				return fmt.Errorf("云端分片邮件克隆至目标空间失败: %w", err)
			}
			e.LogDebug("ENGINE", fmt.Sprintf("已批量复制 %d 封分片至 [%s]", len(seqs), ToDisplayFolder(actualTarget)))
		}
	}

	targetIdx, err := e.UpdateRemoteFolderIndex(actualTarget, func(targetIdx *MasterIndex) error {
		for _, grp := range groups {
			var newRootPath string
			destName := grp.rootNode.Name
			if targetDir == "/" {
				newRootPath = "/" + destName
			} else {
				newRootPath = targetDir + "/" + destName
			}
			if _, clash := targetIdx.Files[newRootPath]; clash {
				var nameWithoutExt, ext string
				if grp.rootNode.IsDir {
					nameWithoutExt = grp.rootNode.Name
				} else {
					ext = filepath.Ext(grp.rootNode.Name)
					nameWithoutExt = strings.TrimSuffix(grp.rootNode.Name, ext)
				}
				for i := 1; i <= 999; i++ {
					var cand string
					if i == 1 {
						cand = fmt.Sprintf("%s - 副本%s", nameWithoutExt, ext)
					} else {
						cand = fmt.Sprintf("%s - 副本 (%d)%s", nameWithoutExt, i, ext)
					}
					p := targetDir + "/" + cand
					if targetDir == "/" {
						p = "/" + cand
					}
					if _, exists := targetIdx.Files[p]; !exists {
						destName = cand
						newRootPath = p
						break
					}
				}
			}

			for _, n := range grp.nodes {
				targetNode := n
				if n.VirtualPath == grp.rootPath {
					targetNode.Name = destName
					targetNode.VirtualPath = newRootPath
				} else {
					subRel := n.VirtualPath[len(grp.rootPath)+1:]
					targetNode.VirtualPath = newRootPath + "/" + subRel
				}
				ensureDirRecursiveInMap(targetIdx.Files, targetNode.VirtualPath)
				targetIdx.Files[targetNode.VirtualPath] = targetNode
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("写入目标空间主索引失败: %w", err)
	}
	e.LogDebug("ENGINE", fmt.Sprintf("目标空间 [%s] 已批量写入 %d 项 (v%d)",
		ToDisplayFolder(actualTarget), len(allNodesToCopy), targetIdx.Version))

	_ = e.imapClient.EnsureAndSelectFolder(currentFolder)
	e.LogInfo("ENGINE", fmt.Sprintf("批量跨空间复制完成: %d 项 -> [%s]:%s",
		len(groups), ToDisplayFolder(targetFolder), targetDir))
	return nil
}

// ShareFilesStream  发送分享任务：通过 SMTP TLS 465 向对方邮箱依次推送分片并在最后发送自毁提货单清单
func (e *StorageEngine) ShareFilesStream(task *TransferTask, paths []string, toEmail string) error {
	toEmail = strings.TrimSpace(toEmail)
	if toEmail == "" {
		return fmt.Errorf("目标接收邮箱不能为空")
	}
	if !strings.Contains(toEmail, "@") {
		toEmail += "@qq.com"
	}

	task.Type = "share"
	task.TargetEmail = toEmail
	task.Status = "running"
	task.Stage = StageSharing
	task.StageDetail = fmt.Sprintf("正在准备向 %s 推送文件...", toEmail)

	// 收集待分享文件 (保持文件夹与子文件夹完整相对层级)
	var shareItems []ShareFileItem
	var shareDirs []string
	var totalBytes int64
	type itemWithRel struct {
		node    FileNode
		relPath string
	}

	e.indexLock.RLock()
	for _, p := range paths {
		if node, exists := e.masterIndex.Files[p]; exists {
			var targetNodes []itemWithRel
			if node.IsDir {
				shareDirs = append(shareDirs, node.Name)
				prefix := node.VirtualPath + "/"
				for subP, sub := range e.masterIndex.Files {
					if strings.HasPrefix(subP, prefix) {
						subRel := subP[len(prefix):]
						rel := node.Name + "/" + subRel
						if sub.IsDir {
							shareDirs = append(shareDirs, rel)
						} else {
							targetNodes = append(targetNodes, itemWithRel{node: sub, relPath: rel})
						}
					}
				}
			} else {
				targetNodes = append(targetNodes, itemWithRel{node: node, relPath: node.Name})
			}

			chunkSize := GlobalConfig.ChunkSizeBytes
			if chunkSize <= 0 {
				chunkSize = 52428799
			}
			for _, tn := range targetNodes {
				ck := tn.node.CipherKeyBase64
				if ck == "" {
					ck = base64.StdEncoding.EncodeToString(e.DeriveFileKey(tn.node.SHA256))
				}
				tn.node.EnsureChunks(chunkSize)
				var chunkItems []ShareChunkItem
				for _, c := range tn.node.Chunks {
					chunkItems = append(chunkItems, ShareChunkItem{
						Seq:       c.Seq,
						PartIndex: c.PartIndex,
						TotalPart: c.TotalPart,
						Size:      c.Size,
						SHA256:    c.SHA256,
						FileName:  tn.node.Name,
					})
				}
				shareItems = append(shareItems, ShareFileItem{
					Name:            tn.node.Name,
					RelPath:         tn.relPath,
					FileID:          tn.node.ID,
					Size:            tn.node.Size,
					SHA256:          tn.node.SHA256,
					CipherKeyBase64: ck,
					ChunkSizeBytes:  tn.node.ChunkSizeBytes,
					TotalChunks:     tn.node.TotalChunks,
					IsZipFolder:     tn.node.IsZipFolder,
					DirectCount:     tn.node.DirectCount,
					Chunks:          chunkItems,
				})
				totalBytes += tn.node.Size
			}
		}
	}
	e.indexLock.RUnlock()

	if len(shareItems) == 0 {
		task.Status = "failed"
		task.Error = "未找到可分享的文件"
		return fmt.Errorf("未找到可分享的文件")
	}

	task.TotalSize = totalBytes
	shareID := fmt.Sprintf("share_%d", time.Now().UnixNano())

	totalChunksCount := 0
	for _, fi := range shareItems {
		totalChunksCount += len(fi.Chunks)
	}
	task.TotalChunks = totalChunksCount

	e.LogInfo("SHARE", fmt.Sprintf("开始分享至 %s (%d 个文件, %d 分片, %s)", toEmail, len(shareItems), totalChunksCount, formatBytes(totalBytes)))

	// 初始化临时下载客户端拉取本地加密分片数据，然后通过 SMTP 发送给对方
	senderNick := GlobalConfig.UserNick
	if senderNick == "" {
		senderNick = strings.Split(GlobalConfig.Email, "@")[0]
	}

	currentChunkCounter := 0
	startTime := time.Now()

	// 1. 依次推送各个分片邮件
	for _, fileItem := range shareItems {
		// 定位该文件在云端的分片邮件
		e.indexLock.RLock()
		node := e.masterIndex.Files["/"+fileItem.Name]
		for _, f := range e.masterIndex.Files {
			if f.Name == fileItem.Name && f.Size == fileItem.Size {
				node = f
				break
			}
		}
		e.indexLock.RUnlock()

		// 检索分片邮件
		headers, _ := e.imapClient.FetchAllHeadersFast()
		mailMap := make(map[int]uint32)
		prefix := "[QMD:DATA]|" + node.ID + "|"
		for _, h := range headers {
			matched := false
			for _, chunk := range fileItem.Chunks {
				partTag := fmt.Sprintf("|%d-", chunk.PartIndex)
				if len(chunk.SHA256) >= 12 && strings.Contains(h.Subject, chunk.SHA256[:12]) && strings.Contains(h.Subject, partTag) {
					mailMap[chunk.PartIndex] = h.SeqNum
					matched = true
					break
				}
			}
			if !matched && (strings.HasPrefix(h.Subject, prefix) || strings.Contains(h.Subject, "|"+node.ID+"|")) {
				parts := strings.Split(h.Subject, "|")
				if len(parts) >= 3 {
					var pIdx int
					fmt.Sscanf(parts[2], "%d-", &pIdx)
					if pIdx > 0 {
						mailMap[pIdx] = h.SeqNum
					}
				}
			}
		}

		for cIdx, chunk := range fileItem.Chunks {
			if task.Status == "cancelled" {
				e.LogInfo("SHARE", fmt.Sprintf("已取消分享: %s", fileItem.Name))
				return nil
			}
			currentChunkCounter++
			e.tasksLock.Lock()
			task.CurrentChunk = currentChunkCounter
			task.ActiveChunks = []int{currentChunkCounter}
			task.RetryingChunks = nil
			task.FailedChunks = removeIntFromSlice(task.FailedChunks, currentChunkCounter)
			task.StageDetail = fmt.Sprintf("正在推送 [%s] 分片 %d/%d 至 %s", fileItem.Name, currentChunkCounter, totalChunksCount, toEmail)
			e.tasksLock.Unlock()

			// 从云端拉取原附件原始加密流
			mailSeq := mailMap[chunk.PartIndex]
			if mailSeq == 0 {
				e.tasksLock.Lock()
				task.Status = "failed"
				task.Stage = StageFailed
				task.SpeedMBs = 0
				task.ActiveChunks = nil
				task.RetryingChunks = nil
				task.FailedChunks = []int{currentChunkCounter}
				task.Error = fmt.Sprintf("未在云端找到分片 #%d 对应邮件", chunk.PartIndex)
				e.tasksLock.Unlock()
				e.LogError("SHARE", fmt.Sprintf("未找到分片 #%d 对应邮件", chunk.PartIndex))
				return fmt.Errorf("未在云端找到分片 #%d 对应邮件", chunk.PartIndex)
			}

			rawMsg, err := e.imapClient.FetchRawMessageBody(mailSeq)
			if err != nil {
				e.tasksLock.Lock()
				task.Status = "failed"
				task.Stage = StageFailed
				task.SpeedMBs = 0
				task.ActiveChunks = nil
				task.RetryingChunks = nil
				task.FailedChunks = []int{currentChunkCounter}
				task.Error = fmt.Sprintf("读取本地分片失败: %v", err)
				e.tasksLock.Unlock()
				e.LogError("SHARE", fmt.Sprintf("读取分享分片失败: %v", err))
				return err
			}

			encAttachment := extractAttachmentFromMIME(rawMsg)
			if len(encAttachment) == 0 {
				e.tasksLock.Lock()
				task.Status = "failed"
				task.Stage = StageFailed
				task.SpeedMBs = 0
				task.ActiveChunks = nil
				task.RetryingChunks = nil
				task.FailedChunks = []int{currentChunkCounter}
				task.Error = "分片附件解析为空"
				e.tasksLock.Unlock()
				return fmt.Errorf("分片附件解析为空")
			}

			// 构造发送给对方的主题规范（防短哈希切片越界 panic）
			partSubj := fmt.Sprintf("[QMD:SHARE:DATA]|%s|%d-%d|%s", shareID, chunk.PartIndex, chunk.TotalPart, safeShortHash(chunk.SHA256, 12))
			fileItem.Chunks[cIdx].Subject = partSubj

			configLock.RLock()
			senderEmail := GlobalConfig.Email
			configLock.RUnlock()
			metaJSONBytes, _ := json.Marshal(struct {
				ShareID string `json:"share_id"`
				Name    string `json:"name"`
				Idx     int    `json:"idx"`
				Tot     int    `json:"tot"`
				Sender  string `json:"sender"`
				Nick    string `json:"nick"`
			}{
				ShareID: shareID,
				Name:    fileItem.Name,
				Idx:     chunk.PartIndex,
				Tot:     chunk.TotalPart,
				Sender:  senderEmail,
				Nick:    senderNick,
			})
			metaB64 := base64.StdEncoding.EncodeToString(metaJSONBytes)

			// 通过 SMTP 发送
			upStart := time.Now()
			var chunkSent int64
			progressCb := func(n int) bool {
				if task.Status == "cancelled" {
					return false
				}
				chunkSent += int64(n)
				task.Transferred += int64(float64(n) * 0.75)
				if task.TotalSize > 0 {
					task.ProgressPct = float64(task.Transferred) / float64(task.TotalSize) * 100.0
					if task.ProgressPct > 99.0 {
						task.ProgressPct = 99.0
					}
				}
				dur := time.Since(upStart).Seconds()
				if dur > 0 {
					task.SpeedMBs = (float64(chunkSent) / (1024 * 1024)) / dur
				}
				return true
			}

			var curThumbBody []byte
			if chunk.PartIndex == 1 && isMediaExt(fileItem.Name) {
				curThumbBody = e.GetOrFetchEncryptedThumbnail(&FileNode{
					Name:            fileItem.Name,
					SHA256:          fileItem.SHA256,
					CipherKeyBase64: fileItem.CipherKeyBase64,
				})
			}

			if err := e.smtpClient.SendStreamMessageWithProgress(toEmail, partSubj, metaB64, chunk.Seq+".7z", encAttachment, curThumbBody, progressCb); err != nil {
				e.tasksLock.Lock()
				task.Status = "failed"
				task.Stage = StageFailed
				task.SpeedMBs = 0
				task.ActiveChunks = nil
				task.RetryingChunks = nil
				task.FailedChunks = []int{currentChunkCounter}
				task.Error = err.Error()
				e.tasksLock.Unlock()
				e.LogError("SHARE", fmt.Sprintf("SMTP 发送分片失败: %v", err))
				return err
			}

			e.tasksLock.Lock()
			task.CompletedChunks = addUniqueSortedInt(task.CompletedChunks, currentChunkCounter)
			task.ActiveChunks = nil
			task.RetryingChunks = nil
			task.FailedChunks = nil
			e.tasksLock.Unlock()
			e.LogDebug("SHARE", fmt.Sprintf("已发送分片 #%d -> %s", currentChunkCounter, toEmail))

			// 防风控平滑延时
			delay := GlobalConfig.RequestDelayMS
			if delay > 0 && currentChunkCounter < totalChunksCount {
				time.Sleep(time.Duration(delay) * time.Millisecond)
			}
		}
	}

	if task.Status == "cancelled" {
		e.LogInfo("SHARE", "分享已取消")
		return nil
	}

	// 2. 最终发送极轻量的提货单清单邮件 (保留分片总数与分片大小，免疫双方 ChunkSizeBytes 差异)
	configLock.RLock()
	senderChunkSize := GlobalConfig.ChunkSizeBytes
	senderEmailFinal := GlobalConfig.Email
	configLock.RUnlock()
	if senderChunkSize <= 0 {
		senderChunkSize = 52428799
	}
	slimShareItems := make([]ShareFileItem, len(shareItems))
	for i, it := range shareItems {
		slimShareItems[i] = it
		if slimShareItems[i].TotalChunks <= 0 {
			slimShareItems[i].TotalChunks = len(it.Chunks)
		}
		if slimShareItems[i].ChunkSizeBytes <= 0 {
			slimShareItems[i].ChunkSizeBytes = senderChunkSize
		}
		slimShareItems[i].Chunks = nil
		slimShareItems[i].ThumbBase64 = ""
	}

	manifest := ShareManifest{
		ShareID:     shareID,
		SenderEmail: senderEmailFinal,
		SenderNick:  senderNick,
		CreatedAt:   time.Now().Unix(),
		Files:       slimShareItems,
		Dirs:        shareDirs,
	}

	task.RetryingChunks = nil
	task.ActiveChunks = nil
	task.StageDetail = "📬 正在投递提货清单..."
	manifestBytes, _ := json.Marshal(manifest)
	manifestSubj := fmt.Sprintf("[QMD:SHARE:MANIFEST]|%s|%d", shareID, len(shareItems))

	if err := e.smtpClient.SendManifestMessage(toEmail, manifestSubj, string(manifestBytes)); err != nil {
		task.Status = "failed"
		task.Error = "提货单邮件发送失败: " + err.Error()
		return err
	}
	go func(sid string, expectedEpoch int64, cfgSnap Config) {
		time.Sleep(1500 * time.Millisecond)
		e.cleanupSentShareMails(sid, expectedEpoch, cfgSnap)
	}(shareID, e.AccountEpoch(), GetConfigSnapshot())

	task.CompletedChunks = nil
	for i := 1; i <= totalChunksCount; i++ {
		task.CompletedChunks = append(task.CompletedChunks, i)
	}
	task.Stage = StageCompleted
	task.Status = "completed"
	task.StageDetail = fmt.Sprintf("✔ 分享成功送达 %s", toEmail)
	task.ProgressPct = 100.0
	task.ElapsedSec = time.Since(startTime).Seconds()
	e.LogInfo("SHARE", fmt.Sprintf("分享完成: %s (%d 分片)", toEmail, totalChunksCount))
	return nil
}

// StartShareAutoReceiver 后台守护协程：静默轮询收件箱与垃圾箱，全自动处理收到的好友分享
func (e *StorageEngine) StartShareAutoReceiver() {
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		for range ticker.C {
			if !GlobalConfig.IsConfigured() || e.imapClient == nil || !e.imapClient.connected {
				continue
			}
			e.ScanAndAutoImportShares()
		}
	}()
}

// ScanAndAutoImportShares 核心执行：扫描提货单、核验分片完整性、IMAP MOVE 归档、主索引合并、自毁清单邮件
func safeShortHash(h string, n int) string {
	if len(h) >= n {
		return h[:n]
	}
	if h == "" {
		return "000000000000"
	}
	return h
}

// extractRealFromEmail 从原始 MIME 邮件头解析真实的发件人邮箱地址（用于防外部清单伪造 SenderEmail）
func extractRealFromEmail(rawMsg []byte) string {
	msg, err := mail.ReadMessage(bytes.NewReader(rawMsg))
	if err != nil || msg == nil {
		return ""
	}
	fromHdr := strings.TrimSpace(msg.Header.Get("From"))
	if fromHdr == "" {
		return ""
	}
	if addr, err := mail.ParseAddress(fromHdr); err == nil && addr != nil {
		return strings.TrimSpace(addr.Address)
	}
	if addrs, err := mail.ParseAddressList(fromHdr); err == nil && len(addrs) > 0 && addrs[0] != nil {
		return strings.TrimSpace(addrs[0].Address)
	}
	return ""
}

// validateAndSanitizeShareManifest 对外部邮件传入的分享清单进行边界校验与缩略图净化，阻断 OOM 与缓存投毒
func validateAndSanitizeShareManifest(expectedShareID string, manifest *ShareManifest, realFromEmail string) error {
	if manifest == nil {
		return fmt.Errorf("空分享清单")
	}
	manifest.ShareID = strings.TrimSpace(manifest.ShareID)
	if manifest.ShareID == "" || (expectedShareID != "" && manifest.ShareID != expectedShareID) {
		return fmt.Errorf("分享清单 ShareID 不匹配: subject=%q body=%q", expectedShareID, manifest.ShareID)
	}
	if len(manifest.Files) == 0 {
		return fmt.Errorf("分享清单文件列表为空")
	}
	if len(manifest.Files) > maxShareFilesPerManifest {
		return fmt.Errorf("分享清单文件数量超限 (%d > %d)", len(manifest.Files), maxShareFilesPerManifest)
	}
	if len(manifest.Dirs) > maxShareDirsPerManifest {
		return fmt.Errorf("分享清单目录数量超限 (%d > %d)", len(manifest.Dirs), maxShareDirsPerManifest)
	}

	// 发件人一致性校验：若真实 MIME From 与 JSON 声明不一致，强制以真实发件人归档，防止冒充他人目录覆盖文件
	if realFromEmail != "" {
		declared := strings.TrimSpace(manifest.SenderEmail)
		if declared == "" {
			manifest.SenderEmail = realFromEmail
		} else if !strings.EqualFold(declared, realFromEmail) {
			manifest.SenderEmail = realFromEmail
			manifest.SenderNick = strings.Split(realFromEmail, "@")[0]
		}
	}

	for i := range manifest.Files {
		fi := &manifest.Files[i]
		if fi.Size < 0 {
			return fmt.Errorf("非法负数文件大小: %d", fi.Size)
		}
		if fi.ChunkSizeBytes != 0 && (fi.ChunkSizeBytes < MinChunkSizeBytes || fi.ChunkSizeBytes > MaxChunkSizeBytes) {
			return fmt.Errorf("非法分片大小: %d", fi.ChunkSizeBytes)
		}
		if fi.TotalChunks < 0 || fi.TotalChunks > maxShareChunksPerFile {
			return fmt.Errorf("非法总分片数: %d", fi.TotalChunks)
		}
		if len(fi.Chunks) > maxShareChunksPerFile {
			return fmt.Errorf("非法分片清单长度: %d", len(fi.Chunks))
		}
		if fi.Size > 0 {
			effChunk := fi.ChunkSizeBytes
			if effChunk <= 0 {
				effChunk = 52428799
			}
			rawStep := RawChunkSizeFromTarget(effChunk)
			estChunks := (fi.Size + rawStep - 1) / rawStep
			if estChunks > maxShareChunksPerFile {
				return fmt.Errorf("文件估算分片数超限: %d", estChunks)
			}
		}
		// 0 字节文件绝不可能携带有效缩略图；有缩略图时校验 Base64 长度与合法光栅图魔数
		if fi.Size == 0 {
			fi.ThumbBase64 = ""
		} else if fi.ThumbBase64 != "" {
			rawB64 := fi.ThumbBase64
			if idx := strings.Index(rawB64, ","); idx != -1 {
				rawB64 = rawB64[idx+1:]
			}
			if len(rawB64) > (maxShareThumbDecodedLen*4/3)+64 {
				fi.ThumbBase64 = ""
			} else if dec, err := base64.StdEncoding.DecodeString(rawB64); err != nil || len(dec) > maxShareThumbDecodedLen {
				fi.ThumbBase64 = ""
			} else if _, ok := detectAllowedRasterImageMIME(dec); !ok {
				fi.ThumbBase64 = ""
			}
		}
	}
	return nil
}

func (e *StorageEngine) ScanAndAutoImportShares() {
	// 若当前有正在运行的上传/下载/预览/外发任务，后台分享扫描避让；但绝不能被自身的 share_recv 任务永久自锁！
	e.tasksLock.RLock()
	for _, t := range e.tasks {
		if t != nil && t.Type != "share_recv" && (t.Status == "running" || t.Status == "pending") {
			e.tasksLock.RUnlock()
			return
		}
	}
	e.tasksLock.RUnlock()

	if e == nil || e.imapClient == nil || !e.imapClient.IsConnected() {
		return
	}

	shareReceiverMu.Lock()
	defer shareReceiverMu.Unlock()

	expectedEpoch := e.AccountEpoch()

	// 使用独立短连接扫描 INBOX 与「收到的文件」，绝不切换共享主 e.imapClient 选区
	scanCli := e.imapClient.NewIsolatedClient()
	if scanCli == nil || scanCli.Connect() != nil {
		return
	}
	defer scanCli.Close()

	// 1. 扫描收件箱 INBOX
	if err := scanCli.SelectFolderOnly("INBOX"); err != nil {
		return
	}
	headers, err := scanCli.FetchAllHeadersFast()
	if err != nil {
		return
	}

	// 第一阶段：纯只读一次性提取所有提货单正文与 JSON（期间严禁任何 MOVE / EXPUNGE，保证 INBOX 序号 100% 稳定不失效）
	type parsedManifestItem struct {
		subject  string
		shareID  string
		mailDate string
		manifest ShareManifest
	}
	var parsedManifests []parsedManifestItem

	for _, h := range headers {
		if e.AccountEpoch() != expectedEpoch {
			return
		}
		if !strings.HasPrefix(h.Subject, "[QMD:SHARE:MANIFEST]|") {
			continue
		}
		parts := strings.Split(h.Subject, "|")
		if len(parts) < 2 {
			continue
		}
		shareID := strings.TrimSpace(parts[1])
		if shareID == "" {
			continue
		}

		rawMsg, err := scanCli.FetchRawMessageBody(h.SeqNum)
		if err != nil {
			continue
		}
		realFrom := extractRealFromEmail(rawMsg)

		var manifest ShareManifest
		var b64Buf strings.Builder
		inMetaHeader := false

		rawLines := strings.Split(string(rawMsg), "\n")
		for _, l := range rawLines {
			trimmed := strings.TrimRight(l, "\r")
			lowerTrimmed := strings.ToLower(trimmed)

			if strings.HasPrefix(lowerTrimmed, "x-drive-meta:") {
				inMetaHeader = true
				b64Buf.WriteString(strings.TrimSpace(trimmed[len("x-drive-meta:"):]))
				continue
			}
			if inMetaHeader {
				if strings.HasPrefix(trimmed, " ") || strings.HasPrefix(trimmed, "\t") {
					b64Buf.WriteString(strings.TrimSpace(trimmed))
					continue
				} else {
					inMetaHeader = false
				}
			}
		}

		if b64Buf.Len() > 0 {
			if decoded, dErr := base64.StdEncoding.DecodeString(b64Buf.String()); dErr == nil {
				_ = json.Unmarshal(decoded, &manifest)
			}
		}

		if manifest.ShareID == "" {
			bodyStr := string(rawMsg)
			if jsonStart := strings.Index(bodyStr, "{\"share_id\":"); jsonStart != -1 {
				_ = json.NewDecoder(strings.NewReader(bodyStr[jsonStart:])).Decode(&manifest)
			}
		}

		if vErr := validateAndSanitizeShareManifest(shareID, &manifest, realFrom); vErr != nil {
			e.LogWarn("SHARE", fmt.Sprintf("跳过非法分享清单 [%s]: %v", shareID, vErr))
			continue
		}

		parsedManifests = append(parsedManifests, parsedManifestItem{
			subject:  h.Subject,
			shareID:  shareID,
			mailDate: h.Date,
			manifest: manifest,
		})
	}

	if len(parsedManifests) == 0 || e.AccountEpoch() != expectedEpoch {
		return
	}

	targetStorageFolder := scanCli.FindActualMailboxName("收到的文件")
	if targetStorageFolder == "" {
		targetStorageFolder = "QMD_收到的文件"
	}

	extractPartTag := func(subj string) string {
		p := strings.Split(subj, "|")
		if len(p) >= 4 {
			return p[2] + "|" + p[3]
		}
		if len(p) >= 3 {
			return p[2]
		}
		return subj
	}

	configLock.RLock()
	chunkSize := GlobalConfig.ChunkSizeBytes
	configLock.RUnlock()
	if chunkSize <= 0 {
		chunkSize = 52428799
	}
	rawChunkSize := RawChunkSizeFromTarget(chunkSize)

	inboxHeaders := headers
	inboxDirty := false
	var manifestsToDelete []string
	var deadLetterManifests []struct {
		subject string
		shareID string
		age     time.Duration
		got     int
		total   int
		missStr string
	}

	// 预先单次扫描「收到的文件」已有分享分片，按 shareID 分组复用，避免每个 manifest 重复全盘拉头
	targetPartsByShareID := make(map[string]map[string]bool)
	if scanCli.SelectFolderOnly(targetStorageFolder) == nil {
		if targetHeaders, tErr := scanCli.FetchAllHeadersFast(); tErr == nil {
			for _, th := range targetHeaders {
				if strings.HasPrefix(th.Subject, "[QMD:SHARE:DATA]|") {
					p := strings.Split(th.Subject, "|")
					if len(p) >= 2 && p[1] != "" {
						m, ok := targetPartsByShareID[p[1]]
						if !ok {
							m = make(map[string]bool)
							targetPartsByShareID[p[1]] = m
						}
						m[extractPartTag(th.Subject)] = true
					}
				}
			}
		}
	}

	for _, pm := range parsedManifests {
		if e.AccountEpoch() != expectedEpoch {
			return
		}
		if inboxDirty {
			if scanCli.SelectFolderOnly("INBOX") != nil {
				break
			}
			freshHeaders, fErr := scanCli.FetchAllHeadersFast()
			if fErr != nil {
				break
			}
			inboxHeaders = freshHeaders
			inboxDirty = false
		}

		shareID := pm.shareID
		manifest := pm.manifest
		sharePrefix := fmt.Sprintf("[QMD:SHARE:DATA]|%s|", shareID)

		var partMails []shareInboxMail
		for _, ph := range inboxHeaders {
			if strings.HasPrefix(ph.Subject, sharePrefix) {
				partMails = append(partMails, shareInboxMail{
					seq: ph.SeqNum,
					uid: ph.UID,
					tag: extractPartTag(ph.Subject),
				})
			}
		}

		calcExpectedParts := func(fi ShareFileItem) int {
			if fi.TotalChunks > 0 {
				return fi.TotalChunks
			}
			if len(fi.Chunks) > 0 {
				return len(fi.Chunks)
			}
			if fi.Size <= 0 {
				return 0
			}
			itemRaw := rawChunkSize
			if fi.ChunkSizeBytes > 0 {
				itemRaw = RawChunkSizeFromTarget(fi.ChunkSizeBytes)
			}
			c := int((fi.Size + itemRaw - 1) / itemRaw)
			if c <= 0 {
				c = 1
			}
			return c
		}

		// 按去重分片标签计算总需求数，避免同一分享包含两份完全相同内容的文件时因标签去重永久卡死进死信
		uniqueExpectedTags := make(map[string]bool)
		unhashedParts := 0
		for _, fi := range manifest.Files {
			tot := calcExpectedParts(fi)
			if tot <= 0 {
				continue
			}
			if fi.SHA256 != "" {
				h12 := safeShortHash(fi.SHA256, 12)
				for p := 1; p <= tot; p++ {
					uniqueExpectedTags[fmt.Sprintf("%d-%d|%s", p, tot, h12)] = true
				}
			} else {
				unhashedParts += tot
			}
		}
		totalRequiredParts := len(uniqueExpectedTags) + unhashedParts

		targetPartMap := targetPartsByShareID[shareID]
		if targetPartMap == nil {
			targetPartMap = make(map[string]bool)
		}

		allFoundTags := make(map[string]bool)
		for _, ph := range inboxHeaders {
			if strings.HasPrefix(ph.Subject, sharePrefix) {
				allFoundTags[extractPartTag(ph.Subject)] = true
			}
		}
		for tag := range targetPartMap {
			allFoundTags[tag] = true
		}
		combinedCount := len(allFoundTags)

		var totalRecvSize int64
		for _, fi := range manifest.Files {
			totalRecvSize += fi.Size
		}
		displayRecvName := manifest.Files[0].Name
		if len(manifest.Files) > 1 {
			displayRecvName = fmt.Sprintf("%s 等 %d 个文件", manifest.Files[0].Name, len(manifest.Files))
		}
		recvTaskID := "share_recv_" + shareID
		recvSenderNick := manifest.SenderNick
		if recvSenderNick == "" {
			recvSenderNick = "好友"
		}

		getOrCreateRecvTask := func() *TransferTask {
			e.tasksLock.Lock()
			defer e.tasksLock.Unlock()
			rt, exists := e.tasks[recvTaskID]
			if !exists || rt == nil {
				rt = &TransferTask{
					TaskID:      recvTaskID,
					Type:        "share_recv",
					FileName:    displayRecvName,
					VirtualPath: "/" + recvSenderNick + "/" + manifest.Files[0].Name,
					TotalSize:   totalRecvSize,
					TotalChunks: totalRequiredParts,
					Status:      "running",
					CreatedAt:   time.Now(),
				}
				e.tasks[recvTaskID] = rt
			}
			rt.TotalSize = totalRecvSize
			rt.TotalChunks = totalRequiredParts
			return rt
		}

		// 情况 A：全量集齐 -> 按小批次 UID MOVE 渐进归档，实时更新 0/N -> N/N 进度，彻底杜绝大批量 MOVE 超时卡死
		if combinedCount >= totalRequiredParts {
			if e.AccountEpoch() != expectedEpoch {
				return
			}
			rt := getOrCreateRecvTask()
			archivedTagSet := make(map[string]bool, len(targetPartMap)+len(partMails))
			for tag := range targetPartMap {
				archivedTagSet[tag] = true
			}

			updateArchiveProgress := func(doneCount, activeBatchSize int) {
				if doneCount < 0 {
					doneCount = 0
				}
				if doneCount > totalRequiredParts {
					doneCount = totalRequiredParts
				}
				var doneList []int
				if doneCount > 0 {
					doneList = make([]int, doneCount)
					for ci := 0; ci < doneCount; ci++ {
						doneList[ci] = ci + 1
					}
				}
				var activeList []int
				if activeBatchSize > 0 && doneCount < totalRequiredParts {
					endIdx := doneCount + activeBatchSize
					if endIdx > totalRequiredParts {
						endIdx = totalRequiredParts
					}
					activeList = make([]int, 0, endIdx-doneCount)
					for ci := doneCount + 1; ci <= endIdx; ci++ {
						activeList = append(activeList, ci)
					}
				}
				var pct float64
				var transferred int64
				if totalRequiredParts > 0 {
					pct = float64(doneCount) / float64(totalRequiredParts) * 99.0
					transferred = int64(float64(totalRecvSize) * float64(doneCount) / float64(totalRequiredParts))
				}
				e.tasksLock.Lock()
				rt.Status = "running"
				rt.Error = ""
				rt.FailedChunks = nil
				rt.WritingChunks = nil
				rt.CompletedChunks = doneList
				rt.ActiveChunks = activeList
				rt.Transferred = transferred
				rt.ProgressPct = pct
				rt.StageDetail = fmt.Sprintf("📬 正在归档移入 [收到的文件] (%d/%d)...", doneCount, totalRequiredParts)
				e.tasksLock.Unlock()
			}

			if len(partMails) > 0 {
				movedTotal, moveErr := archiveShareInboxMailsBatched(scanCli, partMails, targetStorageFolder, archivedTagSet, totalRequiredParts, updateArchiveProgress)
				if movedTotal > 0 {
					inboxDirty = true
				}
				if moveErr != nil {
					e.LogError("SHARE", fmt.Sprintf("转移分享分片至「收到的文件」失败 (已归档 %d/%d): %v", len(archivedTagSet), totalRequiredParts, moveErr))
					failChunkIdx := len(archivedTagSet) + 1
					if failChunkIdx < 1 {
						failChunkIdx = 1
					}
					if totalRequiredParts > 0 && failChunkIdx > totalRequiredParts {
						failChunkIdx = totalRequiredParts
					}
					e.tasksLock.Lock()
					rt.Status = "failed"
					rt.Stage = StageFailed
					rt.SpeedMBs = 0
					rt.WritingChunks = nil
					rt.ActiveChunks = nil
					rt.FailedChunks = []int{failChunkIdx}
					rt.Error = moveErr.Error()
					e.tasksLock.Unlock()
					continue
				}
				e.LogDebug("IMAP", fmt.Sprintf("已将 %d 封分享邮件分批移至 [%s]", movedTotal, ToDisplayFolder(targetStorageFolder)))
			}

			if e.AccountEpoch() != expectedEpoch {
				return
			}

			doneList := make([]int, totalRequiredParts)
			for ci := 0; ci < totalRequiredParts; ci++ {
				doneList[ci] = ci + 1
			}
			e.tasksLock.Lock()
			rt.Status = "running"
			rt.CompletedChunks = doneList
			rt.ActiveChunks = nil
			rt.WritingChunks = nil
			rt.Transferred = totalRecvSize
			rt.ProgressPct = 99.0
			rt.StageDetail = "📬 分片已归档，正在更新云端索引..."
			e.tasksLock.Unlock()

			e.LogInfo("SHARE", fmt.Sprintf("收到来自 %s (%s) 的分享，正在归档至 [%s]", manifest.SenderNick, manifest.SenderEmail, ToDisplayFolder(targetStorageFolder)))
			if err := e.importShareToReceivedFolderForEpoch(expectedEpoch, manifest, nil); err != nil {
				e.LogError("SHARE", fmt.Sprintf("分享归档失败: %v", err))
				e.tasksLock.Lock()
				rt.Status = "failed"
				rt.Stage = StageFailed
				rt.SpeedMBs = 0
				rt.WritingChunks = nil
				rt.ActiveChunks = nil
				if totalRequiredParts > 0 {
					rt.FailedChunks = []int{totalRequiredParts}
				} else {
					rt.FailedChunks = []int{1}
				}
				rt.Error = err.Error()
				e.tasksLock.Unlock()
				continue
			}

			shareFirstSeenMu.Lock()
			delete(shareFirstSeen, shareID)
			shareFirstSeenMu.Unlock()

			e.tasksLock.Lock()
			rt.Status = "completed"
			rt.Stage = StageCompleted
			rt.WritingChunks = nil
			rt.ActiveChunks = nil
			rt.Transferred = totalRecvSize
			rt.ProgressPct = 100.0
			rt.StageDetail = fmt.Sprintf("来自 %s 的好友分享已存入 [收到的文件] 空间", recvSenderNick)
			e.tasksLock.Unlock()

			manifestsToDelete = append(manifestsToDelete, pm.subject)
			continue
		}

		// 情况 B：尚未集齐（优先基于本地首次观测时间与邮件到达时间计算超时，避免发送方系统时钟偏差误判死信）
		shareFirstSeenMu.Lock()
		firstSeen, seenBefore := shareFirstSeen[shareID]
		if !seenBefore {
			firstSeen = time.Now()
			shareFirstSeen[shareID] = firstSeen
		}
		shareFirstSeenMu.Unlock()

		var shareAge time.Duration
		if pm.mailDate != "" {
			if dt, dErr := time.Parse(time.RFC1123Z, pm.mailDate); dErr == nil {
				shareAge = time.Since(dt)
			} else if dt, dErr := time.Parse("Mon, 2 Jan 2006 15:04:05 -0700", pm.mailDate); dErr == nil {
				shareAge = time.Since(dt)
			}
		}
		localAge := time.Since(firstSeen)
		if shareAge <= 0 || localAge < shareAge {
			// 若 mailDate 缺失或疑似远端时钟偏早，至少保证本地已观测等待足够时长才判定死信
			if pm.mailDate == "" {
				shareAge = localAge
			}
		}

		if shareAge > 30*time.Minute && localAge > 3*time.Minute {
			shareFirstSeenMu.Lock()
			delete(shareFirstSeen, shareID)
			shareFirstSeenMu.Unlock()

			e.tasksLock.Lock()
			if rt, ok := e.tasks[recvTaskID]; ok && rt != nil {
				rt.Status = "failed"
				rt.ActiveChunks = nil
				rt.WritingChunks = nil
				rt.Error = "分享包超时残缺"
			}
			e.tasksLock.Unlock()
			var missingDesc []string
			for _, fi := range manifest.Files {
				tot := calcExpectedParts(fi)
				for p := 1; p <= tot; p++ {
					partPrefix := fmt.Sprintf("%d-%d", p, tot)
					h12 := safeShortHash(fi.SHA256, 12)
					foundThis := allFoundTags[partPrefix] || allFoundTags[partPrefix+"|"+h12]
					if !foundThis {
						for k := range allFoundTags {
							if strings.HasPrefix(k, partPrefix+"|") && (fi.SHA256 == "" || strings.HasSuffix(k, "|"+h12)) {
								foundThis = true
								break
							}
						}
					}
					if !foundThis {
						missingDesc = append(missingDesc, fmt.Sprintf("#%d(%s)", p, fi.Name))
						if len(missingDesc) >= 3 {
							break
						}
					}
				}
				if len(missingDesc) >= 3 {
					break
				}
			}
			missStr := strings.Join(missingDesc, ", ")
			if missStr == "" {
				missStr = fmt.Sprintf("缺少 %d 个分片", totalRequiredParts-combinedCount)
			}
			deadLetterManifests = append(deadLetterManifests, struct {
				subject string
				shareID string
				age     time.Duration
				got     int
				total   int
				missStr string
			}{pm.subject, shareID, shareAge, combinedCount, totalRequiredParts, missStr})
			continue
		}

		rt := getOrCreateRecvTask()
		doneList := make([]int, combinedCount)
		for ci := 0; ci < combinedCount; ci++ {
			doneList[ci] = ci + 1
		}
		var activeList []int
		if combinedCount < totalRequiredParts {
			activeList = []int{combinedCount + 1}
		}
		e.tasksLock.Lock()
		rt.Status = "running"
		rt.CompletedChunks = doneList
		rt.ActiveChunks = activeList
		rt.WritingChunks = nil
		if totalRequiredParts > 0 {
			rt.Transferred = int64(float64(totalRecvSize) * float64(combinedCount) / float64(totalRequiredParts))
			rt.ProgressPct = float64(combinedCount) / float64(totalRequiredParts) * 99.0
		}
		rt.StageDetail = fmt.Sprintf("⏳ 正在接收分享 (%d/%d 分片)...", combinedCount, totalRequiredParts)
		e.tasksLock.Unlock()
		e.LogDebug("SHARE", fmt.Sprintf("分享 [%s] 分片接收中 (%d/%d)", shareID, combinedCount, totalRequiredParts))
	}

	// 第三阶段：全部安全入库后，使用同一独立连接按 UID 自毁提货单清单邮件
	if e.AccountEpoch() != expectedEpoch {
		return
	}
	for _, subj := range manifestsToDelete {
		e.deleteManifestInInboxWithClient(scanCli, subj)
		e.LogDebug("SHARE", fmt.Sprintf("已删除收件箱清单: %s", subj))
	}
	for _, dl := range deadLetterManifests {
		e.LogWarn("SHARE", fmt.Sprintf("分享 [%s] 已超时 (%v, %d/%d, 缺 %s)，清理失效清单",
			dl.shareID, dl.age.Round(time.Minute), dl.got, dl.total, dl.missStr))
		e.deleteManifestInInboxWithClient(scanCli, dl.subject)
		e.LogInfo("SHARE", fmt.Sprintf("已清理失效清单: %s", dl.subject))
	}
}

type shareInboxMail struct {
	seq uint32
	uid uint32
	tag string
}

// archiveShareInboxMailsBatched 按不可变 UID 分批移动收件箱中的分享分片，避免单条 MOVE 超时卡死并逐批回调实时进度
func archiveShareInboxMailsBatched(cli *IMAPClient, partMails []shareInboxMail, targetFolder string, archivedTagSet map[string]bool, totalRequired int, onProgress func(archivedCount, nextBatchSize int)) (int, error) {
	if len(partMails) == 0 {
		return 0, nil
	}
	if archivedTagSet == nil {
		archivedTagSet = make(map[string]bool, len(partMails))
	}
	report := func(nextBatch int) {
		if onProgress == nil {
			return
		}
		done := len(archivedTagSet)
		if totalRequired > 0 && done > totalRequired {
			done = totalRequired
		}
		onProgress(done, nextBatch)
	}

	allHaveUID := true
	for _, m := range partMails {
		if m.uid == 0 {
			allHaveUID = false
			break
		}
	}

	if !allHaveUID {
		report(len(partMails))
		seqs := make([]uint32, 0, len(partMails))
		for _, m := range partMails {
			seqs = append(seqs, m.seq)
		}
		if err := cli.MoveMessages(seqs, "INBOX", targetFolder); err != nil {
			return 0, err
		}
		for _, m := range partMails {
			archivedTagSet[m.tag] = true
		}
		report(0)
		return len(partMails), nil
	}

	movedTotal := 0
	for start := 0; start < len(partMails); start += imapMoveBatchSize {
		end := start + imapMoveBatchSize
		if end > len(partMails) {
			end = len(partMails)
		}
		batch := partMails[start:end]
		report(len(batch))

		uids := make([]uint32, 0, len(batch))
		for _, m := range batch {
			uids = append(uids, m.uid)
		}
		if err := cli.MoveMessagesByUIDs(uids, "INBOX", targetFolder); err != nil {
			return movedTotal, err
		}
		for _, m := range batch {
			archivedTagSet[m.tag] = true
		}
		movedTotal += len(batch)

		nextBatch := len(partMails) - end
		if nextBatch > imapMoveBatchSize {
			nextBatch = imapMoveBatchSize
		}
		report(nextBatch)
	}
	return movedTotal, nil
}

func (e *StorageEngine) deleteManifestInInboxWithClient(cli *IMAPClient, manifestSubject string) {
	if cli == nil || manifestSubject == "" {
		return
	}
	if err := cli.SelectFolderOnly("INBOX"); err != nil {
		return
	}
	headers, err := cli.FetchAllHeadersFast()
	if err != nil {
		return
	}
	var uids []uint32
	var seqs []uint32
	for _, h := range headers {
		if h.Subject == manifestSubject {
			if h.UID > 0 {
				uids = append(uids, h.UID)
			} else {
				seqs = append(seqs, h.SeqNum)
			}
		}
	}
	if len(uids) > 0 {
		_ = cli.DeleteAndExpungeByUIDs("INBOX", uids)
	} else if len(seqs) > 0 {
		_ = cli.DeleteAndExpunge(seqs)
	}
}

func (e *StorageEngine) fetchFolderHeadersFast(folder string) ([]MailHeaderSummary, error) {
	if e == nil || e.imapClient == nil {
		return nil, fmt.Errorf("IMAP 未初始化")
	}
	isoCli := e.imapClient.NewIsolatedClient()
	if isoCli == nil {
		return nil, fmt.Errorf("无法创建独立 IMAP 连接")
	}
	if err := isoCli.Connect(); err != nil {
		return nil, err
	}
	defer isoCli.Close()
	if err := isoCli.SelectFolderOnly(folder); err != nil {
		return nil, err
	}
	return isoCli.FetchAllHeadersFast()
}


// ShareFilesCloudFast 核心实现：基于 wx.mail.qq.com 的纯云端零流量秒级转发 (带全透明日志追踪与严格校验)
func (e *StorageEngine) ShareFilesCloudFast(task *TransferTask, paths []string, toEmail string, webClient *WebmailClient) error {
	toEmail = strings.TrimSpace(toEmail)
	if toEmail == "" {
		return fmt.Errorf("目标接收邮箱不能为空")
	}
	if !strings.Contains(toEmail, "@") {
		toEmail += "@qq.com"
	}

	task.Type = "share"
	task.TargetEmail = toEmail
	task.Status = "running"
	task.Stage = StageSharing
	task.StageDetail = fmt.Sprintf("正在通过腾讯云端机房极速转交至 %s (本地0流量)...", toEmail)

	// 1. 递归收集待分享文件的全部子文件、子目录与完整相对层级元数据
	var shareItems []ShareFileItem
	var shareDirs []string
	var totalBytes int64
	type itemWithRelCloud struct {
		node    FileNode
		relPath string
	}

	e.indexLock.RLock()
	for _, p := range paths {
		if node, exists := e.masterIndex.Files[p]; exists {
			var targetNodes []itemWithRelCloud
			if node.IsDir {
				shareDirs = append(shareDirs, node.Name)
				prefix := node.VirtualPath + "/"
				for subP, sub := range e.masterIndex.Files {
					if strings.HasPrefix(subP, prefix) {
						subRel := subP[len(prefix):]
						rel := node.Name + "/" + subRel
						if sub.IsDir {
							shareDirs = append(shareDirs, rel)
						} else {
							targetNodes = append(targetNodes, itemWithRelCloud{node: sub, relPath: rel})
						}
					}
				}
			} else {
				targetNodes = append(targetNodes, itemWithRelCloud{node: node, relPath: node.Name})
			}

			chunkSize := GlobalConfig.ChunkSizeBytes
			if chunkSize <= 0 {
				chunkSize = 52428799
			}
			for _, tn := range targetNodes {
				ck := tn.node.CipherKeyBase64
				if ck == "" {
					ck = base64.StdEncoding.EncodeToString(e.DeriveFileKey(tn.node.SHA256))
				}
				tn.node.EnsureChunks(chunkSize)
				var chunkItems []ShareChunkItem
				for _, c := range tn.node.Chunks {
					chunkItems = append(chunkItems, ShareChunkItem{
						Seq:       c.Seq,
						PartIndex: c.PartIndex,
						TotalPart: c.TotalPart,
						Size:      c.Size,
						SHA256:    c.SHA256,
						FileName:  tn.node.Name,
					})
				}
				shareItems = append(shareItems, ShareFileItem{
					Name:            tn.node.Name,
					RelPath:         tn.relPath,
					FileID:          tn.node.ID,
					Size:            tn.node.Size,
					SHA256:          tn.node.SHA256,
					CipherKeyBase64: ck,
					ChunkSizeBytes:  tn.node.ChunkSizeBytes,
					TotalChunks:     tn.node.TotalChunks,
					IsZipFolder:     tn.node.IsZipFolder,
					DirectCount:     tn.node.DirectCount,
					Chunks:          chunkItems,
				})
				totalBytes += tn.node.Size
			}
		}
	}
	e.indexLock.RUnlock()

	if len(shareItems) == 0 {
		task.Status = "failed"
		task.Error = "未找到可分享的文件"
		e.LogError("SHARE", "分享失败：未找到有效文件节点")
		return fmt.Errorf("未找到可分享的文件")
	}

	task.TotalSize = totalBytes
	shareID := fmt.Sprintf("share_%d", time.Now().UnixNano())

	totalChunksCount := 0
	for _, fi := range shareItems {
		totalChunksCount += len(fi.Chunks)
	}
	task.TotalChunks = totalChunksCount

	e.LogInfo("SHARE", fmt.Sprintf("云端转发分享 -> %s (%d 文件, %d 分片, %s)",
		toEmail, len(shareItems), totalChunksCount, formatBytes(totalBytes)))

	// 2. 检索当前隔离空间的 dirid (精准反查，若未找到直接严谨报错，坚决不盲猜)
	configLock.RLock()
	curFolder := GlobalConfig.StorageFolder
	configLock.RUnlock()

	dirID, dErr := webClient.FindDirIDByFolderName(curFolder)
	if dErr != nil {
		e.LogError("SHARE", fmt.Sprintf("获取空间 [%s] dirid 失败: %v", curFolder, dErr))
		task.Status = "failed"
		task.Error = fmt.Sprintf("未能锁定空间 dirid: %v", dErr)
		return dErr
	}

	// 3. 拉取该目录内的邮件列表
	mailList, err := webClient.FetchFolderMailList(dirID)
	if err != nil {
		e.LogError("SHARE", fmt.Sprintf("拉取空间 (dirid=%s) 邮件列表失败: %v", dirID, err))
		task.Status = "failed"
		task.Error = err.Error()
		return err
	}
	allLoadedFolders := map[string]bool{dirID: true}

	if len(mailList) == 0 {
		e.LogDebug("SHARE", fmt.Sprintf("dirid=%s 为空，尝试跨空间查找分片", dirID))
	}

	// 4. 依次调用 Web 接口云端极速转发每一个分片
	senderNick := GlobalConfig.UserNick
	if senderNick == "" {
		senderNick = strings.Split(GlobalConfig.Email, "@")[0]
	}

	currentChunkCounter := 0
	startTime := time.Now()
	cloudShareDraftTouched := false
	defer func(sid string) {
		if cloudShareDraftTouched && sid != "" {
			go func() {
				prefixes := []string{"[QMD:SHARE:DATA]|", "[QMD:SHARE:MANIFEST]|"}
				runDelayedDraftCleanupPasses([]time.Duration{1500 * time.Millisecond, 3000 * time.Millisecond}, func() int {
					return e.CleanupQMDResidualDrafts(prefixes, sid)
				})
			}()
		}
	}(shareID)

	for _, fileItem := range shareItems {
		targetID := fileItem.FileID
		if targetID == "" {
			e.indexLock.RLock()
			for _, f := range e.masterIndex.Files {
				if f.Name == fileItem.Name && f.Size == fileItem.Size {
					targetID = f.ID
					break
				}
			}
			e.indexLock.RUnlock()
		}
		if strings.HasPrefix(targetID, "copy_") {
			if idx := strings.LastIndex(targetID, "_"); idx != -1 {
				targetID = targetID[idx+1:]
			}
		}

		for cIdx, chunk := range fileItem.Chunks {
			if task.Status == "cancelled" {
				e.LogInfo("SHARE", fmt.Sprintf("已取消分享: %s", fileItem.Name))
				return nil
			}
			currentChunkCounter++
			task.CurrentChunk = currentChunkCounter
			task.ActiveChunks = []int{currentChunkCounter}
			task.RetryingChunks = nil
			task.StageDetail = fmt.Sprintf("⚡ 正在转交 [%s] 分片 %d/%d 至 %s...", fileItem.Name, currentChunkCounter, totalChunksCount, toEmail)

			partSubj := fmt.Sprintf("[QMD:SHARE:DATA]|%s|%d-%d|%s", shareID, chunk.PartIndex, chunk.TotalPart, safeShortHash(chunk.SHA256, 12))
			fileItem.Chunks[cIdx].Subject = partSubj

			// 严格比对提取对应的 mailid 和 fileid
			partTag := fmt.Sprintf("|%d-", chunk.PartIndex)
			var targetMail WebmailMailItem
			matched := false

			for _, item := range mailList {
				// 优先规则：按文件 SHA-256 前缀 + 分片序号精准匹配 (避免同文件分片共用 SHA256 时全部命中列表首条)
				if len(chunk.SHA256) >= 12 && strings.Contains(item.Subject, chunk.SHA256[:12]) && strings.Contains(item.Subject, partTag) {
					targetMail = item
					matched = true
					break
				}
				// 兜底规则：主题中包含该文件ID (或 Seq)，并且包含该分片序号
				if (strings.Contains(item.Subject, targetID) || (chunk.Seq != "" && strings.Contains(item.Subject, chunk.Seq))) &&
					strings.Contains(item.Subject, partTag) {
					targetMail = item
					matched = true
					break
				}
			}

			// 跨空间智能分片寻址：若当前目录未匹配到分片，自动检索其他所有 QMD 隔离空间
			if !matched {
				for fName, otherDirID := range webClient.GetAllQMDFolderDirIDs() {
					if allLoadedFolders[otherDirID] {
						continue
					}
					allLoadedFolders[otherDirID] = true
					e.LogDebug("SHARE", fmt.Sprintf("跨空间查找分片 #%d -> [%s]", chunk.PartIndex, fName))
					if otherMails, oErr := webClient.FetchFolderMailList(otherDirID); oErr == nil && len(otherMails) > 0 {
						mailList = append(mailList, otherMails...)
						for _, item := range otherMails {
							if len(chunk.SHA256) >= 12 && strings.Contains(item.Subject, chunk.SHA256[:12]) && strings.Contains(item.Subject, partTag) {
								targetMail = item
								matched = true
								break
							}
							if (strings.Contains(item.Subject, targetID) || (chunk.Seq != "" && strings.Contains(item.Subject, chunk.Seq))) &&
								strings.Contains(item.Subject, partTag) {
								targetMail = item
								matched = true
								break
							}
						}
						if matched {
							e.LogDebug("SHARE", fmt.Sprintf("在 [%s] 命中分片 #%d", fName, chunk.PartIndex))
							break
						}
					}
				}
			}

			if !matched {
				e.LogError("SHARE", fmt.Sprintf("未找到分片 #%d (dirid=%s, ID=%s, part=%s, seq=%s)",
					chunk.PartIndex, dirID, targetID, partTag, chunk.Seq))
				e.tasksLock.Lock()
				task.Status = "failed"
				task.Stage = StageFailed
				task.SpeedMBs = 0
				task.ActiveChunks = nil
				task.RetryingChunks = nil
				task.FailedChunks = []int{currentChunkCounter}
				task.Error = fmt.Sprintf("分片 #%d 云端未匹配到附件 fileid", chunk.PartIndex)
				e.tasksLock.Unlock()
				return fmt.Errorf("分片 #%d 云端未匹配到附件 fileid", chunk.PartIndex)
			}

			if targetMail.AttachFileID == "" {
				realName, realFID, getErr := webClient.GetMailAttachmentInfo(targetMail.MailID)
				if getErr == nil && realFID != "" {
					targetMail.AttachName = realName
					targetMail.AttachFileID = realFID
				} else {
					e.LogError("SHARE", fmt.Sprintf("获取邮件 %s 附件信息失败: %v", targetMail.Subject, getErr))
					e.tasksLock.Lock()
					task.Status = "failed"
					task.Stage = StageFailed
					task.SpeedMBs = 0
					task.ActiveChunks = nil
					task.RetryingChunks = nil
					task.FailedChunks = []int{currentChunkCounter}
					task.Error = fmt.Sprintf("分片 #%d 邮件附件 fileid 缺失: %v", chunk.PartIndex, getErr)
					e.tasksLock.Unlock()
					return fmt.Errorf("分片 #%d 邮件附件 fileid 缺失: %w", chunk.PartIndex, getErr)
				}
			}

			e.LogDebug("SHARE", fmt.Sprintf("匹配分片 #%d -> mailid=%s, fileid=%s (%s)",
				chunk.PartIndex, targetMail.MailID, targetMail.AttachFileID, targetMail.AttachName))

			// 构造邮件正文：如果是媒体文件的第 1 分片，携带加密缩略图密文；否则写入分片描述
			// 确保每个邮件均同时具备正文 (Part 1) 与附件 (Part 2) 完整结构
			chunkBodyContent := ""
			if chunk.PartIndex == 1 && isMediaExt(fileItem.Name) {
				encThumb := e.GetOrFetchEncryptedThumbnail(&FileNode{
					ID:              fileItem.FileID,
					Name:            fileItem.Name,
					Size:            fileItem.Size,
					SHA256:          fileItem.SHA256,
					CipherKeyBase64: fileItem.CipherKeyBase64,
				})
				if len(encThumb) > 0 {
					chunkBodyContent = base64.StdEncoding.EncodeToString(encThumb)
					e.LogDebug("THUMB", fmt.Sprintf("分享附带缩略图: %s (%d B)", fileItem.Name, len(encThumb)))
				} else {
					e.LogDebug("THUMB", fmt.Sprintf("分享未附带缩略图: %s", fileItem.Name))
				}
			}

			onRetry := func(attempt int, backoff time.Duration) {
				e.tasksLock.Lock()
				task.RetryingChunks = []int{currentChunkCounter}
				task.ActiveChunks = nil
				task.StageDetail = fmt.Sprintf("⏳ 触发频控(-20003)，避让等待 %v 后执行第 %d 次重试...", backoff, attempt)
				e.tasksLock.Unlock()
			}

			// 调用腾讯云端秒转发
			cloudShareDraftTouched = true
			fwdErr := webClient.ForwardChunkCloudFast(toEmail, partSubj, targetMail.MailID, targetMail.AttachName, targetMail.AttachFileID, chunkBodyContent, onRetry)
			if fwdErr != nil {
				e.LogError("SHARE", fmt.Sprintf("云端转发分片 #%d 失败: %v", chunk.PartIndex, fwdErr))
				e.tasksLock.Lock()
				task.RetryingChunks = nil
				task.ActiveChunks = nil
				task.FailedChunks = []int{currentChunkCounter}
				task.Status = "failed"
				task.Stage = StageFailed
				task.SpeedMBs = 0
				task.Error = fwdErr.Error()
				task.StageDetail = "❌ 转发失败: " + fwdErr.Error()
				e.tasksLock.Unlock()
				return fwdErr
			}

			e.LogDebug("SHARE", fmt.Sprintf("已转发分片 %d/%d", currentChunkCounter, totalChunksCount))

			e.tasksLock.Lock()
			task.CompletedChunks = addUniqueSortedInt(task.CompletedChunks, currentChunkCounter)
			task.ActiveChunks = nil
			task.RetryingChunks = nil
			task.FailedChunks = nil
			task.StageDetail = fmt.Sprintf("⚡ 正在转交 [%s] 分片 %d/%d 至 %s...", fileItem.Name, currentChunkCounter, totalChunksCount, toEmail)
			task.Transferred += chunk.Size
			if task.TotalSize > 0 {
				task.ProgressPct = float64(task.Transferred) / float64(task.TotalSize) * 100.0
			}
			e.tasksLock.Unlock()
			// 极速秒发平滑微间隔：保持秒发体验，通过清单 JSON 强绑定文件名与哈希精确定位
			cloudDelay := 200 * time.Millisecond
			time.Sleep(cloudDelay)
		}
	}

	if task.Status == "cancelled" {
		e.LogInfo("SHARE", "分享已取消")
		return nil
	}

	// 5. 投递提货单清单 (微延时确保出站就绪)
	task.RetryingChunks = nil
	task.ActiveChunks = nil
	task.StageDetail = "📬 正在投递提货清单..."
	time.Sleep(200 * time.Millisecond)
	e.LogDebug("SHARE", "发送分享清单")

	// 提货单 JSON 瘦身：保留分片大小与总片数，移除冗余 chunks 数组
	configLock.RLock()
	senderChunkSizeCloud := GlobalConfig.ChunkSizeBytes
	senderEmailCloud := GlobalConfig.Email
	configLock.RUnlock()
	if senderChunkSizeCloud <= 0 {
		senderChunkSizeCloud = 52428799
	}
	slimShareItems := make([]ShareFileItem, len(shareItems))
	for i, it := range shareItems {
		slimShareItems[i] = it
		if slimShareItems[i].TotalChunks <= 0 {
			slimShareItems[i].TotalChunks = len(it.Chunks)
		}
		if slimShareItems[i].ChunkSizeBytes <= 0 {
			slimShareItems[i].ChunkSizeBytes = senderChunkSizeCloud
		}
		slimShareItems[i].Chunks = nil
		slimShareItems[i].ThumbBase64 = ""
	}

	manifest := ShareManifest{
		ShareID:     shareID,
		SenderEmail: senderEmailCloud,
		SenderNick:  senderNick,
		CreatedAt:   time.Now().Unix(),
		Files:       slimShareItems,
		Dirs:        shareDirs,
	}

	manifestBytes, _ := json.Marshal(manifest)
	manifestSubj := fmt.Sprintf("[QMD:SHARE:MANIFEST]|%s|%d", shareID, len(shareItems))

	// 按照用户最高铁律指令：提货单必须 100% 严格锁定走底层的 SMTP 协议通道投递！
	// 【特别警告】没有用户明确允许，绝不能用 Webmail 云端直发绕过或兜底！必须正面确保 SMTP 协议通道健康可用并真实检验！
	if err := e.smtpClient.SendManifestMessage(toEmail, manifestSubj, string(manifestBytes)); err != nil {
		e.LogError("SHARE", fmt.Sprintf("分享清单发送失败: %v", err))
		task.Status = "failed"
		task.Error = "提货单发送失败: " + err.Error()
		return err
	}
	e.LogDebug("SHARE", "分享清单已发送 (SMTP)")
	go func(sid string, expectedEpoch int64, cfgSnap Config) {
		time.Sleep(1500 * time.Millisecond)
		e.cleanupSentShareMails(sid, expectedEpoch, cfgSnap)
	}(shareID, e.AccountEpoch(), GetConfigSnapshot())

	task.CompletedChunks = nil
	for i := 1; i <= totalChunksCount; i++ {
		task.CompletedChunks = append(task.CompletedChunks, i)
	}
	task.RetryingChunks = nil
	task.ActiveChunks = nil
	task.Stage = StageCompleted
	task.Status = "completed"
	task.StageDetail = fmt.Sprintf("✔ 极速云端分享成功送达 %s (全程 0 本地流量)", toEmail)
	task.ProgressPct = 100.0
	task.ElapsedSec = time.Since(startTime).Seconds()
	e.LogInfo("SHARE", fmt.Sprintf("云端分享完成: %d 分片 -> %s (%.1fs)",
		totalChunksCount, toEmail, task.ElapsedSec))
	return nil
}

// deleteManifestInInbox 在收件箱 INBOX 中精准按主题搜索并彻底物理删除提货单邮件 (切回 INBOX 彻底清除，杜绝误删数据)
func (e *StorageEngine) deleteManifestInInbox(manifestSubject string) {
	e.imapClient.mu.Lock()
	defer e.imapClient.mu.Unlock()

	if err := e.imapClient.ensureAndSelectFolderInternal("INBOX"); err != nil {
		return
	}

	tag := e.imapClient.nextTag()
	cmd := fmt.Sprintf("%s SEARCH SUBJECT %q UNDELETED\r\n", tag, manifestSubject)
	if _, err := e.imapClient.writer.WriteString(cmd); err != nil {
		return
	}
	_ = e.imapClient.writer.Flush()

	var matchedSeqs []uint32
	for {
		line, err := e.imapClient.reader.ReadLine()
		if err != nil {
			break
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "* SEARCH") {
			parts := strings.Fields(trimmed)
			for i := 2; i < len(parts); i++ {
				var seq uint32
				if n, _ := fmt.Sscanf(parts[i], "%d", &seq); n > 0 && seq > 0 {
					matchedSeqs = append(matchedSeqs, seq)
				}
			}
		}
		if strings.HasPrefix(trimmed, tag+" ") {
			break
		}
	}

	if len(matchedSeqs) > 0 {
		var seqStrs []string
		for _, s := range matchedSeqs {
			seqStrs = append(seqStrs, strconv.Itoa(int(s)))
		}
		seqRange := strings.Join(seqStrs, ",")

		delTag := e.imapClient.nextTag()
		delCmd := fmt.Sprintf("%s STORE %s +FLAGS (\\Deleted)\r\n", delTag, seqRange)
		_, _ = e.imapClient.writer.WriteString(delCmd)
		_ = e.imapClient.writer.Flush()
		for {
			line, err := e.imapClient.reader.ReadLine()
			if err != nil || strings.HasPrefix(strings.TrimSpace(line), delTag+" ") {
				break
			}
		}

		expTag := e.imapClient.nextTag()
		_, _ = e.imapClient.writer.WriteString(fmt.Sprintf("%s EXPUNGE\r\n", expTag))
		_ = e.imapClient.writer.Flush()
		for {
			line, err := e.imapClient.reader.ReadLine()
			if err != nil || strings.HasPrefix(strings.TrimSpace(line), expTag+" ") {
				break
			}
		}
	}
}

// isWindowsReservedDeviceName 检查 Windows 保留设备名（如 CON、NUL、COM1、LPT1 及带扩展名变体）
func isWindowsReservedDeviceName(name string) bool {
	base := name
	if dot := strings.IndexByte(base, '.'); dot != -1 {
		base = base[:dot]
	}
	switch strings.ToUpper(strings.TrimSpace(base)) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}

// sanitizeShareFileName 清洗来自外部邮件的分享文件名，严防路径穿越 (../, \, /, :, 控制字符与保留设备名)
func sanitizeShareFileName(raw string) string {
	s := strings.ReplaceAll(raw, "\x00", "")
	s = strings.ReplaceAll(s, "\\", "/")
	s = path.Base(strings.TrimSpace(s))
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`/:*?"<>|`, r) {
			return '_'
		}
		return r
	}, s)
	s = strings.Trim(s, ". _")
	if s == "" || s == "." || s == ".." || s == "/" {
		return "shared_file"
	}
	if isWindowsReservedDeviceName(s) {
		return "_" + s
	}
	return s
}

// sanitizeShareRelPath 清洗来自外部邮件的相对子目录路径，过滤所有 .. / 空段 / 盘符前缀
func sanitizeShareRelPath(raw string) string {
	s := strings.ReplaceAll(raw, "\x00", "")
	s = strings.ReplaceAll(s, "\\", "/")
	parts := strings.Split(s, "/")
	var clean []string
	for _, seg := range parts {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || strings.ContainsRune(`:*?"<>|`, r) {
				return '_'
			}
			return r
		}, seg)
		if seg != "" && seg != "." && seg != ".." {
			clean = append(clean, seg)
		}
	}
	return strings.Join(clean, "/")
}

// ImportShareToReceivedFolder 将收到的分享分片邮件与索引存入专属隔离空间「收到的文件」，绝不污染当前常规网盘空间
func (e *StorageEngine) ImportShareToReceivedFolder(manifest ShareManifest, partSeqs []uint32) error {
	return e.importShareToReceivedFolderForEpoch(e.AccountEpoch(), manifest, partSeqs)
}

func (e *StorageEngine) importShareToReceivedFolderForEpoch(expectedEpoch int64, manifest ShareManifest, partSeqs []uint32) error {
	if e.AccountEpoch() != expectedEpoch {
		return fmt.Errorf("账号已切换，中止旧账号分享归档")
	}
	targetStorageFolder := e.imapClient.FindActualMailboxName("收到的文件")
	if targetStorageFolder == "" {
		targetStorageFolder = "QMD_收到的文件"
	}

	configLock.RLock()
	currentFolder := GlobalConfig.StorageFolder
	configLock.RUnlock()

	// 1. 将分片邮件从 INBOX 移动到「收到的文件」专属隔离空间 (仅当 partSeqs 非空时执行)
	if len(partSeqs) > 0 {
		if err := e.imapClient.MoveMessages(partSeqs, "INBOX", targetStorageFolder); err != nil {
			return fmt.Errorf("转移分享邮件至「收到的文件」失败: %w", err)
		}
		e.LogDebug("IMAP", fmt.Sprintf("已将 %d 封分享邮件移至 [%s]", len(partSeqs), ToDisplayFolder(targetStorageFolder)))
	}

	if e.AccountEpoch() != expectedEpoch {
		return fmt.Errorf("账号已切换，中止旧账号分享归档")
	}

	// 2. 构造发件人子目录：发件昵称_发件QQ号 (如 /534130271_534130271)
	// 必须在 昵称_qq号 文件夹下面归档，请勿更改！
	senderNick := SanitizeUserNick(manifest.SenderNick)
	if senderNick == "" {
		senderNick = "好友"
	}
	senderQQ := SanitizeUserNick(strings.Split(manifest.SenderEmail, "@")[0])
	if senderQQ == "" {
		senderQQ = "unknown"
	}
	folderDirName := sanitizeShareFileName(fmt.Sprintf("%s_%s", senderNick, senderQQ))
	targetDir := "/" + folderDirName

	isCurrentSpaceReceived := (ToDisplayFolder(currentFolder) == "收到的文件" || currentFolder == targetStorageFolder)

	applyManifestToFiles := func(files map[string]FileNode) {
		ensureDirRecursiveInMap(files, targetDir+"/placeholder.txt")
		for _, d := range manifest.Dirs {
			if cleanDir := sanitizeShareRelPath(d); cleanDir != "" {
				ensureDirRecursiveInMap(files, targetDir+"/"+cleanDir+"/placeholder.txt")
			}
		}
		for fileIdx, sf := range manifest.Files {
			safeName := sanitizeShareFileName(sf.Name)
			relPath := sanitizeShareRelPath(sf.RelPath)
			if relPath == "" {
				relPath = safeName
			}
			targetVPath := targetDir + "/" + relPath
			ensureDirRecursiveInMap(files, targetVPath)

			if _, exists := files[targetVPath]; exists {
				archiveConflictingNodeInMap(files, targetVPath)
			}

			var chunks []ChunkInfo
			for _, sc := range sf.Chunks {
				chunks = append(chunks, ChunkInfo{
					Seq:       sc.Seq,
					PartIndex: sc.PartIndex,
					TotalPart: sc.TotalPart,
					Size:      sc.Size,
					SHA256:    sc.SHA256,
				})
			}

			thumbSaved := false
			if sf.ThumbBase64 != "" && sf.Size > 0 {
				rawB64 := sf.ThumbBase64
				if idx := strings.Index(rawB64, ","); idx != -1 {
					rawB64 = rawB64[idx+1:]
				}
				if dec, err := base64.StdEncoding.DecodeString(rawB64); err == nil && len(dec) > 0 {
					thumbSaved = e.SaveCachedThumbIfAbsent(sf.SHA256, dec)
				}
			}
			isMedia := !sf.IsZipFolder && (thumbSaved || isMediaExt(safeName))
			newNode := FileNode{
				ID:              fmt.Sprintf("share_%d_%d", time.Now().UnixNano(), fileIdx),
				Name:            safeName,
				VirtualPath:     targetVPath,
				IsDir:           false,
				IsZipFolder:     sf.IsZipFolder,
				DirectCount:     sf.DirectCount,
				Size:            sf.Size,
				ModTime:         time.Now(),
				SHA256:          sf.SHA256,
				StorageType:     StorageTypeChunked,
				Chunks:          chunks,
				ChunkSizeBytes:  sf.ChunkSizeBytes,
				TotalChunks:     sf.TotalChunks,
				CipherKeyBase64: sf.CipherKeyBase64,
				IsSharedIn:      true,
				SharedFrom:      fmt.Sprintf("%s (%s)", senderNick, manifest.SenderEmail),
				ShareID:         manifest.ShareID,
				IsMedia:         isMedia,
			}
			files[targetVPath] = newNode
			e.LogInfo("SHARE", fmt.Sprintf("已接收来自 %s 的文件: %s", senderNick, targetVPath))
		}
	}

	if isCurrentSpaceReceived {
		// 严密防死锁：在加写锁 e.indexLock.Lock 前后调用无死锁的 ensureDirRecursiveInMap
		e.indexLock.Lock()
		if e.AccountEpoch() != expectedEpoch {
			e.indexLock.Unlock()
			return fmt.Errorf("账号已切换，中止旧账号分享归档")
		}
		applyManifestToFiles(e.masterIndex.Files)
		e.masterIndex.Version++
		e.masterIndex.LastUpdated = time.Now()
		e.indexLock.Unlock()
		return e.SyncMasterIndexToCloud()
	} else {
		// 当前在其他隔离空间：通过统一事务方法安全写入「收到的文件」主索引（绝不静默清空、绝不污染当前空间）
		targetIdx, err := e.UpdateRemoteFolderIndex(targetStorageFolder, func(targetIdx *MasterIndex) error {
			if e.AccountEpoch() != expectedEpoch {
				return fmt.Errorf("账号已切换，中止旧账号分享归档")
			}
			applyManifestToFiles(targetIdx.Files)
			return nil
		})
		if err != nil {
			return fmt.Errorf("写入「收到的文件」空间主索引失败: %w", err)
		}
		e.LogDebug("ENGINE", fmt.Sprintf("「收到的文件」索引已更新 (v%d)", targetIdx.Version))
	}

	return nil
}

// cleanupSentShareMails 分享发送完成后通过独立临时连接清理「已发送」中对应本次 shareID 的发件副本，绝不干扰主连接选区与新账号
func (e *StorageEngine) cleanupSentShareMails(shareID string, expectedEpoch int64, cfgSnap Config) {
	if shareID == "" || !cfgSnap.IsConfigured() || e.AccountEpoch() != expectedEpoch {
		return
	}
	tempClient := NewIMAPClient(cfgSnap.IMAPServer, cfgSnap.Email, cfgSnap.IMAPAuthCode)
	if err := tempClient.Connect(); err != nil {
		return
	}
	defer tempClient.Close()

	sentCandidates := []string{"Sent Messages", "已发送"}
	selectedSent := false
	for _, box := range sentCandidates {
		if err := tempClient.SelectFolderOnly(box); err == nil {
			selectedSent = true
			break
		}
	}
	if !selectedSent {
		return
	}

	seqs, err := tempClient.SearchMessageSeqs(fmt.Sprintf(`SUBJECT "%s"`, shareID))
	if err != nil || len(seqs) == 0 {
		return
	}
	if err := tempClient.DeleteAndExpunge(seqs); err == nil {
		e.LogDebug("SHARE", fmt.Sprintf("已清理「已发送」副本 %d 封 (%s)", len(seqs), shareID))
	}
}
