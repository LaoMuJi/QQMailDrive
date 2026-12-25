package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ConsistencyChecker 云端一致性对账器（以云端邮件为唯一权威）
type ConsistencyChecker struct {
	engine *StorageEngine
	client *IMAPClient
}

// HealthCheckOptions 一致性扫描选项
type HealthCheckOptions struct {
	// IncludeResiduals 为 true 时额外通过独立连接扫描草稿箱与收件箱中的 QMD 残留；
	// 默认 false，仅扫描当前隔离存储空间，避免被收件箱大量日常邮件拖慢。
	IncludeResiduals bool
}

// ExternalResidualsReport 外部目录（草稿箱 / 收件箱）残留扫描结果
type ExternalResidualsReport struct {
	TargetFolder      string   `json:"target_folder,omitempty"`
	DraftsFolder      string   `json:"drafts_folder,omitempty"`
	OrphanDraftsCount int      `json:"orphan_drafts_count"`
	OrphanDraftUIDs   []uint32 `json:"orphan_draft_uids,omitempty"`
	OrphanInboxCount  int      `json:"orphan_inbox_count"`
	OrphanInboxUIDs   []uint32 `json:"orphan_inbox_uids,omitempty"`
	Message           string   `json:"message"`
}

type ParsedChunkMail struct {
	Header      MailHeaderSummary
	Fid         string
	Name        string
	VPath       string
	Size        int64
	PartSize    int64
	MTime       int64
	PartIdx     int
	TotPart     int
	Hash        string
	FullHash    string // 整文件 64 位 SHA256（来自 Subject parts[2]，确保多片孤儿恢复后密钥派生正确）
	Seq         string
	IsZipFolder bool
	DirectCount int
}

type masterIndexLookup struct {
	activeRefIDs    map[string]bool
	activeRefHashes map[string]bool
	activeRefSeqs   map[string]bool
	nodeByID        map[string]FileNode
	nodeByHash      map[string]FileNode
}

func NewConsistencyChecker(engine *StorageEngine, client *IMAPClient) *ConsistencyChecker {
	return &ConsistencyChecker{
		engine: engine,
		client: client,
	}
}

func baseIDFromCopy(id string) string {
	if !strings.HasPrefix(id, "copy_") {
		return ""
	}
	if idx := strings.LastIndex(id, "_"); idx != -1 && idx+1 < len(id) {
		return id[idx+1:]
	}
	return ""
}

func buildMasterIndexLookup(files map[string]FileNode) masterIndexLookup {
	n := len(files)
	lk := masterIndexLookup{
		activeRefIDs:    make(map[string]bool, n*2),
		activeRefHashes: make(map[string]bool, n*4),
		activeRefSeqs:   make(map[string]bool, n),
		nodeByID:        make(map[string]FileNode, n*2),
		nodeByHash:      make(map[string]FileNode, n*4),
	}
	addNodeHash := func(hash string, node FileNode) {
		if hash == "" {
			return
		}
		lk.activeRefHashes[hash] = true
		if _, exists := lk.nodeByHash[hash]; !exists {
			lk.nodeByHash[hash] = node
		}
		if len(hash) >= 12 {
			h12 := hash[:12]
			lk.activeRefHashes[h12] = true
			if _, exists := lk.nodeByHash[h12]; !exists {
				lk.nodeByHash[h12] = node
			}
		}
	}
	addNodeID := func(id string, node FileNode) {
		if id == "" {
			return
		}
		lk.activeRefIDs[id] = true
		if _, exists := lk.nodeByID[id]; !exists {
			lk.nodeByID[id] = node
		}
	}

	for _, node := range files {
		if node.IsDir {
			continue
		}
		if node.ID != "" {
			addNodeID(node.ID, node)
			if base := baseIDFromCopy(node.ID); base != "" {
				addNodeID(base, node)
			}
		}
		if node.ShareID != "" {
			addNodeID(node.ShareID, node)
		}
		if node.SHA256 != "" {
			if _, exists := lk.nodeByID[node.SHA256]; !exists {
				lk.nodeByID[node.SHA256] = node
			}
			addNodeHash(node.SHA256, node)
		}
		for _, ch := range node.Chunks {
			if ch.SHA256 != "" {
				addNodeHash(ch.SHA256, node)
			}
			if ch.Seq != "" {
				lk.activeRefSeqs[ch.Seq] = true
			}
		}
	}
	return lk
}

func parseChunkMailHeader(h MailHeaderSummary) (ParsedChunkMail, bool) {
	if !strings.HasPrefix(h.Subject, "[QMD:DATA]|") && !strings.HasPrefix(h.Subject, "[QMD:SHARE:DATA]|") {
		return ParsedChunkMail{}, false
	}
	parts := strings.Split(h.Subject, "|")
	fid := ""
	if len(parts) >= 2 {
		fid = parts[1]
	}

	parsed := ParsedChunkMail{Header: h, Fid: fid}
	if len(parts) >= 4 {
		var pIdx, tot int
		if n, _ := fmt.Sscanf(parts[2], "%d-%d", &pIdx, &tot); n == 2 {
			parsed.PartIdx = pIdx
			parsed.TotPart = tot
			parsed.Hash = parts[3]
			if len(parts[3]) == 64 {
				parsed.FullHash = parts[3]
			}
		} else if n, _ := fmt.Sscanf(parts[3], "%d-%d", &pIdx, &tot); n == 2 {
			parsed.PartIdx = pIdx
			parsed.TotPart = tot
			if len(parts[2]) == 64 {
				parsed.FullHash = parts[2]
			}
			if len(parts) >= 5 {
				parsed.Hash = parts[4]
			} else {
				parsed.Hash = parts[2]
			}
		}
	}
	if h.XDriveMeta != "" {
		if metaBytes, err := base64.StdEncoding.DecodeString(h.XDriveMeta); err == nil {
			var m map[string]interface{}
			if json.Unmarshal(metaBytes, &m) == nil {
				if f, ok := m["fid"].(string); ok && f != "" {
					parsed.Fid = f
				} else if s, ok := m["share_id"].(string); ok && s != "" {
					parsed.Fid = s
				}
				if n, ok := m["name"].(string); ok && n != "" {
					parsed.Name = n
				}
				if idx, ok := m["idx"].(float64); ok {
					parsed.PartIdx = int(idx)
				}
				if tot, ok := m["tot"].(float64); ok {
					parsed.TotPart = int(tot)
				}
				if s, ok := m["seq"].(string); ok {
					parsed.Seq = s
				}
				if ha, ok := m["hash"].(string); ok {
					parsed.Hash = ha
				}
				if vp, ok := m["vpath"].(string); ok {
					parsed.VPath = vp
				}
				if sz, ok := m["size"].(float64); ok {
					parsed.Size = int64(sz)
				}
				if psz, ok := m["psz"].(float64); ok {
					parsed.PartSize = int64(psz)
				}
				if mt, ok := m["mtime"].(float64); ok {
					parsed.MTime = int64(mt)
				}
				if zf, ok := m["zip_folder"].(bool); ok {
					parsed.IsZipFolder = zf
				}
				if dc, ok := m["direct_count"].(float64); ok {
					parsed.DirectCount = int(dc)
				}
			}
		}
	}
	return parsed, true
}

func (lk *masterIndexLookup) isChunkReferenced(parsed ParsedChunkMail) bool {
	if parsed.Fid != "" && lk.activeRefIDs[parsed.Fid] {
		return true
	}
	if base := baseIDFromCopy(parsed.Fid); base != "" && lk.activeRefIDs[base] {
		return true
	}
	if parsed.Hash != "" {
		if lk.activeRefHashes[parsed.Hash] {
			return true
		}
		if len(parsed.Hash) >= 12 && lk.activeRefHashes[parsed.Hash[:12]] {
			return true
		}
	}
	if parsed.FullHash != "" {
		if lk.activeRefHashes[parsed.FullHash] {
			return true
		}
		if len(parsed.FullHash) >= 12 && lk.activeRefHashes[parsed.FullHash[:12]] {
			return true
		}
	}
	if parsed.Seq != "" && lk.activeRefSeqs[parsed.Seq] {
		return true
	}
	// O(1) 令牌查表：替代 O(N*H) 的全表 strings.Contains 遍历
	for _, tok := range strings.Split(parsed.Header.Subject, "|") {
		if tok == "" {
			continue
		}
		if lk.activeRefHashes[tok] || lk.activeRefSeqs[tok] {
			return true
		}
		if len(tok) >= 12 && lk.activeRefHashes[tok[:12]] {
			return true
		}
	}
	return false
}

func (lk *masterIndexLookup) matchExistingNode(fid string, partList []ParsedChunkMail) *FileNode {
	if n, ok := lk.nodeByID[fid]; ok {
		return &n
	}
	if base := baseIDFromCopy(fid); base != "" {
		if n, ok := lk.nodeByID[base]; ok {
			return &n
		}
	}
	for _, p := range partList {
		if p.Hash != "" {
			if n, ok := lk.nodeByHash[p.Hash]; ok {
				return &n
			}
			if len(p.Hash) >= 12 {
				if n, ok := lk.nodeByHash[p.Hash[:12]]; ok {
					return &n
				}
			}
		}
		if p.FullHash != "" {
			if n, ok := lk.nodeByHash[p.FullHash]; ok {
				return &n
			}
			if len(p.FullHash) >= 12 {
				if n, ok := lk.nodeByHash[p.FullHash[:12]]; ok {
					return &n
				}
			}
		}
	}
	return nil
}

// RunHealthCheck 执行当前隔离空间快速一致性扫描（两阶段按需拉头 + O(N) 索引，不阻塞扫草稿箱/收件箱）
func (c *ConsistencyChecker) RunHealthCheck() (*HealthCheckReport, error) {
	return c.RunHealthCheckWithOptions(HealthCheckOptions{IncludeResiduals: false})
}

// RunHealthCheckWithOptions 按选项执行一致性扫描
func (c *ConsistencyChecker) RunHealthCheckWithOptions(opts HealthCheckOptions) (*HealthCheckReport, error) {
	configLock.RLock()
	curBox := GlobalConfig.StorageFolder
	configLock.RUnlock()
	if curBox != "" {
		_ = c.client.EnsureAndSelectFolder(curBox)
	}

	// 阶段 1：仅拉取最轻量的 UID + SUBJECT，免除全量解析 DATE 与 X-DRIVE-META 报头开销
	headers, err := c.client.FetchSubjectsAndUIDsFast()
	if err != nil {
		return nil, fmt.Errorf("拉取邮箱元数据失败: %w", err)
	}

	// 阶段 2（按需补拉）：仅对疑似孤儿文件分片或需兼容旧 X-Drive-Meta 关联的极少数未命中邮件补拉完整报头
	enrichUIDs := c.collectUIDsNeedingMetadata(headers)
	if len(enrichUIDs) > 0 {
		if enriched, eErr := c.client.FetchHeadersByUIDs(enrichUIDs); eErr == nil && len(enriched) > 0 {
			byUID := make(map[uint32]MailHeaderSummary, len(enriched))
			for _, eh := range enriched {
				if eh.UID > 0 {
					byUID[eh.UID] = eh
				}
			}
			for i := range headers {
				if full, ok := byUID[headers[i].UID]; ok {
					if full.Subject != "" {
						headers[i].Subject = full.Subject
					}
					if full.Date != "" {
						headers[i].Date = full.Date
					}
					if full.XDriveMeta != "" {
						headers[i].XDriveMeta = full.XDriveMeta
					}
				}
			}
		}
	}

	report := c.evaluateHeaders(headers, curBox, true)

	// 仅在显式请求时额外扫描草稿箱与收件箱残留
	if opts.IncludeResiduals {
		if ext, err := c.ScanExternalResiduals(); err == nil && ext != nil {
			report.DraftsFolder = ext.DraftsFolder
			report.OrphanDraftUIDs = ext.OrphanDraftUIDs
			report.OrphanDraftsCount = ext.OrphanDraftsCount
			report.OrphanInboxUIDs = ext.OrphanInboxUIDs
			report.OrphanInboxCount = ext.OrphanInboxCount
		}
	}

	return report, nil
}

// collectUIDsNeedingMetadata 在只读模式下基于阶段 1 的 Subject 预筛出需要补拉 X-Drive-Meta/Date 的最小 UID 集合
func (c *ConsistencyChecker) collectUIDsNeedingMetadata(headers []MailHeaderSummary) []uint32 {
	c.engine.indexLock.RLock()
	lk := buildMasterIndexLookup(c.engine.masterIndex.Files)
	hasActiveSeqs := len(lk.activeRefSeqs) > 0
	filesSnapshot := make(map[string]FileNode, len(c.engine.masterIndex.Files))
	for k, v := range c.engine.masterIndex.Files {
		filesSnapshot[k] = v
	}
	c.engine.indexLock.RUnlock()

	cloudFidChunks := make(map[string][]ParsedChunkMail)
	cloudHashChunks := make(map[string][]ParsedChunkMail)
	var unreferencedUIDs []uint32

	for _, h := range headers {
		parsed, ok := parseChunkMailHeader(h)
		if !ok {
			continue
		}
		if parsed.Fid != "" {
			cloudFidChunks[parsed.Fid] = append(cloudFidChunks[parsed.Fid], parsed)
		}
		if len(parsed.Hash) >= 12 {
			cloudHashChunks[parsed.Hash[:12]] = append(cloudHashChunks[parsed.Hash[:12]], parsed)
		}
		if !lk.isChunkReferenced(parsed) && h.UID > 0 {
			unreferencedUIDs = append(unreferencedUIDs, h.UID)
		}
	}

	// 检查是否存在阶段 1 未找到分片的潜在幽灵条目（可能依赖老格式 X-Drive-Meta 才能反查归属）
	hasPotentialGhost := false
	for _, node := range filesSnapshot {
		if node.IsDir || node.StorageType != StorageTypeChunked {
			continue
		}
		if !hasChunksInCloud(node, cloudFidChunks, cloudHashChunks) {
			hasPotentialGhost = true
			break
		}
	}

	uidSet := make(map[uint32]bool)
	var uids []uint32
	addUID := func(u uint32) {
		if u > 0 && !uidSet[u] {
			uidSet[u] = true
			uids = append(uids, u)
		}
	}

	// 1. 凡是未录入索引或 Size==0 的云端文件分片，必须补拉 X-Drive-Meta/Date 以完整还原元数据
	for fid, partList := range cloudFidChunks {
		existingNode := lk.matchExistingNode(fid, partList)
		if existingNode == nil || existingNode.Size == 0 {
			for _, p := range partList {
				if p.Header.XDriveMeta == "" && p.Header.UID > 0 {
					addUID(p.Header.UID)
				}
			}
		}
	}

	// 2. 若存在历史 Seq 引用或潜在幽灵条目，则对所有未命中分片补拉 X-Drive-Meta 做防误判复核
	if hasActiveSeqs || hasPotentialGhost {
		for _, u := range unreferencedUIDs {
			addUID(u)
		}
	}

	return uids
}

func hasChunksInCloud(node FileNode, cloudFidChunks, cloudHashChunks map[string][]ParsedChunkMail) bool {
	if chunks := cloudFidChunks[node.ID]; len(chunks) > 0 {
		return true
	}
	if node.ShareID != "" {
		if chunks := cloudFidChunks[node.ShareID]; len(chunks) > 0 {
			return true
		}
	}
	if node.SHA256 != "" {
		if chunks := cloudFidChunks[node.SHA256]; len(chunks) > 0 {
			return true
		}
		if len(node.SHA256) >= 12 {
			if chunks := cloudHashChunks[node.SHA256[:12]]; len(chunks) > 0 {
				return true
			}
		}
	}
	if base := baseIDFromCopy(node.ID); base != "" {
		if chunks := cloudFidChunks[base]; len(chunks) > 0 {
			return true
		}
	}
	return false
}

// evaluateHeaders 使用 O(N) 哈希索引完成云端报头与主索引的对账计算
func (c *ConsistencyChecker) evaluateHeaders(headers []MailHeaderSummary, curBox string, applySelfHeal bool) *HealthCheckReport {
	c.engine.indexLock.RLock()
	idxVer := c.engine.masterIndex.Version
	lk := buildMasterIndexLookup(c.engine.masterIndex.Files)
	c.engine.indexLock.RUnlock()

	report := &HealthCheckReport{
		TotalMailsScanned: len(headers),
		MasterIndexVer:    idxVer,
		TargetFolder:      curBox,
	}

	// 1. 结构化解析云端所有分片邮件与索引纳管关联
	cloudFidChunks := make(map[string][]ParsedChunkMail)  // Key: fid
	cloudHashChunks := make(map[string][]ParsedChunkMail) // Key: hash12
	var orphanChunkSeqs []uint32
	var orphanChunkUIDs []uint32
	orphanFidBySeq := make(map[uint32]string)
	orphanFidByUID := make(map[uint32]string)

	for _, h := range headers {
		parsed, ok := parseChunkMailHeader(h)
		if !ok {
			continue
		}
		if parsed.Fid != "" {
			cloudFidChunks[parsed.Fid] = append(cloudFidChunks[parsed.Fid], parsed)
		}
		if len(parsed.Hash) >= 12 {
			cloudHashChunks[parsed.Hash[:12]] = append(cloudHashChunks[parsed.Hash[:12]], parsed)
		}

		if !lk.isChunkReferenced(parsed) {
			orphanChunkSeqs = append(orphanChunkSeqs, h.SeqNum)
			orphanFidBySeq[h.SeqNum] = parsed.Fid
			if h.UID > 0 {
				orphanChunkUIDs = append(orphanChunkUIDs, h.UID)
				orphanFidByUID[h.UID] = parsed.Fid
			}
		}
	}

	// 2. 检查主索引记录在云端是否真实存在（严格防误判，只有分片全无才判定幽灵条目）
	c.engine.indexLock.Lock()
	// 预先统计正式分享节点，避免 O(N^2) 检查冗余 /share_ 占位条目
	formalShareSHA := make(map[string]int)
	formalShareID := make(map[string]int)
	for _, n := range c.engine.masterIndex.Files {
		if !n.IsDir && (n.IsSharedIn || n.ShareID != "") {
			if n.SHA256 != "" {
				formalShareSHA[n.SHA256]++
			}
			if n.ShareID != "" {
				formalShareID[n.ShareID]++
			}
			if n.ID != "" {
				formalShareID[n.ID]++
			}
		}
	}

	mutatedIndex := false
	for vPath, node := range c.engine.masterIndex.Files {
		if node.IsDir {
			continue
		}
		if node.StorageType == StorageTypeChunked {
			chunks, exists := cloudFidChunks[node.ID]
			if (!exists || len(chunks) == 0) && node.ShareID != "" {
				chunks, exists = cloudFidChunks[node.ShareID]
			}
			if (!exists || len(chunks) == 0) && node.SHA256 != "" {
				chunks, exists = cloudFidChunks[node.SHA256]
			}
			if (!exists || len(chunks) == 0) && len(node.SHA256) >= 12 {
				chunks, exists = cloudHashChunks[node.SHA256[:12]]
			}
			// 自动自愈兼容：若为带 copy_ 前缀的历史副本节点，提取真实基础 ID 对齐并修复主索引
			if (!exists || len(chunks) == 0) && strings.HasPrefix(node.ID, "copy_") {
				if baseID := baseIDFromCopy(node.ID); baseID != "" {
					if bChunks, bExists := cloudFidChunks[baseID]; bExists && len(bChunks) > 0 {
						chunks = bChunks
						exists = true
						if applySelfHeal {
							repaired := node
							repaired.ID = baseID
							repaired.ThumbItemID = baseID
							c.engine.masterIndex.Files[vPath] = repaired
							mutatedIndex = true
						}
					}
				}
			}
			// 自动自愈兼容：若发现根目录下存在由历史对账误补录生成的 /share_<digits> 节点，且空间中已有该分享的正式归档文件，则自动剔除多余的根占位条目
			if applySelfHeal && strings.HasPrefix(node.VirtualPath, "/share_") && !strings.Contains(strings.TrimPrefix(node.VirtualPath, "/share_"), "/") && !strings.Contains(node.Name, ".") {
				selfFormal := node.IsSharedIn || node.ShareID != ""
				hasOtherFormal := false
				if node.SHA256 != "" {
					need := 1
					if selfFormal {
						need = 2
					}
					if formalShareSHA[node.SHA256] >= need {
						hasOtherFormal = true
					}
				}
				if !hasOtherFormal && node.ID != "" {
					need := 1
					if selfFormal && (node.ShareID == node.ID || node.ID != "") {
						// 若自身既是 ShareID 又是 ID，需区分避免把自己算进去
						for otherVPath, otherNode := range c.engine.masterIndex.Files {
							if otherVPath != vPath && !otherNode.IsDir && (otherNode.IsSharedIn || otherNode.ShareID != "") && (otherNode.ShareID == node.ID || otherNode.ID == node.ID) {
								hasOtherFormal = true
								break
							}
						}
					} else if formalShareID[node.ID] >= need {
						hasOtherFormal = true
					}
				}
				if hasOtherFormal {
					c.engine.LogInfo("INDEX", fmt.Sprintf("自动清理冗余分享占位: %s", vPath))
					delete(c.engine.masterIndex.Files, vPath)
					mutatedIndex = true
					continue
				}
			}
			if !exists || len(chunks) == 0 {
				// 云端没有任何一封该文件的切片邮件，才列为幽灵条目
				report.GhostEntries = append(report.GhostEntries, vPath)
			}
		}
	}
	if mutatedIndex {
		c.engine.masterIndex.Version++
		c.engine.masterIndex.LastUpdated = time.Now()
		lk = buildMasterIndexLookup(c.engine.masterIndex.Files)
	}
	c.engine.indexLock.Unlock()
	if mutatedIndex && c.engine.imapClient != nil && c.engine.imapClient.IsConnected() {
		c.engine.SyncMasterIndexDebounced(1500 * time.Millisecond)
	}

	// 3. O(N) 检查云端是否有未在主索引登记的完好文件或半残切片
	for fid, partList := range cloudFidChunks {
		existingNode := lk.matchExistingNode(fid, partList)

		// 未录入索引，或者之前录入但破损（如大小为0），且云端存在切片
		if (existingNode == nil || existingNode.Size == 0) && len(partList) > 0 {
			// 按 PartIdx 去重后再校验完好性，避免重复克隆分片导致恢复失败
			byPartIdx := make(map[int]ParsedChunkMail, len(partList))
			for _, p := range partList {
				idx := p.PartIdx
				if idx <= 0 {
					idx = 1
				}
				if _, exists := byPartIdx[idx]; !exists {
					byPartIdx[idx] = p
				}
			}
			dedupList := make([]ParsedChunkMail, 0, len(byPartIdx))
			for _, p := range byPartIdx {
				dedupList = append(dedupList, p)
			}
			sort.Slice(dedupList, func(i, j int) bool {
				return dedupList[i].PartIdx < dedupList[j].PartIdx
			})

			totParts := dedupList[0].TotPart
			if totParts <= 0 {
				totParts = len(dedupList)
			}
			fileName := dedupList[0].Name
			if fileName == "" {
				fileName = fid
			}

			allPresent := len(dedupList) == totParts
			if allPresent {
				for expectedIdx := 1; expectedIdx <= totParts; expectedIdx++ {
					if _, ok := byPartIdx[expectedIdx]; !ok {
						allPresent = false
						break
					}
				}
			}

			if allPresent {
				var chunks []ChunkInfo
				var calcSize int64
				var inferredRawChunkSize int64
				fullHash := ""
				for _, p := range dedupList {
					if fullHash == "" && len(p.FullHash) == 64 {
						fullHash = p.FullHash
					}
					if p.PartIdx == 1 && p.PartSize > 0 {
						inferredRawChunkSize = p.PartSize
					}
					pSz := p.PartSize
					if pSz <= 0 {
						pSz = RawChunkSizeFromTarget(52428799)
					}
					calcSize += pSz
					chunks = append(chunks, ChunkInfo{
						Seq:       p.Seq,
						PartIndex: p.PartIdx,
						TotalPart: p.TotPart,
						Size:      pSz,
						SHA256:    p.Hash,
						MailUID:   p.Header.UID,
					})
				}

				totSize := dedupList[0].Size
				if totSize <= 0 {
					totSize = calcSize
				}
				if fullHash == "" {
					fullHash = dedupList[0].Hash
				}

				vPath := dedupList[0].VPath
				if vPath == "" {
					vPath = "/" + fileName
				}

				modTime := time.Now()
				if dedupList[0].MTime > 0 {
					modTime = time.Unix(dedupList[0].MTime, 0)
				} else if dedupList[0].Header.Date != "" {
					if t, err := time.Parse(time.RFC1123Z, dedupList[0].Header.Date); err == nil {
						modTime = t
					} else if t, err := time.Parse("Mon, 2 Jan 2006 15:04:05 -0700", dedupList[0].Header.Date); err == nil {
						modTime = t
					}
				}

				var chunkSizeTarget int64
				if totParts > 1 && inferredRawChunkSize > 0 {
					chunkSizeTarget = inferredRawChunkSize + ChunkProtocolOverhead
				}

				orphanNode := FileNode{
					ID:             fid,
					Name:           fileName,
					VirtualPath:    vPath,
					IsZipFolder:    dedupList[0].IsZipFolder,
					DirectCount:    dedupList[0].DirectCount,
					Size:           totSize,
					SHA256:         fullHash,
					StorageType:    StorageTypeChunked,
					Chunks:         chunks,
					ChunkSizeBytes: chunkSizeTarget,
					TotalChunks:    totParts,
					ModTime:        modTime,
					IsMedia:        !dedupList[0].IsZipFolder && isMediaExt(fileName),
				}
				report.OrphanFiles = append(report.OrphanFiles, orphanNode)
			} else {
				report.IncompleteFiles = append(report.IncompleteFiles,
					fmt.Sprintf("文件: %s (需 %d 片，实际云端有 %d 片)", fileName, totParts, len(dedupList)))
			}
		}
	}

	// 将完好可恢复孤儿文件的分片排除出无主清理列表，杜绝先清理碎片误删可补录文件
	recoverableFids := make(map[string]bool, len(report.OrphanFiles))
	for _, o := range report.OrphanFiles {
		recoverableFids[o.ID] = true
	}
	var filteredOrphanSeqs []uint32
	for _, seq := range orphanChunkSeqs {
		if !recoverableFids[orphanFidBySeq[seq]] {
			filteredOrphanSeqs = append(filteredOrphanSeqs, seq)
		}
	}
	var filteredOrphanUIDs []uint32
	for _, uid := range orphanChunkUIDs {
		if !recoverableFids[orphanFidByUID[uid]] {
			filteredOrphanUIDs = append(filteredOrphanUIDs, uid)
		}
	}

	report.OrphanChunkSeqs = filteredOrphanSeqs
	report.OrphanChunkUIDs = filteredOrphanUIDs
	if len(filteredOrphanUIDs) > 0 {
		report.OrphanChunksCount = len(filteredOrphanUIDs)
	} else {
		report.OrphanChunksCount = len(filteredOrphanSeqs)
	}

	report.Message = fmt.Sprintf("对账扫描完毕，共审查 %d 封邮件", len(headers))
	return report
}

func (c *ConsistencyChecker) activeTransferKeywords() []string {
	if c == nil || c.engine == nil {
		return nil
	}
	var activeKeywords []string
	c.engine.tasksLock.RLock()
	for _, t := range c.engine.tasks {
		if t != nil && (t.Status == "running" || t.Status == "paused") {
			if t.FileID != "" {
				activeKeywords = append(activeKeywords, t.FileID)
			}
		}
	}
	c.engine.tasksLock.RUnlock()
	return activeKeywords
}

// ScanExternalResiduals 按需通过独立连接只读扫描草稿箱与收件箱中的 QMD 系统残留（绝不触碰普通用户邮件/草稿）
func (c *ConsistencyChecker) ScanExternalResiduals() (*ExternalResidualsReport, error) {
	if c == nil || c.client == nil {
		return nil, fmt.Errorf("IMAP 客户端未就绪")
	}
	configLock.RLock()
	curBox := GlobalConfig.StorageFolder
	configLock.RUnlock()

	res := &ExternalResidualsReport{
		TargetFolder: curBox,
	}
	activeKeywords := c.activeTransferKeywords()

	isoCli := c.client.NewIsolatedClient()
	if isoCli == nil {
		return nil, fmt.Errorf("无法创建独立 IMAP 连接扫描残留")
	}
	if err := isoCli.Connect(); err != nil {
		return nil, fmt.Errorf("连接邮箱失败: %w", err)
	}
	defer isoCli.Close()

	draftsBox, draftUIDs, draftSeqs, dErr := ScanQMDResidualDraftsWithClient(isoCli, qmdResidualDraftPrefixes, "", activeKeywords)
	if dErr == nil && draftsBox != "" {
		res.DraftsFolder = draftsBox
		res.OrphanDraftUIDs = draftUIDs
		if len(draftUIDs) > 0 {
			res.OrphanDraftsCount = len(draftUIDs)
		} else {
			res.OrphanDraftsCount = len(draftSeqs)
		}
	}

	if !isInboxFolder(curBox) {
		if inboxUIDs, inboxSeqs, iErr := ScanQMDResidualInboxChunksWithClient(isoCli, "", nil, activeKeywords); iErr == nil {
			res.OrphanInboxUIDs = inboxUIDs
			if len(inboxUIDs) > 0 {
				res.OrphanInboxCount = len(inboxUIDs)
			} else {
				res.OrphanInboxCount = len(inboxSeqs)
			}
		}
	}

	res.Message = fmt.Sprintf("残留检查完毕：草稿箱 %d 封，收件箱 %d 封", res.OrphanDraftsCount, res.OrphanInboxCount)
	return res, nil
}

// RepairOrphansAndGhosts 合并补录孤儿文件与清理失效索引，仅触发一次云端主索引同步
func (c *ConsistencyChecker) RepairOrphansAndGhosts(orphans []FileNode, ghostPaths []string) error {
	if len(orphans) == 0 && len(ghostPaths) == 0 {
		return nil
	}
	c.engine.indexLock.Lock()
	for _, o := range orphans {
		// 自动补齐中间所有父级文件夹，保持目录树结构
		parts := strings.Split(strings.Trim(o.VirtualPath, "/"), "/")
		if len(parts) > 1 {
			curDir := ""
			for i := 0; i < len(parts)-1; i++ {
				curDir += "/" + parts[i]
				if _, exists := c.engine.masterIndex.Files[curDir]; !exists {
					c.engine.masterIndex.Files[curDir] = FileNode{
						ID:          fmt.Sprintf("dir_%d_%d", time.Now().UnixNano(), i),
						Name:        parts[i],
						VirtualPath: curDir,
						IsDir:       true,
						ModTime:     o.ModTime,
					}
				}
			}
		}

		if existing, exists := c.engine.masterIndex.Files[o.VirtualPath]; !exists || existing.Size == 0 {
			c.engine.masterIndex.Files[o.VirtualPath] = o
		}
	}
	for _, p := range ghostPaths {
		delete(c.engine.masterIndex.Files, p)
	}
	c.engine.masterIndex.Version++
	c.engine.masterIndex.LastUpdated = time.Now()
	c.engine.indexLock.Unlock()

	return c.engine.SyncMasterIndexToCloud()
}

// RepairOrphans 补录完好孤儿文件（直接恢复至对应路径，保持完整 Chunks 数据结构）
func (c *ConsistencyChecker) RepairOrphans(orphans []FileNode) error {
	return c.RepairOrphansAndGhosts(orphans, nil)
}

// RepairPurgeGhosts 仅清理真正断链的幽灵记录
func (c *ConsistencyChecker) RepairPurgeGhosts(ghostPaths []string) error {
	return c.RepairOrphansAndGhosts(nil, ghostPaths)
}

// RepairPurgeOrphanChunks 彻底物理清除云端已无主残留的无用切片邮件 (EXPUNGE)
func (c *ConsistencyChecker) RepairPurgeOrphanChunks(seqs []uint32) error {
	if len(seqs) == 0 {
		return nil
	}
	c.engine.LogInfo("INDEX", fmt.Sprintf("清理 %d 封残留分片邮件", len(seqs)))
	return c.client.DeleteAndExpunge(seqs)
}

// RepairPurgeOrphanChunkUIDs 按不可变 IMAP UID + 绑定目录安全清除无主残留切片，杜绝序号漂移与跨目录误删
func (c *ConsistencyChecker) RepairPurgeOrphanChunkUIDs(targetFolder string, uids []uint32) error {
	if len(uids) == 0 {
		return nil
	}
	c.engine.LogInfo("INDEX", fmt.Sprintf("按 UID 清理 [%s] 中 %d 封残留分片邮件", ToDisplayFolder(targetFolder), len(uids)))
	return c.client.DeleteAndExpungeByUIDs(targetFolder, uids)
}

// RepairPurgeExternalResiduals 复用单条独立短连接按不可变 UID 物理清除草稿箱和收件箱中的 QMD 系统残留
func (c *ConsistencyChecker) RepairPurgeExternalResiduals(draftsFolder string, draftUIDs, inboxUIDs []uint32) (draftsPurged int, inboxPurged int, err error) {
	needDrafts := draftsFolder != "" && len(draftUIDs) > 0
	needInbox := len(inboxUIDs) > 0
	if (!needDrafts && !needInbox) || c.client == nil {
		return 0, 0, nil
	}
	isoCli := c.client.NewIsolatedClient()
	if isoCli == nil {
		return 0, 0, fmt.Errorf("无法创建独立 IMAP 连接清理残留")
	}
	if cErr := isoCli.Connect(); cErr != nil {
		return 0, 0, cErr
	}
	defer isoCli.Close()

	var errs []string
	if needDrafts {
		c.engine.LogInfo("INDEX", fmt.Sprintf("按 UID 清理 [%s] 中 %d 封残留系统草稿", draftsFolder, len(draftUIDs)))
		if dErr := isoCli.DeleteAndExpungeByUIDs(draftsFolder, draftUIDs); dErr != nil {
			errs = append(errs, "草稿箱: "+dErr.Error())
		} else {
			draftsPurged = len(draftUIDs)
		}
	}
	if needInbox {
		c.engine.LogInfo("INDEX", fmt.Sprintf("按 UID 清理 [INBOX] 中 %d 封残留系统分片", len(inboxUIDs)))
		if iErr := isoCli.DeleteAndExpungeByUIDs("INBOX", inboxUIDs); iErr != nil {
			errs = append(errs, "收件箱: "+iErr.Error())
		} else {
			inboxPurged = len(inboxUIDs)
		}
	}
	if len(errs) > 0 {
		return draftsPurged, inboxPurged, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return draftsPurged, inboxPurged, nil
}

// RepairPurgeOrphanDrafts 通过独立短连接按不可变 UID 物理清除草稿箱中的历史 QMD 系统残留草稿（不干扰主连接，不碰普通用户草稿）
func (c *ConsistencyChecker) RepairPurgeOrphanDrafts(draftsFolder string, uids []uint32) error {
	_, _, err := c.RepairPurgeExternalResiduals(draftsFolder, uids, nil)
	return err
}

// RepairPurgeOrphanInbox 通过独立短连接按不可变 UID 物理清除收件箱中的历史 QMD 残留数据分片（绝不触碰普通用户邮件）
func (c *ConsistencyChecker) RepairPurgeOrphanInbox(uids []uint32) error {
	_, _, err := c.RepairPurgeExternalResiduals("", nil, uids)
	return err
}
