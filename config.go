package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	MinChunkSizeBytes = 1 * 1024 * 1024  // 最小 1 MiB，防止极端小分片触发 OOM 切片分配
	MaxChunkSizeBytes = 50 * 1024 * 1024 // 最大 50 MiB（QQ 邮箱附件安全上限）
)

// AppInfo 存放软件版本与作者元数据
const (
	AppName      = "QQMailDrive"
	AppVersion   = "v1.1.0"
	AppAuthor    = "杀熊"
	AppBuildDate = "2026-12-26"
	DefaultPort  = 18080
	QMD_PREFIX   = "QMD_"
)

// AccountProfile 本地保存的多账号配置项（仅本地持久化，绝不漫游上传至云端）
type AccountProfile struct {
	Email         string `json:"email"`
	IMAPAuthCode  string `json:"imap_auth_code"`
	IMAPServer    string `json:"imap_server,omitempty"`
	SMTPServer    string `json:"smtp_server,omitempty"`
	UserNick      string `json:"user_nick,omitempty"`
	StorageFolder string `json:"storage_folder,omitempty"`
}

// Config 存储本地网盘配置 (精确到字节)
type Config struct {
	Email                    string            `json:"email"`
	IMAPAuthCode             string            `json:"imap_auth_code"`
	IMAPServer               string            `json:"imap_server"`
	SMTPServer               string            `json:"smtp_server,omitempty"`
	UserNick                 string            `json:"user_nick,omitempty"`                 // 发送分享时的昵称
	StorageFolder            string            `json:"storage_folder"`                      // 云端真实名称，带 QMD_ 前缀
	ChunkSizeBytes           int64             `json:"chunk_size_bytes"`                    // 单分片精确字节数（默认 52428799 约 50MB）
	ChunkSizeMB              int               `json:"chunk_size_mb,omitempty"`             // 兼容旧字段
	ChunkDownloadConcurrency int               `json:"chunk_download_concurrency"`          // HTTP 可用时是否启用 IMAP 协同下载 (0=关闭/默认纯HTTP, 1=启用1路IMAP协同)
	HTTPDownloadConcurrency  int               `json:"http_download_concurrency"`           // HTTP 网页端分片并发下载数 (0~8，默认6，设为0禁用)
	HTTPUploadConcurrency    int               `json:"http_upload_concurrency"`             // HTTP 网页端并发上传数 (默认1，设为0禁用)
	RequestDelayMS           int               `json:"request_delay_ms"`                    // 平滑延时，防风控（推荐250ms）
	FolderUploadMode         string            `json:"folder_upload_mode,omitempty"`        // 文件夹上传模式: ask(每次询问) / zip(打包ZIP) / normal(逐文件普通上传)
	ThumbSizePX              int               `json:"thumb_size_px"`                       // 缩略图基准
	ThumbLocalCache          *bool             `json:"thumb_local_cache,omitempty"`         // 是否启用本地缩略图数据库缓存 (默认开启)
	CleanExit                bool              `json:"clean_exit"`                          // 是否正常退出
	DownloadDir              string            `json:"download_dir"`                        // 本地下载保存目录 (当前设备生效值)
	DownloadDirs             map[string]string `json:"download_dirs,omitempty"`             // 各电脑独立下载目录映射 [ComputerID -> Dir]
	Accounts                 []AccountProfile  `json:"accounts,omitempty"`                  // 本地多账号池（仅本地保存，绝不漫游上传至云端）
}

// CloudConfigData 定义存放在云端「收到的文件」专属邮件 [QMD:CONFIG] 中的漫游配置结构体
type CloudConfigData struct {
	Version                  int               `json:"version"`
	UpdatedTime              int64             `json:"updated_time"`
	UserNick                 string            `json:"user_nick,omitempty"`
	StorageFolder            string            `json:"storage_folder,omitempty"`
	ChunkSizeBytes           int64             `json:"chunk_size_bytes,omitempty"`
	ChunkDownloadConcurrency int               `json:"chunk_download_concurrency"`
	HTTPDownloadConcurrency  int               `json:"http_download_concurrency"`
	HTTPUploadConcurrency    int               `json:"http_upload_concurrency"`
	RequestDelayMS           int               `json:"request_delay_ms"`
	FolderUploadMode         string            `json:"folder_upload_mode,omitempty"`
	ThumbSizePX              int               `json:"thumb_size_px,omitempty"`
	ThumbLocalCache          *bool             `json:"thumb_local_cache,omitempty"`
	SMTPServer               string            `json:"smtp_server,omitempty"`
	DownloadDirs             map[string]string `json:"download_dirs,omitempty"`

	// 区分 JSON 显式传入的 0 与老版本云端配置缺省导致的 Go 零值，避免旧云端配置意外关闭 HTTP 通道
	fromJSON                    bool
	hasChunkDownloadConcurrency bool
	hasHTTPDownloadConcurrency  bool
	hasHTTPUploadConcurrency    bool
	hasRequestDelayMS           bool
}

// UnmarshalJSON 解析云端漫游配置并记录并发/延时字段在 JSON 中的真实存在性，兼容历史版本配置
func (c *CloudConfigData) UnmarshalJSON(data []byte) error {
	type alias CloudConfigData
	var aux alias
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	var rawKeys map[string]json.RawMessage
	_ = json.Unmarshal(data, &rawKeys)

	*c = CloudConfigData(aux)
	c.fromJSON = true
	_, c.hasChunkDownloadConcurrency = rawKeys["chunk_download_concurrency"]
	_, c.hasHTTPDownloadConcurrency = rawKeys["http_download_concurrency"]
	_, c.hasHTTPUploadConcurrency = rawKeys["http_upload_concurrency"]
	_, c.hasRequestDelayMS = rawKeys["request_delay_ms"]
	return nil
}

var (
	computerIDOnce sync.Once
	cachedCompID   string
)

// GetComputerID 生成并缓存当前电脑的唯一稳定识别码 (主机名_网卡哈希)，避免 VPN/Docker 虚拟网卡变动导致下载路径解绑
func GetComputerID() string {
	computerIDOnce.Do(func() {
		hostname, _ := os.Hostname()
		hostname = strings.TrimSpace(hostname)
		if hostname == "" {
			hostname = "PC"
		}

		interfaces, err := net.Interfaces()
		var macs []string
		if err == nil {
			for _, iface := range interfaces {
				if iface.Flags&net.FlagLoopback != 0 {
					continue
				}
				mac := iface.HardwareAddr.String()
				if mac != "" {
					macs = append(macs, mac)
				}
			}
		}
		sort.Strings(macs)
		raw := hostname + "|" + strings.Join(macs, ",")
		h := sha256.Sum256([]byte(raw))
		shortHash := hex.EncodeToString(h[:4])
		cachedCompID = fmt.Sprintf("%s_%s", hostname, shortHash)
	})
	return cachedCompID
}

// GetConfigSnapshot 线程安全返回 GlobalConfig 的深拷贝副本（含 DownloadDirs 与 ThumbLocalCache），杜绝并发 map 读写崩溃
func GetConfigSnapshot() Config {
	configLock.RLock()
	defer configLock.RUnlock()
	cp := GlobalConfig
	if GlobalConfig.DownloadDirs != nil {
		cp.DownloadDirs = make(map[string]string, len(GlobalConfig.DownloadDirs))
		for k, v := range GlobalConfig.DownloadDirs {
			cp.DownloadDirs[k] = v
		}
	} else {
		cp.DownloadDirs = make(map[string]string)
	}
	if GlobalConfig.ThumbLocalCache != nil {
		b := *GlobalConfig.ThumbLocalCache
		cp.ThumbLocalCache = &b
	}
	if len(GlobalConfig.Accounts) > 0 {
		cp.Accounts = append([]AccountProfile(nil), GlobalConfig.Accounts...)
	}
	return cp
}

// NormalizeAccountEmail 规范化 QQ 邮箱地址（仅输入 QQ 号前缀时自动补齐 @qq.com）
func NormalizeAccountEmail(raw string) string {
	em := strings.TrimSpace(raw)
	if em == "" {
		return ""
	}
	if !strings.Contains(em, "@") {
		em += "@qq.com"
	}
	return em
}

func normalizeAccountProfile(acc AccountProfile) AccountProfile {
	acc.Email = NormalizeAccountEmail(acc.Email)
	acc.IMAPAuthCode = strings.TrimSpace(acc.IMAPAuthCode)
	acc.IMAPServer = strings.TrimSpace(acc.IMAPServer)
	if acc.IMAPServer == "" {
		acc.IMAPServer = "imap.qq.com:993"
	}
	acc.SMTPServer = strings.TrimSpace(acc.SMTPServer)
	if acc.SMTPServer == "" {
		acc.SMTPServer = "smtp.qq.com:465"
	}
	acc.UserNick = SanitizeUserNick(acc.UserNick)
	if strings.TrimSpace(acc.StorageFolder) != "" {
		acc.StorageFolder = ToCanonicalFolder(acc.StorageFolder)
	}
	return acc
}

// normalizeAndSyncAccounts 去重并规范化本地多账号列表，并将当前已配置账号同步入池
func normalizeAndSyncAccounts(cfg *Config) {
	if cfg == nil {
		return
	}
	var cleaned []AccountProfile
	idxByEmail := make(map[string]int, len(cfg.Accounts)+1)
	for _, raw := range cfg.Accounts {
		acc := normalizeAccountProfile(raw)
		if acc.Email == "" || acc.Email == "your_qq_number@qq.com" || acc.IMAPAuthCode == "" || acc.IMAPAuthCode == "your_imap_authorization_code" {
			continue
		}
		key := strings.ToLower(acc.Email)
		if idx, exists := idxByEmail[key]; exists {
			cleaned[idx] = acc
		} else {
			idxByEmail[key] = len(cleaned)
			cleaned = append(cleaned, acc)
		}
	}

	if cfg.IsConfigured() {
		active := normalizeAccountProfile(AccountProfile{
			Email:         cfg.Email,
			IMAPAuthCode:  cfg.IMAPAuthCode,
			IMAPServer:    cfg.IMAPServer,
			SMTPServer:    cfg.SMTPServer,
			UserNick:      cfg.UserNick,
			StorageFolder: cfg.StorageFolder,
		})
		key := strings.ToLower(active.Email)
		if idx, exists := idxByEmail[key]; exists {
			if active.UserNick == "" && cleaned[idx].UserNick != "" {
				active.UserNick = cleaned[idx].UserNick
			}
			cleaned[idx] = active
		} else {
			cleaned = append(cleaned, active)
		}
	}
	cfg.Accounts = cleaned
}

// GetSavedAccountByEmail 按邮箱查找已保存账号（不区分大小写）
func GetSavedAccountByEmail(email string) (AccountProfile, bool) {
	target := strings.ToLower(NormalizeAccountEmail(email))
	if target == "" {
		return AccountProfile{}, false
	}
	configLock.RLock()
	defer configLock.RUnlock()
	for _, acc := range GlobalConfig.Accounts {
		if strings.ToLower(strings.TrimSpace(acc.Email)) == target {
			return acc, true
		}
	}
	if GlobalConfig.IsConfigured() && strings.ToLower(strings.TrimSpace(GlobalConfig.Email)) == target {
		return normalizeAccountProfile(AccountProfile{
			Email:         GlobalConfig.Email,
			IMAPAuthCode:  GlobalConfig.IMAPAuthCode,
			IMAPServer:    GlobalConfig.IMAPServer,
			SMTPServer:    GlobalConfig.SMTPServer,
			UserNick:      GlobalConfig.UserNick,
			StorageFolder: GlobalConfig.StorageFolder,
		}), true
	}
	return AccountProfile{}, false
}

// UpsertAccountProfile 新增或更新本地多账号池中的账号记录（不直接切换活动账号）
func UpsertAccountProfile(profile AccountProfile) (AccountProfile, error) {
	acc := normalizeAccountProfile(profile)
	if acc.Email == "" {
		return AccountProfile{}, fmt.Errorf("邮箱账号不可为空")
	}

	configLock.Lock()
	defer configLock.Unlock()

	targetKey := strings.ToLower(acc.Email)
	foundIdx := -1
	for i, existing := range GlobalConfig.Accounts {
		if strings.ToLower(strings.TrimSpace(existing.Email)) == targetKey {
			foundIdx = i
			break
		}
	}

	if acc.IMAPAuthCode == "" {
		if foundIdx >= 0 {
			acc.IMAPAuthCode = GlobalConfig.Accounts[foundIdx].IMAPAuthCode
		} else if strings.ToLower(strings.TrimSpace(GlobalConfig.Email)) == targetKey {
			acc.IMAPAuthCode = GlobalConfig.IMAPAuthCode
		}
	}
	if acc.IMAPAuthCode == "" {
		return AccountProfile{}, fmt.Errorf("IMAP 授权码不可为空")
	}

	if foundIdx >= 0 {
		if acc.StorageFolder == "" {
			acc.StorageFolder = GlobalConfig.Accounts[foundIdx].StorageFolder
		}
		GlobalConfig.Accounts[foundIdx] = acc
	} else {
		GlobalConfig.Accounts = append(GlobalConfig.Accounts, acc)
	}

	// 若修改的是当前活动账号，同步更新活动配置的昵称与授权码
	if strings.ToLower(strings.TrimSpace(GlobalConfig.Email)) == targetKey {
		GlobalConfig.IMAPAuthCode = acc.IMAPAuthCode
		GlobalConfig.UserNick = acc.UserNick
		if acc.IMAPServer != "" {
			GlobalConfig.IMAPServer = acc.IMAPServer
		}
		if acc.SMTPServer != "" {
			GlobalConfig.SMTPServer = acc.SMTPServer
		}
	}

	normalizeAndSyncAccounts(&GlobalConfig)
	if err := SaveConfigInternal(); err != nil {
		return AccountProfile{}, err
	}
	return acc, nil
}

// RemoveAccountProfile 从本地多账号池中删除指定非活动账号
func RemoveAccountProfile(email string) (bool, error) {
	targetKey := strings.ToLower(NormalizeAccountEmail(email))
	if targetKey == "" {
		return false, fmt.Errorf("邮箱账号不可为空")
	}

	configLock.Lock()
	defer configLock.Unlock()

	if strings.ToLower(strings.TrimSpace(GlobalConfig.Email)) == targetKey {
		return false, fmt.Errorf("不能删除当前正在使用的账号，请先切换至其他账号")
	}

	removed := false
	next := make([]AccountProfile, 0, len(GlobalConfig.Accounts))
	for _, acc := range GlobalConfig.Accounts {
		if strings.ToLower(strings.TrimSpace(acc.Email)) == targetKey {
			removed = true
			continue
		}
		next = append(next, acc)
	}
	if !removed {
		return false, nil
	}
	GlobalConfig.Accounts = next
	if err := SaveConfigInternal(); err != nil {
		return false, err
	}
	return true, nil
}

// SyncActiveAccountProfileLocked 将当前活动账号的空间/昵称写回多账号池（需在持有 configLock 写锁时调用）
func SyncActiveAccountProfileLocked() {
	normalizeAndSyncAccounts(&GlobalConfig)
}

// NormalizeConfig 统一规范与边界钳制配置项
func NormalizeConfig(cfg *Config) {
	if cfg == nil {
		return
	}
	if cfg.ChunkSizeBytes <= 0 {
		if cfg.ChunkSizeMB > 0 {
			cfg.ChunkSizeBytes = int64(cfg.ChunkSizeMB) * 1024 * 1024
		} else {
			cfg.ChunkSizeBytes = 52428799
		}
	}
	if cfg.ChunkSizeBytes < MinChunkSizeBytes {
		cfg.ChunkSizeBytes = MinChunkSizeBytes
	} else if cfg.ChunkSizeBytes > MaxChunkSizeBytes {
		cfg.ChunkSizeBytes = MaxChunkSizeBytes
	}
	cfg.ChunkSizeMB = int(cfg.ChunkSizeBytes / (1024 * 1024))

	if cfg.RequestDelayMS < 0 {
		cfg.RequestDelayMS = 250
	} else if cfg.RequestDelayMS > 30000 {
		cfg.RequestDelayMS = 30000
	}
	if cfg.ChunkDownloadConcurrency < 0 {
		cfg.ChunkDownloadConcurrency = 0
	} else if cfg.ChunkDownloadConcurrency > 1 {
		cfg.ChunkDownloadConcurrency = 1
	}
	if cfg.HTTPDownloadConcurrency < 0 {
		cfg.HTTPDownloadConcurrency = 6
	} else if cfg.HTTPDownloadConcurrency > 8 {
		cfg.HTTPDownloadConcurrency = 8
	}
	if cfg.HTTPUploadConcurrency < 0 {
		cfg.HTTPUploadConcurrency = 5
	} else if cfg.HTTPUploadConcurrency > 8 {
		cfg.HTTPUploadConcurrency = 8
	}
	switch strings.ToLower(strings.TrimSpace(cfg.FolderUploadMode)) {
	case "zip", "normal", "ask":
		cfg.FolderUploadMode = strings.ToLower(strings.TrimSpace(cfg.FolderUploadMode))
	default:
		cfg.FolderUploadMode = "ask"
	}
	if cfg.IMAPServer == "" {
		cfg.IMAPServer = "imap.qq.com:993"
	}
	if cfg.SMTPServer == "" {
		cfg.SMTPServer = "smtp.qq.com:465"
	}
	cfg.UserNick = SanitizeUserNick(cfg.UserNick)

	cfg.StorageFolder = decodeModifiedUTF7(cfg.StorageFolder)
	if cfg.StorageFolder == "" || cfg.StorageFolder == "MailDrive" {
		cfg.StorageFolder = "QMD_MailDrive"
	} else if !strings.HasPrefix(cfg.StorageFolder, QMD_PREFIX) {
		cfg.StorageFolder = QMD_PREFIX + cfg.StorageFolder
	}
}

// ApplyCloudConfig 将从云端拉取到的配置安全合并至当前内存 GlobalConfig 与本地磁盘
func ApplyCloudConfig(cloudData *CloudConfigData) {
	if cloudData == nil {
		return
	}
	configLock.Lock()
	defer configLock.Unlock()

	// 1. 同步漫游核心配置项
	if cloudData.UserNick != "" {
		GlobalConfig.UserNick = SanitizeUserNick(cloudData.UserNick)
	}
	if cloudData.ChunkSizeBytes > 0 {
		GlobalConfig.ChunkSizeBytes = cloudData.ChunkSizeBytes
		GlobalConfig.ChunkSizeMB = int(cloudData.ChunkSizeBytes / (1024 * 1024))
	}
	if (!cloudData.fromJSON || cloudData.hasChunkDownloadConcurrency) && cloudData.ChunkDownloadConcurrency >= 0 {
		if cloudData.ChunkDownloadConcurrency > 1 {
			GlobalConfig.ChunkDownloadConcurrency = 1
		} else {
			GlobalConfig.ChunkDownloadConcurrency = cloudData.ChunkDownloadConcurrency
		}
	}
	if (!cloudData.fromJSON || cloudData.hasHTTPDownloadConcurrency) && cloudData.HTTPDownloadConcurrency >= 0 {
		if cloudData.HTTPDownloadConcurrency > 8 {
			GlobalConfig.HTTPDownloadConcurrency = 8
		} else {
			GlobalConfig.HTTPDownloadConcurrency = cloudData.HTTPDownloadConcurrency
		}
	}
	if (!cloudData.fromJSON || cloudData.hasHTTPUploadConcurrency) && cloudData.HTTPUploadConcurrency >= 0 {
		if cloudData.HTTPUploadConcurrency > 8 {
			GlobalConfig.HTTPUploadConcurrency = 8
		} else {
			GlobalConfig.HTTPUploadConcurrency = cloudData.HTTPUploadConcurrency
		}
	}
	if (!cloudData.fromJSON || cloudData.hasRequestDelayMS) && cloudData.RequestDelayMS >= 0 {
		GlobalConfig.RequestDelayMS = cloudData.RequestDelayMS
	}
	if cloudData.FolderUploadMode != "" {
		GlobalConfig.FolderUploadMode = cloudData.FolderUploadMode
	}
	if cloudData.ThumbSizePX > 0 {
		GlobalConfig.ThumbSizePX = cloudData.ThumbSizePX
	}
	if cloudData.ThumbLocalCache != nil {
		b := *cloudData.ThumbLocalCache
		GlobalConfig.ThumbLocalCache = &b
	}
	if cloudData.SMTPServer != "" {
		GlobalConfig.SMTPServer = cloudData.SMTPServer
	}
	if cloudData.StorageFolder != "" {
		canonical := ToCanonicalFolder(cloudData.StorageFolder)
		GlobalConfig.StorageFolder = canonical
	}
	NormalizeConfig(&GlobalConfig)

	// 2. 合并多电脑下载目录映射
	if GlobalConfig.DownloadDirs == nil {
		GlobalConfig.DownloadDirs = make(map[string]string)
	}
	for cid, dir := range cloudData.DownloadDirs {
		if dir != "" {
			GlobalConfig.DownloadDirs[cid] = dir
		}
	}

	// 3. 针对当前电脑匹配其专属下载目录
	currentCID := GetComputerID()
	if myDir, ok := GlobalConfig.DownloadDirs[currentCID]; ok && myDir != "" {
		GlobalConfig.DownloadDir = myDir
	}

	// 4. 同步活动账号档案并持久化到本地 config.json
	SyncActiveAccountProfileLocked()
	_ = SaveConfigInternal()
}

func (c *Config) IsThumbLocalCacheEnabled() bool {
	if c.ThumbLocalCache == nil {
		return true
	}
	return *c.ThumbLocalCache
}

var (
	GlobalConfig Config
	configLock   sync.RWMutex
	configPath   = "config.json"
)

// IsQMDFolder 严格判定文件夹名称是否属于 QMD 规范 (只有带 QMD_ 前缀的才算，其他一概不认)
func IsQMDFolder(rawName string) bool {
	clean := decodeModifiedUTF7(rawName)
	clean = strings.TrimPrefix(clean, "其他文件夹/")
	clean = strings.TrimPrefix(clean, "/")
	return strings.HasPrefix(clean, QMD_PREFIX)
}

// ToCanonicalFolder 将用户界面输入的无前缀文件夹名转换为云端带 QMD_ 前缀的标准名称
func ToCanonicalFolder(display string) string {
	display = strings.TrimSpace(display)
	if display == "" {
		display = "MailDrive"
	}
	clean := decodeModifiedUTF7(display)
	clean = strings.TrimPrefix(clean, "其他文件夹/")
	clean = strings.TrimPrefix(clean, "/")
	clean = strings.TrimPrefix(clean, QMD_PREFIX)
	return QMD_PREFIX + clean
}

// ToDisplayFolder 严格提取显示名：只有真带 QMD_ 前缀的才剥离显示；不带 QMD_ 的一律返回空(彻底过滤)
func ToDisplayFolder(canonical string) string {
	clean := decodeModifiedUTF7(canonical)
	clean = strings.TrimPrefix(clean, "其他文件夹/")
	clean = strings.TrimPrefix(clean, "/")
	if strings.HasPrefix(clean, QMD_PREFIX) {
		return strings.TrimPrefix(clean, QMD_PREFIX)
	}
	return clean
}

func (c *Config) DisplayFolder() string {
	return ToDisplayFolder(c.StorageFolder)
}

// SanitizeUserNick 清洗分享人昵称，去除首尾空格并替换路径非法字符，防止接收端目录拼接异常
func SanitizeUserNick(nick string) string {
	nick = strings.TrimSpace(nick)
	if nick == "" {
		return ""
	}
	replacer := strings.NewReplacer("/", "_", "\\", "_", ":", "_", "*", "_", "?", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	return strings.TrimSpace(replacer.Replace(nick))
}

// IsConfigured 校验是否已完成真实账号与授权码配置
func (c *Config) IsConfigured() bool {
	if c.Email == "" || c.Email == "your_qq_number@qq.com" {
		return false
	}
	if c.IMAPAuthCode == "" || c.IMAPAuthCode == "your_imap_authorization_code" {
		return false
	}
	return true
}

func DefaultConfig() Config {
	return Config{
		Email:                    "",
		IMAPAuthCode:             "",
		IMAPServer:               "imap.qq.com:993",
		SMTPServer:               "smtp.qq.com:465",
		UserNick:                 "",
		StorageFolder:            "QMD_MailDrive",
		ChunkSizeBytes:           52428799, // 52428799 字节（约 50.00 MB）
		ChunkDownloadConcurrency: 0,
		HTTPDownloadConcurrency:  6,
		HTTPUploadConcurrency:    5,
		RequestDelayMS:           250,
		FolderUploadMode:         "ask",
		ThumbSizePX:              384,
		ThumbLocalCache:          func() *bool { b := true; return &b }(),
		CleanExit:                true,
		DownloadDir:              "",
		DownloadDirs:             make(map[string]string),
	}
}

func LoadConfig() error {
	configLock.Lock()
	defer configLock.Unlock()

	data, err := os.ReadFile(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			GlobalConfig = DefaultConfig()
			return SaveConfigInternal()
		}
		return err
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		// 备份损坏的配置文件，避免静默覆写导致凭据彻底丢失
		backupPath := fmt.Sprintf("%s.bak.%d", configPath, time.Now().Unix())
		_ = os.WriteFile(backupPath, data, 0600)
		GlobalConfig = DefaultConfig()
		return SaveConfigInternal()
	}

	NormalizeConfig(&cfg)

	// 初始化与匹配当前设备下载目录映射
	if cfg.DownloadDirs == nil {
		cfg.DownloadDirs = make(map[string]string)
	}
	cid := GetComputerID()
	if savedDir, ok := cfg.DownloadDirs[cid]; ok && savedDir != "" {
		cfg.DownloadDir = savedDir
	} else if cfg.DownloadDir != "" {
		cfg.DownloadDirs[cid] = cfg.DownloadDir
	}

	normalizeAndSyncAccounts(&cfg)
	GlobalConfig = cfg
	return nil
}

func SaveConfig(cfg Config) error {
	configLock.Lock()
	defer configLock.Unlock()

	// 深拷贝 DownloadDirs，绝不与外部/旧配置共享同一个 map 引用
	mergedDirs := make(map[string]string)
	if GlobalConfig.DownloadDirs != nil {
		for k, v := range GlobalConfig.DownloadDirs {
			mergedDirs[k] = v
		}
	}
	if cfg.DownloadDirs != nil {
		for k, v := range cfg.DownloadDirs {
			if v != "" {
				mergedDirs[k] = v
			}
		}
	}
	cid := GetComputerID()
	if cfg.DownloadDir != "" {
		mergedDirs[cid] = cfg.DownloadDir
	}
	cfg.DownloadDirs = mergedDirs
	if cfg.ThumbLocalCache != nil {
		b := *cfg.ThumbLocalCache
		cfg.ThumbLocalCache = &b
	}

	// 保留本地多账号列表（若调用方未显式传入 Accounts，沿用现有多账号池，并确保旧活动账号在切号前仍被保留）
	existingAccounts := append([]AccountProfile(nil), GlobalConfig.Accounts...)
	if GlobalConfig.IsConfigured() {
		oldKey := strings.ToLower(strings.TrimSpace(GlobalConfig.Email))
		oldFound := false
		for i, acc := range existingAccounts {
			if strings.ToLower(strings.TrimSpace(acc.Email)) == oldKey {
				existingAccounts[i] = normalizeAccountProfile(AccountProfile{
					Email:         GlobalConfig.Email,
					IMAPAuthCode:  GlobalConfig.IMAPAuthCode,
					IMAPServer:    GlobalConfig.IMAPServer,
					SMTPServer:    GlobalConfig.SMTPServer,
					UserNick:      GlobalConfig.UserNick,
					StorageFolder: GlobalConfig.StorageFolder,
				})
				oldFound = true
				break
			}
		}
		if !oldFound {
			existingAccounts = append(existingAccounts, normalizeAccountProfile(AccountProfile{
				Email:         GlobalConfig.Email,
				IMAPAuthCode:  GlobalConfig.IMAPAuthCode,
				IMAPServer:    GlobalConfig.IMAPServer,
				SMTPServer:    GlobalConfig.SMTPServer,
				UserNick:      GlobalConfig.UserNick,
				StorageFolder: GlobalConfig.StorageFolder,
			}))
		}
	}
	if len(cfg.Accounts) == 0 {
		cfg.Accounts = existingAccounts
	}

	NormalizeConfig(&cfg)
	normalizeAndSyncAccounts(&cfg)

	GlobalConfig = cfg
	return SaveConfigInternal()
}

func SaveConfigInternal() error {
	data, err := json.MarshalIndent(GlobalConfig, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := configPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, configPath); err != nil {
		// Windows 上目标文件被瞬时占用时回退覆盖写
		_ = os.Remove(tmpPath)
		return os.WriteFile(configPath, data, 0600)
	}
	return nil
}

func SetCleanExitStatus(clean bool) {
	configLock.Lock()
	defer configLock.Unlock()
	GlobalConfig.CleanExit = clean
	_ = SaveConfigInternal()
}
