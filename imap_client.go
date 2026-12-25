package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"
)

const (
	imapControlTimeout  = 30 * time.Second
	imapTransferTimeout = 90 * time.Second
	imapLogoutTimeout   = 2 * time.Second
)

// IMAPClient 专用于 QQMailDrive 的轻量高效 IMAP 客户端（自带断线自愈重连机制与精确可取消进度流）
type IMAPClient struct {
	conn               *tls.Conn
	activeConn         atomic.Pointer[tls.Conn]
	reader             *textproto.Reader
	writer             *bufio.Writer
	mu                 sync.Mutex
	interrupted        atomic.Bool
	dialCancel         context.CancelFunc
	dialMu             sync.Mutex
	tagCounter         uint64
	server             string
	email              string
	authCode           string
	folder             string
	selectedFolder      string // 方案 C：记录当前长连接在云端已处于 Selected 状态的文件夹，免除重复 SELECT 往返
	selectedExists      int    // 最近一次 SELECT 返回的 * N EXISTS 计数
	selectedExistsKnown bool   // 最近一次 SELECT 是否明确收到了 * N EXISTS 响应
	cachedDraftsFolder  string // 客户端本地草稿箱名缓存（无账号信息时使用）
	connected           bool
	lastActive         time.Time
	LastTTFB           time.Duration
	LastTransferDur    time.Duration
	LastThroughputMbps float64
	Logger             func(level LogLevel, module, msg string)
}

var ErrInterrupted = fmt.Errorf("底层连接已被调度器中断让位")

func (c *IMAPClient) setDeadline(d time.Duration) {
	if c != nil && c.conn != nil {
		_ = c.conn.SetDeadline(time.Now().Add(d))
	}
}

func (c *IMAPClient) resetConnLocked() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	c.reader = nil
	c.writer = nil
	c.activeConn.Store(nil)
	c.connected = false
	c.selectedFolder = ""
	c.selectedExists = 0
	c.selectedExistsKnown = false
}

// sleepInterruptible 支持被 Interrupt() 瞬间打断的退避等待，返回 false 表示已被中断
func (c *IMAPClient) sleepInterruptible(d time.Duration) bool {
	if d <= 0 {
		return !c.interrupted.Load()
	}
	deadline := time.Now().Add(d)
	for {
		if c.interrupted.Load() {
			return false
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return true
		}
		if rem > 50*time.Millisecond {
			rem = 50 * time.Millisecond
		}
		time.Sleep(rem)
	}
}

// readAppendContinuation 读取 APPEND 字面量续传响应 "+"，按 RFC 3501 跳过服务器并发推送的 "* ..." 非标记行
func (c *IMAPClient) readAppendContinuation(tag string) (string, error) {
	for {
		c.setDeadline(imapControlTimeout)
		line, err := c.reader.ReadLine()
		if err != nil {
			return "", err
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "* ") {
			if n, ok := parseIMAPExistsLine(trimmed); ok {
				c.selectedExists = n
				c.selectedExistsKnown = true
			}
			continue
		}
		return line, nil
	}
}

// NewIsolatedClient 复制当前连接凭证，创建一个独立短生命周期 IMAPClient，避免后台/跨空间任务切换共享主连接目录
func (c *IMAPClient) NewIsolatedClient() *IMAPClient {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	srv, em, code, logger := c.server, c.email, c.authCode, c.Logger
	c.mu.Unlock()
	iso := NewIMAPClient(srv, em, code)
	iso.Logger = logger
	return iso
}

// IsConnected 线程安全检查当前连接状态
func (c *IMAPClient) IsConnected() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connected && c.conn != nil
}

// GetCredentials 线程安全读取凭证快照
func (c *IMAPClient) GetCredentials() (server, email, authCode string) {
	if c == nil {
		return "", "", ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.server, c.email, c.authCode
}

// UpdateCredentials 线程安全更新服务器与凭证
func (c *IMAPClient) UpdateCredentials(server, email, authCode string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.server = server
	c.email = email
	c.authCode = authCode
	c.cachedDraftsFolder = ""
}

// LastActive 线程安全读取最近活跃时间
func (c *IMAPClient) LastActive() time.Time {
	if c == nil {
		return time.Time{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastActive
}

func imapQuoteString(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	return "\"" + s + "\""
}

// Interrupt 强制从外部瞬间打断当前长连接的阻塞（真正无锁穿透，绝不反锁 c.mu 阻塞调度器）
func (c *IMAPClient) Interrupt() {
	if c == nil {
		return
	}
	c.interrupted.Store(true)
	c.dialMu.Lock()
	if c.dialCancel != nil {
		c.dialCancel()
		c.dialCancel = nil
	}
	c.dialMu.Unlock()

	if conn := c.activeConn.Swap(nil); conn != nil {
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
	}
}

// ResetInterrupt 重置中断状态，供长连接复用
func (c *IMAPClient) ResetInterrupt() {
	if c != nil {
		c.interrupted.Store(false)
	}
}

// IsInterrupted 检查当前长连接是否已被标记中断
func (c *IMAPClient) IsInterrupted() bool {
	if c == nil {
		return false
	}
	return c.interrupted.Load()
}

type MailHeaderSummary struct {
	SeqNum     uint32
	UID        uint32
	Subject    string
	Date       string
	XDriveMeta string
}

func NewIMAPClient(server, email, authCode string) *IMAPClient {
	return &IMAPClient{
		server:   server,
		email:    email,
		authCode: authCode,
	}
}

func (c *IMAPClient) log(level LogLevel, msg string) {
	if c.Logger != nil {
		c.Logger(level, "IMAP", msg)
	}
}

func (c *IMAPClient) nextTag() string {
	val := atomic.AddUint64(&c.tagCounter, 1)
	return fmt.Sprintf("QD%06d", val)
}

func (c *IMAPClient) Connect() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.interrupted.Store(false)
	return c.connectInternal()
}

func (c *IMAPClient) connectInternal() error {
	if c.interrupted.Load() {
		return ErrInterrupted
	}
	c.resetConnLocked()
	if c.server == "" || c.email == "" || c.authCode == "" {
		return fmt.Errorf("邮箱配置未就绪")
	}

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	c.dialMu.Lock()
	if c.interrupted.Load() {
		c.dialMu.Unlock()
		dialCancel()
		return ErrInterrupted
	}
	c.dialCancel = dialCancel
	c.dialMu.Unlock()
	defer func() {
		c.dialMu.Lock()
		c.dialCancel = nil
		c.dialMu.Unlock()
		dialCancel()
	}()

	c.log(LogLevelDebug, fmt.Sprintf("连接 IMAP: %s", c.server))

	tlsConfig := &tls.Config{
		ServerName: strings.Split(c.server, ":")[0],
	}

	tlsDialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config:    tlsConfig,
	}

	connNet, err := tlsDialer.DialContext(dialCtx, "tcp", c.server)
	if err != nil {
		c.connected = false
		if c.interrupted.Load() || errors.Is(err, context.Canceled) {
			return ErrInterrupted
		}
		c.log(LogLevelError, fmt.Sprintf("连接 IMAP 服务器失败: %v", err))
		return fmt.Errorf("连接 IMAP 服务器失败: %w", err)
	}

	if c.interrupted.Load() {
		_ = connNet.Close()
		c.connected = false
		return ErrInterrupted
	}

	conn, ok := connNet.(*tls.Conn)
	if !ok {
		connNet.Close()
		return fmt.Errorf("无效的 TLS 连接类型")
	}

	c.conn = conn
	c.activeConn.Store(conn)
	c.writer = bufio.NewWriterSize(conn, 512*1024)
	c.reader = textproto.NewReader(bufio.NewReaderSize(conn, 512*1024))
	c.setDeadline(imapControlTimeout)

	if _, err := c.reader.ReadLine(); err != nil {
		c.resetConnLocked()
		c.log(LogLevelError, fmt.Sprintf("读取 IMAP 问候语失败: %v", err))
		return fmt.Errorf("读取 IMAP 问候语失败: %w", err)
	}

	tag := c.nextTag()
	cmd := fmt.Sprintf("%s LOGIN %s %s\r\n", tag, imapQuoteString(c.email), imapQuoteString(c.authCode))
	if _, err := c.writer.WriteString(cmd); err != nil {
		c.resetConnLocked()
		return err
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return err
	}

	for {
		c.setDeadline(imapControlTimeout)
		line, err := c.reader.ReadLine()
		if err != nil {
			c.resetConnLocked()
			c.log(LogLevelError, fmt.Sprintf("登录响应读取失败: %v", err))
			return fmt.Errorf("登录响应读取失败: %w", err)
		}
		if strings.HasPrefix(line, tag+" OK") {
			c.connected = true
			c.lastActive = time.Now()
			c.log(LogLevelInfo, fmt.Sprintf("IMAP 已连接 (%s)", c.email))
			break
		} else if strings.HasPrefix(line, tag+" NO") || strings.HasPrefix(line, tag+" BAD") {
			c.resetConnLocked()
			c.log(LogLevelError, fmt.Sprintf("QQ 邮箱 IMAP 授权码登录失败: %s", line))
			return fmt.Errorf("QQ 邮箱 IMAP 授权码登录失败: %s", line)
		}
	}

	return nil
}

// ListMailboxes 通过 IMAP LIST 指令列出邮箱中所有文件夹名称
func (c *IMAPClient) ListMailboxes() ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil || !c.connected || c.writer == nil || c.reader == nil {
		if err := c.connectInternal(); err != nil {
			return nil, err
		}
	}

	c.setDeadline(imapControlTimeout)
	tag := c.nextTag()
	cmd := fmt.Sprintf("%s LIST \"\" \"*\"\r\n", tag)
	if _, err := c.writer.WriteString(cmd); err != nil {
		c.resetConnLocked()
		return nil, err
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return nil, err
	}

	var folders []string
	for {
		c.setDeadline(imapControlTimeout)
		line, err := c.reader.ReadLine()
		if err != nil {
			c.resetConnLocked()
			return folders, err
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, tag+" OK") {
			break
		}
		if strings.HasPrefix(trimmed, tag+" NO") || strings.HasPrefix(trimmed, tag+" BAD") {
			return nil, fmt.Errorf("IMAP LIST 失败: %s", trimmed)
		}

		if strings.HasPrefix(trimmed, "* LIST") {
			fName := ""
			if strings.HasSuffix(trimmed, "\"") {
				lastQuote := len(trimmed) - 1
				prevQuote := strings.LastIndex(trimmed[:lastQuote], "\"")
				if prevQuote != -1 {
					fName = trimmed[prevQuote+1 : lastQuote]
				}
			}
			if fName == "" {
				parts := strings.Fields(trimmed)
				if len(parts) > 0 {
					fName = strings.Trim(parts[len(parts)-1], "\"")
				}
			}
			if fName != "" && fName != "/" {
				folders = append(folders, fName)
			}
		}
	}
	return folders, nil
}

// SelectFolderOnly 纯只读选定目标隔离空间目录，仅发送 SELECT，若不存在直接返回错误，绝不自动调用 CREATE（杜绝幽灵文件夹暗中新建）
func (c *IMAPClient) SelectFolderOnly(folder string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.selectFolderOnlyInternal(folder)
}

// ForceSelectFolder 强制重新发送 SELECT 刷新邮箱最新快照（绕过 selectedFolder 缓存，用于轮询新到达邮件如 HTTP 协同分片或分享邮件）
func (c *IMAPClient) ForceSelectFolder(folder string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.selectedFolder = ""
	return c.selectFolderOnlyInternal(folder)
}

func (c *IMAPClient) selectFolderOnlyInternal(folder string) error {
	cleanFolder := decodeModifiedUTF7(folder)

	// 方案 C：连接复用免 SELECT 优化（不持全局锁阻塞无关连接）
	if c.conn != nil && c.connected && c.selectedFolder == cleanFolder {
		c.folder = cleanFolder
		return nil
	}

	if c.conn == nil || !c.connected || c.writer == nil || c.reader == nil {
		if err := c.connectInternal(); err != nil {
			return err
		}
	}

	c.folder = cleanFolder
	c.selectedExistsKnown = false
	encodedFolder := encodeModifiedUTF7(cleanFolder)
	c.setDeadline(imapControlTimeout)
	tag := c.nextTag()
	cmd := fmt.Sprintf("%s SELECT %s\r\n", tag, imapQuoteString(encodedFolder))
	if _, err := c.writer.WriteString(cmd); err != nil {
		c.resetConnLocked()
		return err
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return err
	}

	existsCount := -1
	for {
		c.setDeadline(imapControlTimeout)
		line, err := c.reader.ReadLine()
		if err != nil {
			c.resetConnLocked()
			return err
		}
		if n, ok := parseIMAPExistsLine(line); ok {
			existsCount = n
		}
		if strings.HasPrefix(line, tag+" OK") {
			c.selectedFolder = cleanFolder
			if existsCount >= 0 {
				c.selectedExists = existsCount
				c.selectedExistsKnown = true
			}
			return nil
		} else if strings.HasPrefix(line, tag+" NO") {
			c.selectedFolder = ""
			return fmt.Errorf("隔离存储空间 [%s] 不存在: %s", cleanFolder, line)
		} else if strings.HasPrefix(line, tag+" BAD") {
			c.selectedFolder = ""
			return fmt.Errorf("选择隔离空间指令语法错误: %s", line)
		}
	}
}

func parseIMAPExistsLine(line string) (int, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "* ") || !strings.HasSuffix(strings.ToUpper(trimmed), " EXISTS") {
		return 0, false
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 3 && strings.EqualFold(fields[2], "EXISTS") {
		if n, err := strconv.Atoi(fields[1]); err == nil && n >= 0 {
			return n, true
		}
	}
	return 0, false
}

func (c *IMAPClient) SelectFolder(folder string) error {
	return c.SelectFolderOnly(folder)
}

// encodeModifiedUTF7 按照 RFC 3501 将 UTF-8 字符串编码为 IMAP Modified UTF-7（如 "资料备份" -> "&jURlmVkHTv0-"）
// decodeModifiedUTF7 解码 RFC 3501 规定的 IMAP Modified UTF-7 邮箱名（如 &UXZO1mWHTvZZOQ- 解码为 "其他文件夹"）
// getIMAPBackoff 阶梯退避规则：100ms, 200ms, 500ms, 1000ms, 后续每次 5000ms
func getIMAPBackoff(attempt int) time.Duration {
	switch attempt {
	case 1:
		return 100 * time.Millisecond
	case 2:
		return 200 * time.Millisecond
	case 3:
		return 500 * time.Millisecond
	case 4:
		return 1000 * time.Millisecond
	default:
		return 5000 * time.Millisecond
	}
}

func decodeModifiedUTF7(s string) string {
	if !strings.Contains(s, "&") {
		return s
	}
	var buf strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '&' {
			end := strings.IndexByte(s[i+1:], '-')
			if end == -1 {
				buf.WriteString(s[i:])
				break
			}
			end += i + 1
			if end == i+1 {
				buf.WriteByte('&')
				i = end + 1
				continue
			}
			part := s[i+1 : end]
			b64 := strings.ReplaceAll(part, ",", "/")
			pad := len(b64) % 4
			if pad != 0 {
				b64 += strings.Repeat("=", 4-pad)
			}
			raw, err := base64.StdEncoding.DecodeString(b64)
			if err != nil || len(raw)%2 != 0 {
				buf.WriteString(s[i : end+1])
			} else {
				u16 := make([]uint16, len(raw)/2)
				for j := 0; j < len(u16); j++ {
					u16[j] = uint16(raw[j*2])<<8 | uint16(raw[j*2+1])
				}
				buf.WriteString(string(utf16.Decode(u16)))
			}
			i = end + 1
		} else {
			buf.WriteByte(s[i])
			i++
		}
	}
	return buf.String()
}

func encodeModifiedUTF7(s string) string {
	var buf strings.Builder
	var nonAscii []rune

	flushNonAscii := func() {
		if len(nonAscii) == 0 {
			return
		}
		u16 := utf16.Encode(nonAscii)
		raw := make([]byte, len(u16)*2)
		for i, v := range u16 {
			raw[i*2] = byte(v >> 8)
			raw[i*2+1] = byte(v & 0xFF)
		}
		b64 := base64.StdEncoding.EncodeToString(raw)
		b64 = strings.ReplaceAll(b64, "/", ",")
		b64 = strings.TrimRight(b64, "=")
		buf.WriteByte('&')
		buf.WriteString(b64)
		buf.WriteByte('-')
		nonAscii = nil
	}

	for _, r := range s {
		if r >= 0x20 && r <= 0x7E {
			flushNonAscii()
			if r == '&' {
				buf.WriteString("&-")
			} else {
				buf.WriteRune(r)
			}
		} else {
			nonAscii = append(nonAscii, r)
		}
	}
	flushNonAscii()
	return buf.String()
}

func (c *IMAPClient) EnsureAndSelectFolder(folder string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ensureAndSelectFolderInternal(folder)
}

var globalSelectFolderMu sync.Mutex

func (c *IMAPClient) ensureAndSelectFolderInternal(folder string) error {
	cleanFolder := decodeModifiedUTF7(folder)

	// 方案 C：连接复用免 SELECT 优化（不持全局锁做网络 I/O，CREATE 幂等处理已存在目录）
	if c.conn != nil && c.connected && c.selectedFolder == cleanFolder {
		c.folder = cleanFolder
		return nil
	}

	// 1. 若当前长连接不存在或未标记 connected，必须先重新建连！
	if c.conn == nil || !c.connected || c.writer == nil || c.reader == nil {
		if err := c.connectInternal(); err != nil {
			return err
		}
	}

	c.folder = cleanFolder
	c.selectedExistsKnown = false
	encodedFolder := encodeModifiedUTF7(cleanFolder)
	quotedFolder := imapQuoteString(encodedFolder)
	sendSelect := func() (string, error) {
		c.setDeadline(imapControlTimeout)
		t := c.nextTag()
		if _, err := c.writer.WriteString(fmt.Sprintf("%s SELECT %s\r\n", t, quotedFolder)); err != nil {
			c.resetConnLocked()
			return "", err
		}
		if err := c.writer.Flush(); err != nil {
			c.resetConnLocked()
			return "", err
		}
		return t, nil
	}

	tag, sErr := sendSelect()
	if sErr != nil {
		if rErr := c.connectInternal(); rErr != nil {
			return sErr
		}
		var sErr2 error
		tag, sErr2 = sendSelect()
		if sErr2 != nil {
			return sErr2
		}
	}

	folderExists := false
	readErr := false
	existsCount := -1
	for {
		c.setDeadline(imapControlTimeout)
		line, err := c.reader.ReadLine()
		if err != nil {
			c.resetConnLocked()
			readErr = true
			break
		}
		if n, ok := parseIMAPExistsLine(line); ok {
			existsCount = n
		}
		if strings.HasPrefix(line, tag+" OK") {
			folderExists = true
			c.selectedFolder = cleanFolder
			if existsCount >= 0 {
				c.selectedExists = existsCount
				c.selectedExistsKnown = true
			}
			break
		} else if strings.HasPrefix(line, tag+" NO") {
			folderExists = false
			c.selectedFolder = ""
			break
		} else if strings.HasPrefix(line, tag+" BAD") {
			c.selectedFolder = ""
			return fmt.Errorf("SELECT 指令语法或状态错误: %s", line)
		}
	}

	if readErr {
		// 发生网络连接断开时，自动重连并重试一次 SELECT 指令
		if rErr := c.connectInternal(); rErr != nil {
			return fmt.Errorf("读取 SELECT 响应失败且自动重连失败: %w", rErr)
		}
		var sErr2 error
		tag, sErr2 = sendSelect()
		if sErr2 != nil {
			return fmt.Errorf("重试 SELECT 写入失败: %w", sErr2)
		}
		existsCount = -1
		for {
			c.setDeadline(imapControlTimeout)
			line, rErr2 := c.reader.ReadLine()
			if rErr2 != nil {
				c.resetConnLocked()
				return fmt.Errorf("重试读取 SELECT 响应失败: %w", rErr2)
			}
			if n, ok := parseIMAPExistsLine(line); ok {
				existsCount = n
			}
			if strings.HasPrefix(line, tag+" OK") {
				folderExists = true
				c.selectedFolder = cleanFolder
				if existsCount >= 0 {
					c.selectedExists = existsCount
					c.selectedExistsKnown = true
				}
				break
			} else if strings.HasPrefix(line, tag+" NO") {
				folderExists = false
				c.selectedFolder = ""
				break
			} else if strings.HasPrefix(line, tag+" BAD") {
				c.selectedFolder = ""
				return fmt.Errorf("重试 SELECT 指令语法或状态错误: %s", line)
			}
		}
	}

	if !folderExists {
		c.setDeadline(imapControlTimeout)
		createTag := c.nextTag()
		createCmd := fmt.Sprintf("%s CREATE %s\r\n", createTag, quotedFolder)
		if _, err := c.writer.WriteString(createCmd); err != nil {
			c.resetConnLocked()
			return err
		}
		if err := c.writer.Flush(); err != nil {
			c.resetConnLocked()
			return err
		}
		createSuccess := false
		for {
			c.setDeadline(imapControlTimeout)
			line, err := c.reader.ReadLine()
			if err != nil {
				c.resetConnLocked()
				return err
			}
			if strings.HasPrefix(line, createTag+" OK") {
				createSuccess = true
				break
			} else if strings.HasPrefix(line, createTag+" NO") {
				lower := strings.ToLower(line)
				if strings.Contains(lower, "already exists") || strings.Contains(lower, "alreadyexists") || strings.Contains(lower, "已存在") {
					createSuccess = true
					break
				}
				c.selectedFolder = ""
				return fmt.Errorf("创建存储文件夹失败: %s", line)
			} else if strings.HasPrefix(line, createTag+" BAD") {
				c.selectedFolder = ""
				return fmt.Errorf("创建存储文件夹语法错误: %s", line)
			}
		}

		if createSuccess {
			selTag, sErr3 := sendSelect()
			if sErr3 != nil {
				return sErr3
			}
			existsCount = -1
			for {
				c.setDeadline(imapControlTimeout)
				line, err := c.reader.ReadLine()
				if err != nil {
					c.resetConnLocked()
					return err
				}
				if n, ok := parseIMAPExistsLine(line); ok {
					existsCount = n
				}
				if strings.HasPrefix(line, selTag+" OK") {
					c.selectedFolder = cleanFolder
					if existsCount >= 0 {
						c.selectedExists = existsCount
						c.selectedExistsKnown = true
					}
					break
				} else if strings.HasPrefix(line, selTag+" NO") || strings.HasPrefix(line, selTag+" BAD") {
					c.selectedFolder = ""
					return fmt.Errorf("创建后选区失败: %s", line)
				}
			}
		}
	}
	return nil
}

func (c *IMAPClient) AppendDirectMessage(folder, subject, metaBase64 string, mimeData []byte) error {
	return c.AppendDirectMessageWithProgress(folder, subject, metaBase64, mimeData, nil)
}

func (c *IMAPClient) AppendDirectMessageWithProgress(folder, subject, metaBase64 string, mimeData []byte, progressCb func(int) bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	targetFolder := decodeModifiedUTF7(folder)
	if targetFolder == "" {
		configLock.RLock()
		targetFolder = GlobalConfig.StorageFolder
		configLock.RUnlock()
	}

	for attempt := 1; attempt <= 16; attempt++ {
		if c.interrupted.Load() {
			return ErrInterrupted
		}
		if c.conn == nil || !c.connected || c.writer == nil || c.reader == nil {
			if err := c.connectInternal(); err != nil {
				if errors.Is(err, ErrInterrupted) {
					return err
				}
				if attempt < 16 {
					if !c.sleepInterruptible(getIMAPBackoff(attempt)) {
						return ErrInterrupted
					}
					continue
				}
				return err
			}
		}
		if err := c.ensureAndSelectFolderInternal(targetFolder); err != nil {
			if errors.Is(err, ErrInterrupted) || c.interrupted.Load() {
				return ErrInterrupted
			}
			c.log(LogLevelWarn, fmt.Sprintf("选择目录 [%s] 失败(%v)，重连中", targetFolder, err))
			if attempt < 16 {
				if !c.sleepInterruptible(getIMAPBackoff(attempt)) {
					return ErrInterrupted
				}
				_ = c.connectInternal()
				continue
			}
			return err
		}

		c.setDeadline(imapControlTimeout)
		tag := c.nextTag()
		cmd := fmt.Sprintf("%s APPEND %s (\\Seen) {%d}\r\n", tag, imapQuoteString(encodeModifiedUTF7(targetFolder)), len(mimeData))
		if _, err := c.writer.WriteString(cmd); err != nil {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}
		if err := c.writer.Flush(); err != nil {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}

		line, err := c.readAppendContinuation(tag)
		if err != nil {
			c.resetConnLocked()
			if c.interrupted.Load() {
				return ErrInterrupted
			}
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}
		if strings.HasPrefix(line, tag+" NO") || strings.HasPrefix(line, tag+" BAD") {
			if strings.Contains(line, "OVERQUOTA") {
				c.log(LogLevelError, fmt.Sprintf("邮箱容量已满 (OVERQUOTA): %s", line))
			}
			return fmt.Errorf("IMAP APPEND 拒绝: %s", line)
		}
		if !strings.HasPrefix(line, "+") {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}

		const bufSize = 512 * 1024
		totalLen := len(mimeData)
		written := 0
		cancelled := false

		for written < totalLen {
			if c.interrupted.Load() {
				cancelled = true
				break
			}
			c.setDeadline(imapTransferTimeout)
			toWrite := bufSize
			if totalLen-written < toWrite {
				toWrite = totalLen - written
			}
			n, wErr := c.writer.Write(mimeData[written : written+toWrite])
			if wErr != nil {
				break
			}
			written += n
			if progressCb != nil {
				if !progressCb(n) {
					cancelled = true
					break
				}
			}
		}

		if cancelled || c.interrupted.Load() {
			c.resetConnLocked()
			c.log(LogLevelInfo, "上传已取消，已断开连接")
			if c.interrupted.Load() {
				return ErrInterrupted
			}
			return fmt.Errorf("上传任务已被用户取消")
		}

		if written < totalLen {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}

		c.setDeadline(imapTransferTimeout)
		if _, err := c.writer.WriteString("\r\n"); err != nil {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}
		if err := c.writer.Flush(); err != nil {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}

		appendSuccess := false
		for {
			c.setDeadline(imapTransferTimeout)
			resp, rErr := c.reader.ReadLine()
			if rErr != nil {
				c.resetConnLocked()
				break
			}
			if strings.HasPrefix(resp, tag+" OK") {
				appendSuccess = true
				c.selectedFolder = "" // 强制下次读取时重新 SELECT 刷新最新邮件快照
				c.lastActive = time.Now()
				break
			} else if strings.HasPrefix(resp, tag+" NO") || strings.HasPrefix(resp, tag+" BAD") {
				if strings.Contains(resp, "OVERQUOTA") {
					c.log(LogLevelError, fmt.Sprintf("邮箱容量已满 (OVERQUOTA)，请前往 mail.qq.com 清理或扩容: %s", resp))
				} else {
					c.log(LogLevelError, fmt.Sprintf("IMAP APPEND 拒绝: %s", resp))
				}
				return fmt.Errorf("IMAP APPEND 拒绝: %s", resp)
			}
		}

		if appendSuccess {
			return nil
		}

		if c.interrupted.Load() {
			return ErrInterrupted
		}
		if attempt < 16 {
			backoff := getIMAPBackoff(attempt)
			c.log(LogLevelWarn, fmt.Sprintf("写入分片超时/断开，%v 后重试 (%d/16)", backoff, attempt))
			if !c.sleepInterruptible(backoff) {
				return ErrInterrupted
			}
			_ = c.connectInternal()
		}
	}

	return fmt.Errorf("追加邮件到 QQ 邮箱失败，已重试 16 次")
}

// AppendStreamMessageWithProgress 优化方案 2：零中间内存缓冲区，直接将加密分片数据 Base64 编码流式写入 TLS 套接字
func (c *IMAPClient) AppendStreamMessageWithProgress(folder, subject, metaBase64, seqFileName string, fileData, thumbBody []byte, progressCb func(int) bool) error {
	if c.interrupted.Load() {
		return ErrInterrupted
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	// 1. 构造标准 MIME 前置标头与结尾边界
	boundary := fmt.Sprintf("----_QQMailDrive_%d", time.Now().UnixNano())
	var hdrBuf bytes.Buffer
	hdrBuf.WriteString("From: " + c.email + "\r\n")
	hdrBuf.WriteString("To: " + c.email + "\r\n")
	hdrBuf.WriteString("Subject: " + subject + "\r\n")
	hdrBuf.WriteString("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n")
	hdrBuf.WriteString("X-Drive-Meta: " + metaBase64 + "\r\n")
	hdrBuf.WriteString("MIME-Version: 1.0\r\n")
	hdrBuf.WriteString("Content-Type: multipart/mixed; boundary=\"" + boundary + "\"\r\n\r\n")

	// Part 1: 若包含缩略图，将其作为邮件正文写入 (轻量加密数据 ~10KB)
	if len(thumbBody) > 0 {
		hdrBuf.WriteString("--" + boundary + "\r\n")
		hdrBuf.WriteString("Content-Type: text/plain; charset=\"utf-8\"\r\n")
		hdrBuf.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		hdrBuf.WriteString(base64.StdEncoding.EncodeToString(thumbBody) + "\r\n")
	}

	// Part 2: 正常数据切片作为普通附件 (50MB)
	hdrBuf.WriteString("--" + boundary + "\r\n")
	hdrBuf.WriteString("Content-Type: application/octet-stream; name=\"" + seqFileName + "\"\r\n")
	hdrBuf.WriteString("Content-Disposition: attachment; filename=\"" + seqFileName + "\"\r\n")
	hdrBuf.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	headerBytes := hdrBuf.Bytes()

	footerBytes := []byte("\r\n--" + boundary + "--\r\n")

	// 2. 毫厘不差精准预计算整个邮件 Literal 字节总数 (IMAP 铁律)
	b64Len := base64.StdEncoding.EncodedLen(len(fileData))
	totalMIMELen := int64(len(headerBytes)) + int64(b64Len) + int64(len(footerBytes))

	for attempt := 1; attempt <= 16; attempt++ {
		if c.interrupted.Load() {
			return ErrInterrupted
		}
		if c.conn == nil || !c.connected || c.writer == nil || c.reader == nil {
			if err := c.connectInternal(); err != nil {
				if errors.Is(err, ErrInterrupted) {
					return err
				}
				if attempt < 16 {
					time.Sleep(getIMAPBackoff(attempt))
					continue
				}
				return err
			}
			if c.folder != "" {
				_ = c.ensureAndSelectFolderInternal(c.folder)
			}
		}

		targetFolder := decodeModifiedUTF7(folder)
		if targetFolder == "" {
			configLock.RLock()
			targetFolder = GlobalConfig.StorageFolder
			configLock.RUnlock()
		}
		if err := c.ensureAndSelectFolderInternal(targetFolder); err != nil {
			if errors.Is(err, ErrInterrupted) || c.interrupted.Load() {
				return ErrInterrupted
			}
			c.log(LogLevelWarn, fmt.Sprintf("选择目录 [%s] 失败(%v)，重连中", targetFolder, err))
			if attempt < 16 {
				if !c.sleepInterruptible(getIMAPBackoff(attempt)) {
					return ErrInterrupted
				}
				_ = c.connectInternal()
				continue
			}
			return err
		}

		c.setDeadline(imapControlTimeout)
		tag := c.nextTag()
		cmd := fmt.Sprintf("%s APPEND %s (\\Seen) {%d}\r\n", tag, imapQuoteString(encodeModifiedUTF7(targetFolder)), totalMIMELen)
		if _, err := c.writer.WriteString(cmd); err != nil {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}
		if err := c.writer.Flush(); err != nil {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}

		line, err := c.readAppendContinuation(tag)
		if err != nil {
			c.resetConnLocked()
			if c.interrupted.Load() {
				return ErrInterrupted
			}
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}
		if strings.HasPrefix(line, tag+" NO") || strings.HasPrefix(line, tag+" BAD") {
			if strings.Contains(line, "OVERQUOTA") {
				c.log(LogLevelError, fmt.Sprintf("邮箱容量已满 (OVERQUOTA): %s", line))
			}
			return fmt.Errorf("IMAP APPEND 拒绝: %s", line)
		}
		if !strings.HasPrefix(line, "+") {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}

		// 3. 步骤 A：发送前置报头
		c.setDeadline(imapTransferTimeout)
		if _, err := c.writer.Write(headerBytes); err != nil {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}

		// 4. 步骤 B：使用 base64.NewEncoder 流式直写，512KB 分批写入并上报进度
		b64Enc := base64.NewEncoder(base64.StdEncoding, c.writer)
		const streamChunkSize = 512 * 1024
		dataLen := len(fileData)
		written := 0
		cancelled := false
		streamErr := false

		for written < dataLen {
			if c.interrupted.Load() {
				cancelled = true
				break
			}
			c.setDeadline(imapTransferTimeout)
			toWrite := streamChunkSize
			if dataLen-written < toWrite {
				toWrite = dataLen - written
			}
			n, wErr := b64Enc.Write(fileData[written : written+toWrite])
			if wErr != nil {
				streamErr = true
				break
			}
			written += n
			if progressCb != nil {
				b64Sent := int(float64(n) * 4.0 / 3.0)
				if !progressCb(b64Sent) {
					cancelled = true
					break
				}
			}
		}

		if cancelled || c.interrupted.Load() {
			c.resetConnLocked()
			c.log(LogLevelInfo, "上传已取消，已断开连接")
			if c.interrupted.Load() {
				return ErrInterrupted
			}
			return fmt.Errorf("上传任务已被用户取消")
		}

		if streamErr || written < dataLen {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}

		// 5. 必须在写尾部边界前 Close，把末尾的 '=' 填充符完整刷入 c.writer！
		c.setDeadline(imapTransferTimeout)
		if err := b64Enc.Close(); err != nil {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}

		// 6. 步骤 C：发送后置边界与 IMAP 换行
		if _, err := c.writer.Write(footerBytes); err != nil {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}

		if _, err := c.writer.WriteString("\r\n"); err != nil {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}
		if err := c.writer.Flush(); err != nil {
			c.resetConnLocked()
			if attempt < 16 && !c.sleepInterruptible(getIMAPBackoff(attempt)) {
				return ErrInterrupted
			}
			continue
		}

		// 7. 等待 OK 响应
		appendSuccess := false
		for {
			c.setDeadline(imapTransferTimeout)
			resp, rErr := c.reader.ReadLine()
			if rErr != nil {
				c.resetConnLocked()
				break
			}
			if strings.HasPrefix(resp, tag+" OK") {
				appendSuccess = true
				c.selectedFolder = "" // 强制下次读取时重新 SELECT 刷新最新邮件快照
				c.lastActive = time.Now()
				break
			} else if strings.HasPrefix(resp, tag+" NO") || strings.HasPrefix(resp, tag+" BAD") {
				if strings.Contains(resp, "OVERQUOTA") {
					c.log(LogLevelError, fmt.Sprintf("邮箱容量已满 (OVERQUOTA)，请前往 mail.qq.com 清理或扩容: %s", resp))
				} else {
					c.log(LogLevelError, fmt.Sprintf("IMAP APPEND 拒绝: %s", resp))
				}
				return fmt.Errorf("IMAP APPEND 拒绝: %s", resp)
			}
		}

		if appendSuccess {
			return nil
		}

		if c.interrupted.Load() {
			return ErrInterrupted
		}
		if attempt < 16 {
			backoff := getIMAPBackoff(attempt)
			c.log(LogLevelWarn, fmt.Sprintf("流式写入超时/断开，%v 后重试 (%d/16)", backoff, attempt))
			if !c.sleepInterruptible(backoff) {
				return ErrInterrupted
			}
			_ = c.connectInternal()
		}
	}

	return fmt.Errorf("流式追加邮件到 QQ 邮箱失败，已重试 16 次")
}

// FetchAllHeadersFast 高性能拉取所有邮件的序号、UID、主题、日期与自定义元数据报头（严格遵循 RFC 3501 字面量 {N} 边界）
func (c *IMAPClient) FetchAllHeadersFast() ([]MailHeaderSummary, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil || !c.connected || c.writer == nil || c.reader == nil {
		if err := c.connectInternal(); err != nil {
			return nil, err
		}
		if c.folder != "" {
			if err := c.ensureAndSelectFolderInternal(c.folder); err != nil {
				return nil, err
			}
		}
	}

	if c.folder == "" {
		configLock.RLock()
		sf := GlobalConfig.StorageFolder
		configLock.RUnlock()
		if sf != "" {
			c.folder = sf
			if err := c.ensureAndSelectFolderInternal(sf); err != nil {
				return nil, err
			}
		}
	}

	c.setDeadline(imapTransferTimeout)
	tag := c.nextTag()
	cmd := fmt.Sprintf("%s FETCH 1:* (UID BODY.PEEK[HEADER.FIELDS (SUBJECT DATE X-DRIVE-META)])\r\n", tag)
	if _, err := c.writer.WriteString(cmd); err != nil {
		c.resetConnLocked()
		return nil, err
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return nil, err
	}

	summaries, err := parseIMAPFetchHeaders(c.reader, tag, c.selectedExistsKnown && c.selectedExists == 0, func() {
		c.setDeadline(imapTransferTimeout)
	})
	if err != nil {
		if !strings.Contains(err.Error(), "IMAP FETCH 失败:") {
			c.resetConnLocked()
		}
		return nil, err
	}
	c.lastActive = time.Now()
	return summaries, nil
}

func parseIMAPLiteralSize(line string) (int, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasSuffix(trimmed, "}") {
		return 0, false
	}
	lIdx := strings.LastIndex(trimmed, "{")
	if lIdx == -1 || lIdx >= len(trimmed)-2 {
		return 0, false
	}
	sizeStr := strings.TrimSpace(trimmed[lIdx+1 : len(trimmed)-1])
	sz, err := strconv.Atoi(sizeStr)
	if err != nil || sz < 0 {
		return 0, false
	}
	return sz, true
}

func extractUIDFromFetchLine(line string) uint32 {
	fields := strings.FieldsFunc(line, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '(' || r == ')' || r == '\r' || r == '\n'
	})
	for i := 0; i+1 < len(fields); i++ {
		if strings.EqualFold(fields[i], "UID") {
			if uid, err := strconv.ParseUint(fields[i+1], 10, 32); err == nil && uid > 0 {
				return uint32(uid)
			}
		}
	}
	return 0
}

func parseIMAPHeaderLiteral(raw []byte, s *MailHeaderSummary) {
	if s == nil || len(raw) == 0 {
		return
	}
	lines := strings.Split(string(raw), "\n")
	lastField := ""
	for _, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			cont := strings.TrimSpace(line)
			switch lastField {
			case "x-drive-meta":
				s.XDriveMeta += cont
			case "subject":
				s.Subject += " " + cont
			case "date":
				s.Date += " " + cont
			}
			continue
		}
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "subject:"):
			s.Subject = strings.TrimSpace(line[8:])
			lastField = "subject"
		case strings.HasPrefix(lower, "date:"):
			s.Date = strings.TrimSpace(line[5:])
			lastField = "date"
		case strings.HasPrefix(lower, "x-drive-meta:"):
			s.XDriveMeta = strings.TrimSpace(line[13:])
			lastField = "x-drive-meta"
		default:
			lastField = ""
		}
	}
}

func parseIMAPFetchHeaders(r *textproto.Reader, tag string, emptyMailbox bool, refreshDeadline func()) ([]MailHeaderSummary, error) {
	const maxHeaderLiteralBytes = 4 * 1024 * 1024
	var summaries []MailHeaderSummary
	var currentSummary *MailHeaderSummary
	var lastField string

	for {
		if refreshDeadline != nil {
			refreshDeadline()
		}
		line, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(line, tag+" OK") {
			if currentSummary != nil {
				summaries = append(summaries, *currentSummary)
				currentSummary = nil
			}
			return summaries, nil
		}
		if strings.HasPrefix(line, tag+" NO") || strings.HasPrefix(line, tag+" BAD") {
			lower := strings.ToLower(line)
			if strings.HasPrefix(line, tag+" NO") && len(summaries) == 0 && (emptyMailbox || strings.Contains(lower, "empty") || strings.Contains(lower, "no message") || strings.Contains(lower, "nothing")) {
				return summaries, nil
			}
			return nil, fmt.Errorf("IMAP FETCH 失败: %s", trimmed)
		}

		if strings.HasPrefix(trimmed, "* ") && strings.Contains(strings.ToUpper(trimmed), " FETCH ") {
			if currentSummary != nil {
				summaries = append(summaries, *currentSummary)
				currentSummary = nil
			}
			fields := strings.Fields(trimmed)
			var seq uint64
			if len(fields) >= 2 {
				seq, _ = strconv.ParseUint(fields[1], 10, 32)
			}
			cur := MailHeaderSummary{
				SeqNum: uint32(seq),
				UID:    extractUIDFromFetchLine(trimmed),
			}
			if litSize, hasLit := parseIMAPLiteralSize(trimmed); hasLit {
				if litSize > maxHeaderLiteralBytes {
					return nil, fmt.Errorf("IMAP 报头字面量异常过大: %d", litSize)
				}
				if litSize > 0 {
					litBuf := make([]byte, litSize)
					if refreshDeadline != nil {
						refreshDeadline()
					}
					if _, rErr := io.ReadFull(r.R, litBuf); rErr != nil {
						return nil, rErr
					}
					parseIMAPHeaderLiteral(litBuf, &cur)
				}
				// 消费字面量后的收尾行（可能附带 UID <n> 和闭合括号 ")"）
				for {
					if refreshDeadline != nil {
						refreshDeadline()
					}
					tailLine, tErr := r.ReadLine()
					if tErr != nil {
						return nil, tErr
					}
					tailTrim := strings.TrimSpace(tailLine)
					if cur.UID == 0 {
						if uid := extractUIDFromFetchLine(tailTrim); uid > 0 {
							cur.UID = uid
						}
					}
					if strings.HasSuffix(tailTrim, ")") {
						break
					}
					// 防御异常服务器直接吐出 tagged 结束行
					if strings.HasPrefix(tailLine, tag+" OK") {
						summaries = append(summaries, cur)
						return summaries, nil
					}
					if strings.HasPrefix(tailLine, tag+" NO") || strings.HasPrefix(tailLine, tag+" BAD") {
						return nil, fmt.Errorf("IMAP FETCH 失败: %s", tailTrim)
					}
				}
				summaries = append(summaries, cur)
				lastField = ""
				continue
			}

			// 兼容极少数不带 {N} 字面量的非标准回包，忽略服务器主动推送的 * N FETCH (FLAGS ...) 等无报头通知行
			if strings.HasSuffix(trimmed, ")") {
				if cur.UID > 0 || strings.Contains(strings.ToUpper(trimmed), "BODY[") {
					summaries = append(summaries, cur)
				}
				lastField = ""
			} else {
				cp := cur
				currentSummary = &cp
				lastField = ""
			}
			continue
		}

		if currentSummary != nil {
			if trimmed == ")" {
				summaries = append(summaries, *currentSummary)
				currentSummary = nil
				lastField = ""
			} else if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				continuation := strings.TrimSpace(line)
				if lastField == "x-drive-meta" {
					currentSummary.XDriveMeta += continuation
				} else if lastField == "subject" {
					currentSummary.Subject += " " + continuation
				}
			} else {
				lower := strings.ToLower(line)
				if strings.HasPrefix(lower, "subject:") {
					currentSummary.Subject = strings.TrimSpace(line[8:])
					lastField = "subject"
				} else if strings.HasPrefix(lower, "date:") {
					currentSummary.Date = strings.TrimSpace(line[5:])
					lastField = "date"
				} else if strings.HasPrefix(lower, "x-drive-meta:") {
					currentSummary.XDriveMeta = strings.TrimSpace(line[13:])
					lastField = "x-drive-meta"
				} else {
					lastField = ""
				}
			}
		}
	}
}

// SearchMessageSeqs 执行 IMAP SEARCH 指令并返回匹配邮件的序号列表
func (c *IMAPClient) SearchMessageSeqs(criteria string) ([]uint32, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil || !c.connected || c.writer == nil || c.reader == nil {
		if err := c.connectInternal(); err != nil {
			return nil, err
		}
		if c.folder != "" {
			if err := c.ensureAndSelectFolderInternal(c.folder); err != nil {
				return nil, err
			}
		}
	}

	if c.folder == "" {
		configLock.RLock()
		sf := GlobalConfig.StorageFolder
		configLock.RUnlock()
		if sf != "" {
			c.folder = sf
			if err := c.ensureAndSelectFolderInternal(sf); err != nil {
				return nil, err
			}
		}
	}

	c.setDeadline(imapControlTimeout)
	tag := c.nextTag()
	cmd := fmt.Sprintf("%s SEARCH %s\r\n", tag, criteria)
	if _, err := c.writer.WriteString(cmd); err != nil {
		c.resetConnLocked()
		return nil, err
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return nil, err
	}

	var seqs []uint32
	for {
		c.setDeadline(imapControlTimeout)
		line, err := c.reader.ReadLine()
		if err != nil {
			c.resetConnLocked()
			return nil, err
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "* SEARCH") {
			parts := strings.Fields(trimmed)
			for i := 2; i < len(parts); i++ {
				if seq, sErr := strconv.ParseUint(parts[i], 10, 32); sErr == nil {
					seqs = append(seqs, uint32(seq))
				}
			}
		}
		if strings.HasPrefix(trimmed, tag+" OK") {
			break
		}
		if strings.HasPrefix(trimmed, tag+" NO") || strings.HasPrefix(trimmed, tag+" BAD") {
			return seqs, fmt.Errorf("IMAP SEARCH 失败: %s", trimmed)
		}
	}

	return seqs, nil
}

// SelectedExists 线程安全返回最近一次 SELECT 获得的目录邮件总数
func (c *IMAPClient) SelectedExists() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.selectedExists
}

// IsSelectedMailboxEmpty 当且仅当最近一次 SELECT 明确返回 0 EXISTS 时返回 true
func (c *IMAPClient) IsSelectedMailboxEmpty() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.selectedExistsKnown && c.selectedExists == 0
}

// FetchHeadersByUIDs 按不可变 UID 列表定向批量拉取完整报头（SUBJECT / DATE / X-DRIVE-META），用于两阶段按需补拉
func (c *IMAPClient) FetchHeadersByUIDs(uids []uint32) ([]MailHeaderSummary, error) {
	if len(uids) == 0 {
		return nil, nil
	}
	seen := make(map[uint32]bool, len(uids))
	unique := make([]uint32, 0, len(uids))
	for _, u := range uids {
		if u > 0 && !seen[u] {
			seen[u] = true
			unique = append(unique, u)
		}
	}
	if len(unique) == 0 {
		return nil, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil || !c.connected || c.writer == nil || c.reader == nil {
		if err := c.connectInternal(); err != nil {
			return nil, err
		}
		if c.folder != "" {
			if err := c.ensureAndSelectFolderInternal(c.folder); err != nil {
				return nil, err
			}
		}
	}

	if c.folder == "" {
		configLock.RLock()
		sf := GlobalConfig.StorageFolder
		configLock.RUnlock()
		if sf != "" {
			c.folder = sf
			if err := c.ensureAndSelectFolderInternal(sf); err != nil {
				return nil, err
			}
		}
	}

	const batchSize = 200
	result := make([]MailHeaderSummary, 0, len(unique))
	for start := 0; start < len(unique); start += batchSize {
		end := start + batchSize
		if end > len(unique) {
			end = len(unique)
		}
		parts := make([]string, end-start)
		for i, u := range unique[start:end] {
			parts[i] = strconv.FormatUint(uint64(u), 10)
		}
		uidList := strings.Join(parts, ",")

		c.setDeadline(imapTransferTimeout)
		tag := c.nextTag()
		cmd := fmt.Sprintf("%s UID FETCH %s (UID BODY.PEEK[HEADER.FIELDS (SUBJECT DATE X-DRIVE-META)])\r\n", tag, uidList)
		if _, err := c.writer.WriteString(cmd); err != nil {
			c.resetConnLocked()
			return nil, err
		}
		if err := c.writer.Flush(); err != nil {
			c.resetConnLocked()
			return nil, err
		}

		batchSummaries, err := parseIMAPFetchHeaders(c.reader, tag, false, func() {
			c.setDeadline(imapTransferTimeout)
		})
		if err != nil {
			if !strings.Contains(err.Error(), "IMAP FETCH 失败:") {
				c.resetConnLocked()
			}
			return nil, err
		}
		result = append(result, batchSummaries...)
	}
	c.lastActive = time.Now()
	return result, nil
}

// FetchSubjectsAndUIDsRange 按指定序号区间拉取精简 UID 与 SUBJECT（endSeq==0 表示 1:* 全量）
func (c *IMAPClient) FetchSubjectsAndUIDsRange(startSeq, endSeq uint32) ([]MailHeaderSummary, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil || !c.connected || c.writer == nil || c.reader == nil {
		if err := c.connectInternal(); err != nil {
			return nil, err
		}
		if c.folder != "" {
			if err := c.ensureAndSelectFolderInternal(c.folder); err != nil {
				return nil, err
			}
		}
	}

	if c.folder == "" {
		configLock.RLock()
		sf := GlobalConfig.StorageFolder
		configLock.RUnlock()
		if sf != "" {
			c.folder = sf
			if err := c.ensureAndSelectFolderInternal(sf); err != nil {
				return nil, err
			}
		}
	}

	if startSeq == 0 {
		startSeq = 1
	}
	rangeExpr := "1:*"
	if endSeq > 0 {
		if startSeq > endSeq {
			return nil, nil
		}
		rangeExpr = fmt.Sprintf("%d:%d", startSeq, endSeq)
	} else if startSeq > 1 {
		rangeExpr = fmt.Sprintf("%d:*", startSeq)
	}

	c.setDeadline(imapTransferTimeout)
	tag := c.nextTag()
	cmd := fmt.Sprintf("%s FETCH %s (UID BODY.PEEK[HEADER.FIELDS (SUBJECT)])\r\n", tag, rangeExpr)
	if _, err := c.writer.WriteString(cmd); err != nil {
		c.resetConnLocked()
		return nil, err
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return nil, err
	}

	summaries, err := parseIMAPFetchHeaders(c.reader, tag, c.selectedExistsKnown && c.selectedExists == 0, func() {
		c.setDeadline(imapTransferTimeout)
	})
	if err != nil {
		if !strings.Contains(err.Error(), "IMAP FETCH 失败:") {
			c.resetConnLocked()
		}
		return nil, err
	}
	c.lastActive = time.Now()
	return summaries, nil
}

// FetchSubjectsAndUIDsFast 高效且权威地拉取当前目录全部邮件的序号、UID 与 Subject（不含 X-DRIVE-META/DATE，且规避 QQ 邮箱 IMAP SEARCH 漏检问题）
func (c *IMAPClient) FetchSubjectsAndUIDsFast() ([]MailHeaderSummary, error) {
	return c.FetchSubjectsAndUIDsRange(1, 0)
}

func parseSubjectPipeTimestamp(subject string) int64 {
	parts := strings.Split(subject, "|")
	if len(parts) < 2 {
		return 0
	}
	// 兼容 [QMD:CONFIG]|<ts>、[QMD:SESSION]|<ts> 与 [QMD:INDEX]|vNNN|<ts>
	if strings.HasPrefix(parts[1], "v") && len(parts) >= 3 {
		t, _ := strconv.ParseInt(parts[2], 10, 64)
		return t
	}
	t, _ := strconv.ParseInt(parts[1], 10, 64)
	return t
}

// FetchLatestBySubjectPrefixes 尾窗优先检索各前缀最新一封邮件：先查末尾 tailWindow 封（常规 <1s），未命中的前缀自动回退扫描前段，100% 零漏检
func (c *IMAPClient) FetchLatestBySubjectPrefixes(exactPrefixes []string, tailWindow uint32) (map[string]MailHeaderSummary, error) {
	res := make(map[string]MailHeaderSummary, len(exactPrefixes))
	if len(exactPrefixes) == 0 {
		return res, nil
	}
	if tailWindow == 0 {
		tailWindow = 20
	}

	if c.IsSelectedMailboxEmpty() {
		return res, nil
	}
	total := c.SelectedExists()

	bestTs := make(map[string]int64, len(exactPrefixes))
	mergeHeaders := func(list []MailHeaderSummary) {
		for _, h := range list {
			for _, pfx := range exactPrefixes {
				if strings.HasPrefix(h.Subject, pfx) {
					ts := parseSubjectPipeTimestamp(h.Subject)
					prev, exists := res[pfx]
					if !exists || ts > bestTs[pfx] || (ts == bestTs[pfx] && h.SeqNum > prev.SeqNum) {
						res[pfx] = h
						bestTs[pfx] = ts
					}
				}
			}
		}
	}

	var tailStart uint32 = 1
	var tailEnd uint32 = 0
	if total > 0 {
		tailEnd = uint32(total)
		if uint32(total) > tailWindow {
			tailStart = uint32(total) - tailWindow + 1
		}
	}

	tailHeaders, err := c.FetchSubjectsAndUIDsRange(tailStart, tailEnd)
	if err != nil {
		return nil, err
	}
	mergeHeaders(tailHeaders)

	// 若仍有前缀未在尾窗命中且前面还有历史邮件，自动补扫 1:(tailStart-1)，确保 100% 不漏检
	if tailStart > 1 && len(res) < len(exactPrefixes) {
		olderHeaders, oErr := c.FetchSubjectsAndUIDsRange(1, tailStart-1)
		if oErr != nil {
			return res, oErr
		}
		mergeHeaders(olderHeaders)
	}
	return res, nil
}

// FetchHeadersBySubjectPrefix 权威按主题前缀检索当前目录全部匹配邮件（用于清理旧副本等需全量列表场景）
func (c *IMAPClient) FetchHeadersBySubjectPrefix(searchToken, exactPrefix string) ([]MailHeaderSummary, error) {
	allHeaders, err := c.FetchSubjectsAndUIDsFast()
	if err != nil {
		return nil, err
	}
	var matched []MailHeaderSummary
	for _, h := range allHeaders {
		if exactPrefix == "" || strings.HasPrefix(h.Subject, exactPrefix) {
			matched = append(matched, h)
		}
	}
	return matched, nil
}

// FetchRawMessageBody 下载单封邮件完整数据流 (带网络重连自愈与流式长包读取)
func (c *IMAPClient) FetchRawMessageBody(seq uint32) ([]byte, error) {
	return c.FetchRawMessageBodyWithProgress(seq, nil)
}

func (c *IMAPClient) FetchRawMessageBodyWithProgress(seq uint32, progressCb func(int) bool) ([]byte, error) {
	if c.interrupted.Load() {
		return nil, ErrInterrupted
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	for attempt := 1; attempt <= 16; attempt++ {
		if c.interrupted.Load() {
			return nil, ErrInterrupted
		}
		if c.conn == nil || !c.connected {
			if err := c.connectInternal(); err != nil {
				if errors.Is(err, ErrInterrupted) || c.interrupted.Load() {
					return nil, ErrInterrupted
				}
				if attempt < 16 {
					if !c.sleepInterruptible(getIMAPBackoff(attempt)) {
						return nil, ErrInterrupted
					}
					continue
				}
				return nil, err
			}
			if c.folder != "" {
				selStart := time.Now()
				_ = c.ensureAndSelectFolderInternal(c.folder)
				c.log(LogLevelDebug, fmt.Sprintf("选区完成: %s (%.2fs)", c.folder, time.Since(selStart).Seconds()))
			}
		}

		if c.folder == "" {
			if cfgFolder := GetConfigSnapshot().StorageFolder; cfgFolder != "" {
				c.folder = cfgFolder
				_ = c.ensureAndSelectFolderInternal(c.folder)
			}
		}

		cmdSentTime := time.Now()
		c.setDeadline(imapTransferTimeout)
		tag := c.nextTag()
		cmd := fmt.Sprintf("%s FETCH %d BODY.PEEK[]\r\n", tag, seq)
		if _, err := c.writer.WriteString(cmd); err != nil {
			c.resetConnLocked()
			if attempt < 16 {
				time.Sleep(getIMAPBackoff(attempt))
				if rErr := c.connectInternal(); rErr == nil && c.folder != "" {
					_ = c.ensureAndSelectFolderInternal(c.folder)
				}
			}
			continue
		}
		if err := c.writer.Flush(); err != nil {
			c.resetConnLocked()
			if attempt < 16 {
				time.Sleep(getIMAPBackoff(attempt))
				if rErr := c.connectInternal(); rErr == nil && c.folder != "" {
					_ = c.ensureAndSelectFolderInternal(c.folder)
				}
			}
			continue
		}

		var data []byte
		fetchErr := false

		for {
			c.setDeadline(imapTransferTimeout)
			line, err := c.reader.ReadLine()
			if err != nil {
				c.resetConnLocked()
				fetchErr = true
				break
			}
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, tag+" OK") {
				c.lastActive = time.Now()
				break
			}
			if strings.HasPrefix(trimmed, tag+" NO") || strings.HasPrefix(trimmed, tag+" BAD") {
				if strings.Contains(trimmed, "No mailbox selected") && attempt < 3 {
					c.selectedFolder = ""
					if c.folder == "" {
						configLock.RLock()
						c.folder = GlobalConfig.StorageFolder
						configLock.RUnlock()
					}
					_ = c.ensureAndSelectFolderInternal(c.folder)
					fetchErr = true
					break
				}
				c.log(LogLevelError, fmt.Sprintf("IMAP FETCH 拒绝: %s", trimmed))
				return nil, fmt.Errorf("IMAP FETCH 拒绝: %s", trimmed)
			}

			if strings.HasPrefix(trimmed, "* ") && strings.Contains(strings.ToUpper(trimmed), " FETCH ") {
				if sz, ok := parseIMAPLiteralSize(trimmed); ok && sz > 0 {
					ttfb := time.Since(cmdSentTime)
					transferStart := time.Now()

					data = make([]byte, sz)
					const bufSize = 512 * 1024
					readTotal := 0
					cancelled := false

					for readTotal < sz {
						if c.interrupted.Load() {
							cancelled = true
							break
						}
						c.setDeadline(imapTransferTimeout)
						toRead := bufSize
						if sz-readTotal < toRead {
							toRead = sz - readTotal
						}
						n, rErr := io.ReadFull(c.reader.R, data[readTotal:readTotal+toRead])
						if n > 0 {
							readTotal += n
							if progressCb != nil {
								// 检查回调函数返回结果，若为 false 代表外部已取消该任务
								if !progressCb(n) {
									cancelled = true
									break
								}
							}
						}
						if rErr != nil {
							c.resetConnLocked()
							fetchErr = true
							break
						}
					}

					if cancelled || c.interrupted.Load() {
						c.resetConnLocked()
						c.log(LogLevelDebug, fmt.Sprintf("分片 #%d 连接已让位", seq))
						return nil, ErrInterrupted
					}
					if fetchErr {
						break
					}

					transferDur := time.Since(transferStart)
					mbps := 0.0
					if transferDur.Seconds() > 0 {
						mbps = (float64(sz*8) / (1024 * 1024)) / transferDur.Seconds()
					}
					c.LastTTFB = ttfb
					c.LastTransferDur = transferDur
					c.LastThroughputMbps = mbps
				}
			}
		}

		if !fetchErr {
			if len(data) > 0 {
				return data, nil
			}
			return nil, fmt.Errorf("邮件 #%d 内容为空或已不存在", seq)
		}

		if c.interrupted.Load() {
			return nil, ErrInterrupted
		}
		if attempt < 16 {
			backoff := getIMAPBackoff(attempt)
			c.log(LogLevelWarn, fmt.Sprintf("拉取邮件 #%d 异常，%v 后重试 (%d/16)", seq, backoff, attempt))
			time.Sleep(backoff)
			_ = c.connectInternal()
			if c.folder != "" {
				_ = c.ensureAndSelectFolderInternal(c.folder)
			}
		}
	}

	return nil, fmt.Errorf("拉取邮件序号 #%d 内容为空或连接中断，已重试 16 次", seq)
}

// DeleteAndExpunge 标记删除并彻底物理清空（按序号）
func (c *IMAPClient) DeleteAndExpunge(seqs []uint32) error {
	return c.deleteAndExpungeInternal("", seqs, false)
}

// DeleteAndExpungeByUIDs 按不可变 IMAP UID 在指定目录执行物理删除，杜绝跨目录误删与序号偏移误删
func (c *IMAPClient) DeleteAndExpungeByUIDs(expectedFolder string, uids []uint32) error {
	return c.deleteAndExpungeInternal(expectedFolder, uids, true)
}

func (c *IMAPClient) deleteAndExpungeInternal(expectedFolder string, ids []uint32, useUID bool) error {
	if len(ids) == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil || !c.connected || c.writer == nil || c.reader == nil {
		if err := c.connectInternal(); err != nil {
			return err
		}
	}

	targetFolder := expectedFolder
	if targetFolder == "" {
		targetFolder = c.folder
	}
	if targetFolder != "" {
		if useUID && expectedFolder != "" {
			if err := c.selectFolderOnlyInternal(targetFolder); err != nil {
				return fmt.Errorf("删除前选区目录 [%s] 失败: %w", targetFolder, err)
			}
		} else {
			if err := c.ensureAndSelectFolderInternal(targetFolder); err != nil {
				return fmt.Errorf("删除前选区目录 [%s] 失败: %w", targetFolder, err)
			}
		}
	}

	seen := make(map[uint32]bool)
	var idStrs []string
	for _, s := range ids {
		if !seen[s] && s > 0 {
			seen[s] = true
			idStrs = append(idStrs, strconv.FormatUint(uint64(s), 10))
		}
	}
	if len(idStrs) == 0 {
		return nil
	}
	// 分批执行 STORE +FLAGS (\Deleted)，避免海量分片删除触发单行命令超长被服务器拒收
	const storeBatchSize = 200
	for start := 0; start < len(idStrs); start += storeBatchSize {
		end := start + storeBatchSize
		if end > len(idStrs) {
			end = len(idStrs)
		}
		idRange := strings.Join(idStrs[start:end], ",")

		c.setDeadline(imapControlTimeout)
		tag := c.nextTag()
		var cmd string
		if useUID {
			cmd = fmt.Sprintf("%s UID STORE %s +FLAGS (\\Deleted)\r\n", tag, idRange)
		} else {
			cmd = fmt.Sprintf("%s STORE %s +FLAGS (\\Deleted)\r\n", tag, idRange)
		}
		if _, err := c.writer.WriteString(cmd); err != nil {
			c.resetConnLocked()
			return err
		}
		if err := c.writer.Flush(); err != nil {
			c.resetConnLocked()
			return err
		}
		for {
			c.setDeadline(imapControlTimeout)
			line, err := c.reader.ReadLine()
			if err != nil {
				c.resetConnLocked()
				return err
			}
			if strings.HasPrefix(line, tag+" OK") {
				break
			}
			if strings.HasPrefix(line, tag+" NO") || strings.HasPrefix(line, tag+" BAD") {
				return fmt.Errorf("IMAP STORE 标记删除失败: %s", line)
			}
		}
	}

	c.setDeadline(imapControlTimeout)
	expTag := c.nextTag()
	if _, err := c.writer.WriteString(fmt.Sprintf("%s EXPUNGE\r\n", expTag)); err != nil {
		c.resetConnLocked()
		return err
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return err
	}
	for {
		c.setDeadline(imapControlTimeout)
		line, err := c.reader.ReadLine()
		if err != nil {
			c.resetConnLocked()
			return err
		}
		if strings.HasPrefix(line, expTag+" OK") {
			break
		}
		if strings.HasPrefix(line, expTag+" NO") || strings.HasPrefix(line, expTag+" BAD") {
			return fmt.Errorf("IMAP EXPUNGE 物理清理失败: %s", line)
		}
	}

	// EXPUNGE 会改变当前目录的邮件总数与序号映射，强制清空缓存选区避免后续尾窗计算使用过期计数
	c.selectedFolder = ""
	c.selectedExists = 0
	c.selectedExistsKnown = false
	c.lastActive = time.Now()
	c.log(LogLevelInfo, fmt.Sprintf("已清理 %d 封邮件", len(idStrs)))
	return nil
}

// Noop 保活心跳
func (c *IMAPClient) Noop() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil || !c.connected || c.writer == nil || c.reader == nil {
		return fmt.Errorf("IMAP 未连接")
	}

	c.setDeadline(imapControlTimeout)
	tag := c.nextTag()
	if _, err := c.writer.WriteString(fmt.Sprintf("%s NOOP\r\n", tag)); err != nil {
		c.resetConnLocked()
		return err
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return err
	}
	for {
		c.setDeadline(imapControlTimeout)
		line, err := c.reader.ReadLine()
		if err != nil {
			c.resetConnLocked()
			return err
		}
		if strings.HasPrefix(line, tag+" OK") {
			c.lastActive = time.Now()
			return nil
		}
		if strings.HasPrefix(line, tag+" NO") || strings.HasPrefix(line, tag+" BAD") {
			return fmt.Errorf("IMAP NOOP 失败: %s", line)
		}
	}
}

func (c *IMAPClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		c.setDeadline(imapLogoutTimeout)
		if c.writer != nil {
			tag := c.nextTag()
			_, _ = c.writer.WriteString(fmt.Sprintf("%s LOGOUT\r\n", tag))
			_ = c.writer.Flush()
		}
	}
	c.resetConnLocked()
}


// ListQMDFolders 纯粹且严格地只列出带有 QMD_ 前缀的隔离网盘目录
func (c *IMAPClient) ListQMDFolders() ([]string, error) {
	allFolders, err := c.ListMailboxes()
	if err != nil {
		return nil, err
	}
	var qmdFolders []string
	for _, f := range allFolders {
		if IsQMDFolder(f) {
			qmdFolders = append(qmdFolders, f)
		}
	}
	return qmdFolders, nil
}

// RenameFolder 重命名云端隔离文件夹 (先探查云端真实路径，释放占用锁后执行 RENAME)
// FindActualMailboxName 自动在云端全盘文件夹中模糊匹配找到真实的完整路径 (例如自动匹配 其他文件夹/QMD_A01)
func (c *IMAPClient) FindActualMailboxName(folder string) string {
	all, _ := c.ListMailboxes()
	targetClean := decodeModifiedUTF7(folder)
	targetClean = strings.TrimPrefix(targetClean, "其他文件夹/")
	targetClean = strings.TrimPrefix(targetClean, "/")
	targetCanonical := ToCanonicalFolder(targetClean)

	for _, m := range all {
		cm := decodeModifiedUTF7(m)
		trimmed := strings.TrimPrefix(cm, "其他文件夹/")
		trimmed = strings.TrimPrefix(trimmed, "/")
		if trimmed == targetCanonical || cm == targetCanonical || trimmed == targetClean {
			return cm
		}
	}
	return targetCanonical
}

var (
	draftsFolderCacheMu sync.RWMutex
	draftsFolderCache   = make(map[string]string)
)

func (c *IMAPClient) draftsCacheKey() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	srv := strings.TrimSpace(c.server)
	em := strings.ToLower(strings.TrimSpace(c.email))
	c.mu.Unlock()
	if srv == "" && em == "" {
		return ""
	}
	return srv + "|" + em
}

func (c *IMAPClient) InvalidateDraftsMailboxCache() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.cachedDraftsFolder = ""
	c.mu.Unlock()
	if key := c.draftsCacheKey(); key != "" {
		draftsFolderCacheMu.Lock()
		delete(draftsFolderCache, key)
		draftsFolderCacheMu.Unlock()
	}
}

func (c *IMAPClient) getCachedDraftsMailboxName() string {
	if c == nil {
		return ""
	}
	if key := c.draftsCacheKey(); key != "" {
		draftsFolderCacheMu.RLock()
		cached := draftsFolderCache[key]
		draftsFolderCacheMu.RUnlock()
		if cached != "" {
			return cached
		}
	}
	c.mu.Lock()
	local := c.cachedDraftsFolder
	c.mu.Unlock()
	return local
}

func (c *IMAPClient) setCachedDraftsMailboxName(name string) {
	if c == nil || name == "" {
		return
	}
	c.mu.Lock()
	c.cachedDraftsFolder = name
	c.mu.Unlock()
	if key := c.draftsCacheKey(); key != "" {
		draftsFolderCacheMu.Lock()
		draftsFolderCache[key] = name
		draftsFolderCacheMu.Unlock()
	}
}

// FindDraftsMailboxName 只读定位云端「草稿箱」真实邮箱名（兼容 Drafts / 草稿箱 / 草稿），带按账号缓存，绝不自动创建目录
func (c *IMAPClient) FindDraftsMailboxName() string {
	if cached := c.getCachedDraftsMailboxName(); cached != "" {
		return cached
	}
	if all, err := c.ListMailboxes(); err == nil && len(all) > 0 {
		// 第一轮：优先精确匹配标准草稿箱名
		for _, m := range all {
			cm := strings.TrimSpace(decodeModifiedUTF7(m))
			lower := strings.ToLower(cm)
			if lower == "drafts" || cm == "草稿箱" || cm == "草稿" {
				c.setCachedDraftsMailboxName(cm)
				return cm
			}
		}
		// 第二轮：兼容带层级前缀的草稿箱路径（如 INBOX/Drafts 或 其他文件夹/草稿箱）
		for _, m := range all {
			cm := strings.TrimSpace(decodeModifiedUTF7(m))
			parts := strings.Split(cm, "/")
			leaf := strings.TrimSpace(parts[len(parts)-1])
			if strings.EqualFold(leaf, "drafts") || leaf == "草稿箱" || leaf == "草稿" {
				c.setCachedDraftsMailboxName(cm)
				return cm
			}
		}
	}

	// 兜底：当 LIST 失败时直接只读试探常见草稿箱名（SelectFolderOnly 绝不 CREATE）
	for _, cand := range []string{"Drafts", "草稿箱"} {
		if err := c.SelectFolderOnly(cand); err == nil {
			c.setCachedDraftsMailboxName(cand)
			return cand
		}
	}
	return ""
}

func (c *IMAPClient) RenameFolder(oldName, newName string) error {
	allFolders, _ := c.ListMailboxes()
	cleanOldTarget := decodeModifiedUTF7(oldName)
	cleanOldTarget = strings.TrimPrefix(cleanOldTarget, "其他文件夹/")
	cleanOldTarget = strings.TrimPrefix(cleanOldTarget, "/")

	actualOld := cleanOldTarget
	prefixDir := ""
	for _, f := range allFolders {
		cf := decodeModifiedUTF7(f)
		trimmed := strings.TrimPrefix(cf, "其他文件夹/")
		trimmed = strings.TrimPrefix(trimmed, "/")
		if trimmed == cleanOldTarget {
			actualOld = cf
			if strings.HasPrefix(cf, "其他文件夹/") {
				prefixDir = "其他文件夹/"
			}
			break
		}
	}

	cleanNewTarget := decodeModifiedUTF7(newName)
	cleanNewTarget = strings.TrimPrefix(cleanNewTarget, "其他文件夹/")
	cleanNewTarget = strings.TrimPrefix(cleanNewTarget, "/")
	actualNew := prefixDir + cleanNewTarget

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil || !c.connected {
		if err := c.connectInternal(); err != nil {
			return err
		}
	}

	// 先切到 INBOX 释放可能存在的文件夹选中锁
	if err := c.ensureAndSelectFolderInternal("INBOX"); err != nil {
		return err
	}

	encOld := encodeModifiedUTF7(actualOld)
	encNew := encodeModifiedUTF7(actualNew)
	c.setDeadline(imapControlTimeout)
	tag := c.nextTag()
	cmd := fmt.Sprintf("%s RENAME %s %s\r\n", tag, imapQuoteString(encOld), imapQuoteString(encNew))
	if _, err := c.writer.WriteString(cmd); err != nil {
		c.resetConnLocked()
		return err
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return err
	}

	for {
		c.setDeadline(imapControlTimeout)
		line, err := c.reader.ReadLine()
		if err != nil {
			c.resetConnLocked()
			return err
		}
		if strings.HasPrefix(line, tag+" OK") {
			c.selectedFolder = ""
			c.selectedExists = 0
			c.selectedExistsKnown = false
			c.lastActive = time.Now()
			c.log(LogLevelInfo, fmt.Sprintf("目录已重命名: %s -> %s", actualOld, actualNew))
			return nil
		}
		if strings.HasPrefix(line, tag+" NO") || strings.HasPrefix(line, tag+" BAD") {
			return fmt.Errorf("重命名目录失败: %s", line)
		}
	}
}

// DeleteFolder 彻底删除云端隔离文件夹 (自动清空内部邮件 + 释放占用锁 + 物理删除目录)
func (c *IMAPClient) DeleteFolder(folderName string) error {
	allFolders, _ := c.ListMailboxes()
	cleanTarget := decodeModifiedUTF7(folderName)
	cleanTarget = strings.TrimPrefix(cleanTarget, "其他文件夹/")
	cleanTarget = strings.TrimPrefix(cleanTarget, "/")

	actualFolder := cleanTarget
	for _, f := range allFolders {
		cf := decodeModifiedUTF7(f)
		trimmed := strings.TrimPrefix(cf, "其他文件夹/")
		trimmed = strings.TrimPrefix(trimmed, "/")
		if trimmed == cleanTarget {
			actualFolder = cf
			break
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil || !c.connected {
		if err := c.connectInternal(); err != nil {
			return err
		}
	}

	encFolder := encodeModifiedUTF7(actualFolder)
	quotedFolder := imapQuoteString(encFolder)

	// 第 1 步：选中目标文件夹并清空内部所有邮件 (防止 QQ 邮箱因文件夹非空拒绝删除)
	c.setDeadline(imapControlTimeout)
	selTag := c.nextTag()
	if _, err := c.writer.WriteString(fmt.Sprintf("%s SELECT %s\r\n", selTag, quotedFolder)); err != nil {
		c.resetConnLocked()
		return err
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return err
	}
	selOK := false
	for {
		c.setDeadline(imapControlTimeout)
		line, rErr := c.reader.ReadLine()
		if rErr != nil {
			c.resetConnLocked()
			return rErr
		}
		if strings.HasPrefix(line, selTag+" OK") {
			selOK = true
			break
		}
		if strings.HasPrefix(line, selTag+" NO") || strings.HasPrefix(line, selTag+" BAD") {
			break
		}
	}
	if selOK {
		c.setDeadline(imapControlTimeout)
		storeTag := c.nextTag()
		if _, err := c.writer.WriteString(fmt.Sprintf("%s STORE 1:* +FLAGS (\\Deleted)\r\n", storeTag)); err != nil {
			c.resetConnLocked()
			return err
		}
		if err := c.writer.Flush(); err != nil {
			c.resetConnLocked()
			return err
		}
		for {
			c.setDeadline(imapControlTimeout)
			line, rErr := c.reader.ReadLine()
			if rErr != nil {
				c.resetConnLocked()
				return rErr
			}
			if strings.HasPrefix(line, storeTag+" OK") || strings.HasPrefix(line, storeTag+" NO") || strings.HasPrefix(line, storeTag+" BAD") {
				break
			}
		}

		c.setDeadline(imapControlTimeout)
		expTag := c.nextTag()
		if _, err := c.writer.WriteString(fmt.Sprintf("%s EXPUNGE\r\n", expTag)); err != nil {
			c.resetConnLocked()
			return err
		}
		if err := c.writer.Flush(); err != nil {
			c.resetConnLocked()
			return err
		}
		for {
			c.setDeadline(imapControlTimeout)
			line, rErr := c.reader.ReadLine()
			if rErr != nil {
				c.resetConnLocked()
				return rErr
			}
			if strings.HasPrefix(line, expTag+" OK") || strings.HasPrefix(line, expTag+" NO") || strings.HasPrefix(line, expTag+" BAD") {
				break
			}
		}
	}

	// 第 2 步：关键！切换到 INBOX 彻底释放对目标文件夹的占用锁 (IMAP 严禁删除当前处于 Selected 状态的文件夹)
	c.setDeadline(imapControlTimeout)
	unSelTag := c.nextTag()
	if _, err := c.writer.WriteString(fmt.Sprintf("%s SELECT \"INBOX\"\r\n", unSelTag)); err != nil {
		c.resetConnLocked()
		return err
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return err
	}
	for {
		c.setDeadline(imapControlTimeout)
		line, rErr := c.reader.ReadLine()
		if rErr != nil {
			c.resetConnLocked()
			return rErr
		}
		if strings.HasPrefix(line, unSelTag+" OK") {
			c.selectedFolder = "INBOX"
			c.selectedExists = 0
			c.selectedExistsKnown = false
			break
		}
		if strings.HasPrefix(line, unSelTag+" NO") || strings.HasPrefix(line, unSelTag+" BAD") {
			c.selectedFolder = ""
			c.selectedExistsKnown = false
			break
		}
	}

	// 第 3 步：执行物理 DELETE
	c.setDeadline(imapControlTimeout)
	tag := c.nextTag()
	cmd := fmt.Sprintf("%s DELETE %s\r\n", tag, quotedFolder)
	if _, err := c.writer.WriteString(cmd); err != nil {
		c.resetConnLocked()
		return err
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return err
	}

	for {
		c.setDeadline(imapControlTimeout)
		line, err := c.reader.ReadLine()
		if err != nil {
			c.resetConnLocked()
			return err
		}
		if strings.HasPrefix(line, tag+" OK") {
			c.selectedFolder = ""
			c.selectedExists = 0
			c.selectedExistsKnown = false
			c.lastActive = time.Now()
			c.log(LogLevelInfo, fmt.Sprintf("已删除目录: %s", actualFolder))
			return nil
		}
		if strings.HasPrefix(line, tag+" NO") || strings.HasPrefix(line, tag+" BAD") {
			return fmt.Errorf("删除隔离空间文件夹失败: %s", line)
		}
	}
}

// CopyMessages 将选区内的多封邮件批量原子复制至目标文件夹 (分批防命令行超长 + 转义目录名 + 超时与流同步保护)
func (c *IMAPClient) CopyMessages(seqs []uint32, fromFolder, toFolder string) error {
	if len(seqs) == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureAndSelectFolderInternal(fromFolder); err != nil {
		return fmt.Errorf("选区原文件夹失败: %w", err)
	}

	seen := make(map[uint32]bool)
	var seqStrs []string
	for _, s := range seqs {
		if !seen[s] && s > 0 {
			seen[s] = true
			seqStrs = append(seqStrs, strconv.Itoa(int(s)))
		}
	}
	if len(seqStrs) == 0 {
		return nil
	}
	encTo := encodeModifiedUTF7(decodeModifiedUTF7(toFolder))
	quotedTo := imapQuoteString(encTo)

	const copyBatchSize = 200
	for start := 0; start < len(seqStrs); start += copyBatchSize {
		end := start + copyBatchSize
		if end > len(seqStrs) {
			end = len(seqStrs)
		}
		seqRange := strings.Join(seqStrs[start:end], ",")

		c.setDeadline(imapControlTimeout)
		copyTag := c.nextTag()
		copyCmd := fmt.Sprintf("%s COPY %s %s\r\n", copyTag, seqRange, quotedTo)
		if _, err := c.writer.WriteString(copyCmd); err != nil {
			c.resetConnLocked()
			return err
		}
		if err := c.writer.Flush(); err != nil {
			c.resetConnLocked()
			return err
		}
		for {
			c.setDeadline(imapControlTimeout)
			line, err := c.reader.ReadLine()
			if err != nil {
				c.resetConnLocked()
				return err
			}
			if strings.HasPrefix(line, copyTag+" OK") {
				break
			}
			if strings.HasPrefix(line, copyTag+" NO") || strings.HasPrefix(line, copyTag+" BAD") {
				return fmt.Errorf("COPY 邮件至目标文件夹失败: %s", line)
			}
		}
	}
	c.lastActive = time.Now()
	c.log(LogLevelInfo, fmt.Sprintf("已复制 %d 封邮件至 [%s]", len(seqStrs), toFolder))
	return nil
}

const imapMoveBatchSize = 10

// MoveMessages 将选区内的多封邮件批量移动至目标文件夹 (支持 MOVE 指令，仅在服务器明确拒绝 MOVE 时降级为 COPY + STORE \Deleted + EXPUNGE)
func (c *IMAPClient) MoveMessages(seqs []uint32, fromFolder, toFolder string) error {
	return c.moveMessagesInternal(seqs, fromFolder, toFolder, false)
}

// MoveMessagesByUIDs 按不可变 IMAP UID 将多封邮件批量移动至目标文件夹（适合大批量分片分批移动，免疫序号偏移）
func (c *IMAPClient) MoveMessagesByUIDs(uids []uint32, fromFolder, toFolder string) error {
	return c.moveMessagesInternal(uids, fromFolder, toFolder, true)
}

func (c *IMAPClient) moveMessagesInternal(ids []uint32, fromFolder, toFolder string, useUID bool) error {
	if len(ids) == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureAndSelectFolderInternal(fromFolder); err != nil {
		return fmt.Errorf("选区原文件夹失败: %w", err)
	}

	seen := make(map[uint32]bool)
	var idStrs []string
	for _, id := range ids {
		if !seen[id] && id > 0 {
			seen[id] = true
			idStrs = append(idStrs, strconv.Itoa(int(id)))
		}
	}
	if len(idStrs) == 0 {
		return nil
	}
	idRange := strings.Join(idStrs, ",")
	encTo := encodeModifiedUTF7(decodeModifiedUTF7(toFolder))

	cmdPrefix := ""
	if useUID {
		cmdPrefix = "UID "
	}

	// 尝试执行原生的 IMAP MOVE / UID MOVE 指令 (RFC 6851，QQ 邮箱支持)
	// 仅在服务器明确返回 NO/BAD 时才降级 COPY+STORE+EXPUNGE；若发生网络断连或超时直接报错返回，严防重复搬运或序号偏移误删
	c.setDeadline(imapControlTimeout)
	moveTag := c.nextTag()
	moveCmd := fmt.Sprintf("%s %sMOVE %s \"%s\"\r\n", moveTag, cmdPrefix, idRange, encTo)
	if _, err := c.writer.WriteString(moveCmd); err != nil {
		c.resetConnLocked()
		return fmt.Errorf("%sMOVE 指令写入失败: %w", cmdPrefix, err)
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return fmt.Errorf("%sMOVE 指令刷盘失败: %w", cmdPrefix, err)
	}

	moveSuccess := false
	moveRejected := false
	for {
		c.setDeadline(imapControlTimeout)
		line, rErr := c.reader.ReadLine()
		if rErr != nil {
			c.resetConnLocked()
			return fmt.Errorf("%sMOVE 读取响应超时或断连: %w", cmdPrefix, rErr)
		}
		if strings.HasPrefix(line, moveTag+" OK") {
			moveSuccess = true
			break
		}
		if strings.HasPrefix(line, moveTag+" NO") || strings.HasPrefix(line, moveTag+" BAD") {
			moveRejected = true
			break
		}
	}
	if moveSuccess {
		c.selectedFolder = "" // 移走邮件后序号集合已变化，强制下次操作重新 SELECT 刷新快照
		c.log(LogLevelInfo, fmt.Sprintf("已移动 %d 封邮件至 [%s]", len(idStrs), toFolder))
		return nil
	}
	if !moveRejected {
		return fmt.Errorf("%sMOVE 未获得明确确认", cmdPrefix)
	}

	// 降级模式：仅在服务器不支持 MOVE / UID MOVE (明确返回 NO/BAD) 时执行 COPY + 标记删除 + EXPUNGE
	c.setDeadline(imapControlTimeout)
	copyTag := c.nextTag()
	copyCmd := fmt.Sprintf("%s %sCOPY %s \"%s\"\r\n", copyTag, cmdPrefix, idRange, encTo)
	if _, err := c.writer.WriteString(copyCmd); err != nil {
		c.resetConnLocked()
		return err
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return err
	}
	for {
		c.setDeadline(imapControlTimeout)
		line, err := c.reader.ReadLine()
		if err != nil {
			c.resetConnLocked()
			return err
		}
		if strings.HasPrefix(line, copyTag+" OK") {
			break
		}
		if strings.HasPrefix(line, copyTag+" NO") || strings.HasPrefix(line, copyTag+" BAD") {
			return fmt.Errorf("%sCOPY 邮件至目标文件夹失败: %s", cmdPrefix, line)
		}
	}

	// 标记原邮件删除并物理清除
	c.setDeadline(imapControlTimeout)
	delTag := c.nextTag()
	if _, err := c.writer.WriteString(fmt.Sprintf("%s %sSTORE %s +FLAGS (\\Deleted)\r\n", delTag, cmdPrefix, idRange)); err != nil {
		c.resetConnLocked()
		return fmt.Errorf("MOVE 降级标记原邮件删除写入失败: %w", err)
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return fmt.Errorf("MOVE 降级标记原邮件删除刷盘失败: %w", err)
	}
	for {
		c.setDeadline(imapControlTimeout)
		line, err := c.reader.ReadLine()
		if err != nil {
			c.resetConnLocked()
			return fmt.Errorf("MOVE 降级标记删除读取失败: %w", err)
		}
		if strings.HasPrefix(line, delTag+" OK") {
			break
		}
		if strings.HasPrefix(line, delTag+" NO") || strings.HasPrefix(line, delTag+" BAD") {
			return fmt.Errorf("MOVE 降级标记删除被拒: %s", line)
		}
	}

	c.setDeadline(imapControlTimeout)
	expTag := c.nextTag()
	if _, err := c.writer.WriteString(fmt.Sprintf("%s EXPUNGE\r\n", expTag)); err != nil {
		c.resetConnLocked()
		return fmt.Errorf("MOVE 降级 EXPUNGE 写入失败: %w", err)
	}
	if err := c.writer.Flush(); err != nil {
		c.resetConnLocked()
		return fmt.Errorf("MOVE 降级 EXPUNGE 刷盘失败: %w", err)
	}
	for {
		c.setDeadline(imapControlTimeout)
		line, err := c.reader.ReadLine()
		if err != nil {
			c.resetConnLocked()
			return fmt.Errorf("MOVE 降级 EXPUNGE 读取失败: %w", err)
		}
		if strings.HasPrefix(line, expTag+" OK") {
			break
		}
		if strings.HasPrefix(line, expTag+" NO") || strings.HasPrefix(line, expTag+" BAD") {
			return fmt.Errorf("MOVE 降级 EXPUNGE 被拒: %s", line)
		}
	}

	c.selectedFolder = "" // 清除选区缓存，保证后续操作刷新最新快照
	c.log(LogLevelInfo, fmt.Sprintf("已转移 %d 封邮件至 [%s]", len(idStrs), toFolder))
	return nil
}

var ErrIMAPPartEmpty = errors.New("邮件部件内容为空或不存在")

// FetchMessagePart 精准按部件拉取邮件数据 (如 part="1" 仅拉取 10KB 缩略图正文，完全不读 50MB 附件)
func (c *IMAPClient) FetchMessagePart(seq uint32, part string) ([]byte, error) {
	return c.fetchMessagePartInternal(seq, part, false, 16)
}

// FetchMessagePartWithRetries 按序号拉取邮件部件，并限制最大重试次数（适合缩略图等轻任务）
func (c *IMAPClient) FetchMessagePartWithRetries(seq uint32, part string, maxAttempts int) ([]byte, error) {
	return c.fetchMessagePartInternal(seq, part, false, maxAttempts)
}

// FetchMessagePartByUIDWithRetries 按不可变 UID 精准拉取邮件部件（免疫后台 EXPUNGE 导致的序号偏移）
func (c *IMAPClient) FetchMessagePartByUIDWithRetries(uid uint32, part string, maxAttempts int) ([]byte, error) {
	return c.fetchMessagePartInternal(uid, part, true, maxAttempts)
}

func (c *IMAPClient) fetchMessagePartInternal(id uint32, part string, useUID bool, maxAttempts int) ([]byte, error) {
	if c.interrupted.Load() {
		return nil, ErrInterrupted
	}
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	cmdPrefix := ""
	idKind := "seq"
	if useUID {
		cmdPrefix = "UID "
		idKind = "uid"
	}

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if c.interrupted.Load() {
			return nil, ErrInterrupted
		}
		if c.conn == nil || !c.connected || c.writer == nil || c.reader == nil {
			if err := c.connectInternal(); err != nil {
				return nil, err
			}
			if c.folder != "" {
				if err := c.selectFolderOnlyInternal(c.folder); err != nil {
					return nil, err
				}
			}
		}

		if c.folder == "" {
			configLock.RLock()
			sf := GlobalConfig.StorageFolder
			configLock.RUnlock()
			if sf != "" {
				c.folder = sf
				if err := c.selectFolderOnlyInternal(c.folder); err != nil {
					return nil, err
				}
			}
		}

		c.setDeadline(imapControlTimeout)
		tag := c.nextTag()
		cmd := fmt.Sprintf("%s %sFETCH %d BODY.PEEK[%s]\r\n", tag, cmdPrefix, id, part)
		if _, err := c.writer.WriteString(cmd); err != nil {
			c.resetConnLocked()
			if attempt < maxAttempts {
				time.Sleep(getIMAPBackoff(attempt))
			}
			continue
		}
		if err := c.writer.Flush(); err != nil {
			c.resetConnLocked()
			if attempt < maxAttempts {
				time.Sleep(getIMAPBackoff(attempt))
			}
			continue
		}

		var data []byte
		fetchErr := false

		for {
			c.setDeadline(imapControlTimeout)
			line, err := c.reader.ReadLine()
			if err != nil {
				c.resetConnLocked()
				fetchErr = true
				break
			}
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, tag+" OK") {
				c.lastActive = time.Now()
				break
			}
			if strings.HasPrefix(trimmed, tag+" NO") || strings.HasPrefix(trimmed, tag+" BAD") {
				return nil, fmt.Errorf("IMAP %sFETCH 部件拒绝: %s", cmdPrefix, trimmed)
			}

			if strings.HasPrefix(trimmed, "* ") && strings.Contains(strings.ToUpper(trimmed), " FETCH ") {
				if sz, ok := parseIMAPLiteralSize(trimmed); ok && sz > 0 {
					c.setDeadline(imapTransferTimeout)
					data = make([]byte, sz)
					_, rErr := io.ReadFull(c.reader.R, data)
					if rErr != nil {
						c.resetConnLocked()
						fetchErr = true
						break
					}
				}
			}
		}

		if !fetchErr {
			if len(data) > 0 {
				return data, nil
			}
			return nil, fmt.Errorf("%w (%s=%d, part=%s)", ErrIMAPPartEmpty, idKind, id, part)
		}
		if c.interrupted.Load() {
			return nil, ErrInterrupted
		}
		if attempt < maxAttempts {
			backoff := getIMAPBackoff(attempt)
			c.log(LogLevelWarn, fmt.Sprintf("拉取部件(%s=%d, part=%s)异常，%v 后重试 (%d/%d)", idKind, id, part, backoff, attempt, maxAttempts))
			time.Sleep(backoff)
			_ = c.connectInternal()
			if c.folder != "" {
				_ = c.selectFolderOnlyInternal(c.folder)
			}
		}
	}
	return nil, fmt.Errorf("未能拉取邮件部件数据 (%s=%d, part=%s)，已重试 %d 次", idKind, id, part, maxAttempts)
}
