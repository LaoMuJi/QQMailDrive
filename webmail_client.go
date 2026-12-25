package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/bits"
	"math/rand"
	"net/http"
	"net/http/cookiejar"
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	webmailControlTimeout  = 30 * time.Second
	webmailTransferTimeout = 5 * time.Minute
)

var (
	ptuiCBRegex     = regexp.MustCompile(`ptuiCB\('(\d+)',\s*'(\d+)',\s*'([^']*)',\s*'([^']*)',\s*'([^']*)'`)
	webmailSidRegex = regexp.MustCompile(`[?&"\']sid=([a-zA-Z0-9_\-]{16,40})`)
)

func (w *WebmailClient) handleRetCode(ret int) {
	if ret == -20002 {
		w.ClearSession()
	}
}

func marshalWebmailAttachJSON(name, fileID string) string {
	b, err := json.Marshal(struct {
		Name   string `json:"name"`
		FileID string `json:"fileid"`
	}{
		Name:   name,
		FileID: fileID,
	})
	if err != nil {
		return "{}"
	}
	return string(b)
}

func formatWebmailAddr(nick, email string) string {
	cleanEmail := strings.TrimSpace(email)
	cleanNick := SanitizeUserNick(nick)
	if cleanNick == "" {
		return fmt.Sprintf("<%s>", cleanEmail)
	}
	return (&mail.Address{Name: cleanNick, Address: cleanEmail}).String()
}

// parseChunkPartIndexFromSubject 严格按 QMD 管道分段解析分片序号（要求完整匹配 "pIdx-tot" 或 "pIdx/tot"，杜绝 UUID 等数字前缀误解析）
func parseChunkPartIndexFromSubject(subject string) (int, bool) {
	parts := strings.Split(subject, "|")
	parseSeg := func(seg string) (int, bool) {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			return 0, false
		}
		sep := "-"
		if !strings.Contains(seg, "-") {
			if strings.Contains(seg, "/") {
				sep = "/"
			} else {
				return 0, false
			}
		}
		lr := strings.Split(seg, sep)
		if len(lr) != 2 {
			return 0, false
		}
		pIdx, err1 := strconv.Atoi(lr[0])
		tot, err2 := strconv.Atoi(lr[1])
		if err1 != nil || err2 != nil || pIdx < 1 || tot < pIdx {
			return 0, false
		}
		return pIdx, true
	}

	// 优先检查标准槽位：[QMD:DATA]|fid|hash|p-t|... (槽位 3) 或 [QMD:SHARE:DATA]|sid|p-t|... (槽位 2)
	if strings.HasPrefix(subject, "[QMD:DATA]|") && len(parts) >= 4 {
		if idx, ok := parseSeg(parts[3]); ok {
			return idx, true
		}
		if idx, ok := parseSeg(parts[2]); ok {
			return idx, true
		}
	}
	if strings.HasPrefix(subject, "[QMD:SHARE:DATA]|") && len(parts) >= 3 {
		if idx, ok := parseSeg(parts[2]); ok {
			return idx, true
		}
	}
	// 兼容旧版变体：跳过 prefix 与 fid/sid 段（索引 0、1），仅接受严格 "数字-数字" / "数字/数字" 完整段
	for i := 2; i < len(parts); i++ {
		if idx, ok := parseSeg(parts[i]); ok {
			return idx, true
		}
	}
	return 0, false
}

// PersistedCookie 单个可持久化的 HTTP Cookie（完整保留来源 URL、域名、路径、过期时间与安全属性）
type PersistedCookie struct {
	URL      string `json:"url"`
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain,omitempty"`
	Path     string `json:"path,omitempty"`
	Expires  int64  `json:"expires,omitempty"` // Unix 秒，0 表示会话级 Cookie
	Secure   bool   `json:"secure,omitempty"`
	HttpOnly bool   `json:"http_only,omitempty"`
}

// PersistedWebmailSession 存入云端 [QMD:SESSION] 的完整 Webmail 会话载荷（向后兼容旧版纯 sid 文本）
type PersistedWebmailSession struct {
	Version int               `json:"version"`
	Sid     string            `json:"sid"`
	Email   string            `json:"email,omitempty"`
	Cookies []PersistedCookie `json:"cookies,omitempty"`
	SavedAt int64             `json:"saved_at,omitempty"`
}

// SidCheckStatus 表示向腾讯官方探活接口校验会话的结果分类
type SidCheckStatus int

const (
	SidCheckValid     SidCheckStatus = iota // HTTP 200 且 head.ret == 0
	SidCheckExpired                         // 腾讯明确返回登录失效/未授权
	SidCheckTransient                       // 网络超时/5xx/频控等临时异常，不可误删云端凭证
)

// trackingCookieJar 线程安全包装标准库 cookiejar.Jar，完整记录每次 Set-Cookie 元数据用于跨重启持久化
type trackingCookieJar struct {
	mu      sync.RWMutex
	inner   *cookiejar.Jar
	records map[string]PersistedCookie
}

func newTrackingCookieJar() *trackingCookieJar {
	j, _ := cookiejar.New(nil)
	return &trackingCookieJar{
		inner:   j,
		records: make(map[string]PersistedCookie),
	}
}

func cookieRecordKey(u *url.URL, c *http.Cookie) (key string, recURL string, domain string, path string) {
	domain = strings.TrimSpace(c.Domain)
	keyDomain := domain
	if keyDomain == "" && u != nil {
		keyDomain = u.Hostname()
	}
	path = strings.TrimSpace(c.Path)
	if path == "" {
		path = "/"
	}
	host := ""
	scheme := "https"
	if u != nil {
		host = u.Host
		if u.Scheme != "" {
			scheme = u.Scheme
		}
	}
	if host == "" {
		host = strings.TrimPrefix(keyDomain, ".")
	}
	recURL = fmt.Sprintf("%s://%s%s", scheme, host, path)
	hostFlag := "d"
	if domain == "" {
		hostFlag = "h"
	}
	key = hostFlag + "|" + strings.ToLower(strings.TrimPrefix(keyDomain, ".")) + "|" + path + "|" + c.Name
	return key, recURL, domain, path
}

func (j *trackingCookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if j == nil || u == nil || len(cookies) == 0 {
		return
	}
	now := time.Now()
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.inner == nil {
		j.inner, _ = cookiejar.New(nil)
	}
	if j.records == nil {
		j.records = make(map[string]PersistedCookie)
	}
	j.inner.SetCookies(u, cookies)
	for _, c := range cookies {
		if c == nil || strings.TrimSpace(c.Name) == "" {
			continue
		}
		key, recURL, domain, path := cookieRecordKey(u, c)
		if c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(now)) {
			delete(j.records, key)
			continue
		}
		var exp int64
		if c.MaxAge > 0 {
			exp = now.Add(time.Duration(c.MaxAge) * time.Second).Unix()
		} else if !c.Expires.IsZero() {
			exp = c.Expires.Unix()
		}
		j.records[key] = PersistedCookie{
			URL:      recURL,
			Name:     c.Name,
			Value:    c.Value,
			Domain:   domain,
			Path:     path,
			Expires:  exp,
			Secure:   c.Secure,
			HttpOnly: c.HttpOnly,
		}
	}
}

func (j *trackingCookieJar) Cookies(u *url.URL) []*http.Cookie {
	if j == nil || u == nil {
		return nil
	}
	j.mu.RLock()
	defer j.mu.RUnlock()
	if j.inner == nil {
		return nil
	}
	return j.inner.Cookies(u)
}

func (j *trackingCookieJar) ExportCookies() []PersistedCookie {
	if j == nil {
		return nil
	}
	now := time.Now().Unix()
	j.mu.RLock()
	defer j.mu.RUnlock()
	out := make([]PersistedCookie, 0, len(j.records))
	for _, rec := range j.records {
		if strings.TrimSpace(rec.Name) == "" {
			continue
		}
		if rec.Expires > 0 && rec.Expires <= now {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, k int) bool {
		if out[i].Domain != out[k].Domain {
			return out[i].Domain < out[k].Domain
		}
		if out[i].Path != out[k].Path {
			return out[i].Path < out[k].Path
		}
		return out[i].Name < out[k].Name
	})
	return out
}

func (j *trackingCookieJar) ImportCookies(list []PersistedCookie) int {
	if j == nil || len(list) == 0 {
		return 0
	}
	now := time.Now().Unix()
	imported := 0
	for _, rec := range list {
		if strings.TrimSpace(rec.Name) == "" {
			continue
		}
		if rec.Expires > 0 && rec.Expires <= now {
			continue
		}
		rawURL := strings.TrimSpace(rec.URL)
		if rawURL == "" {
			host := strings.TrimPrefix(strings.TrimSpace(rec.Domain), ".")
			if host == "" {
				host = "wx.mail.qq.com"
			}
			p := rec.Path
			if p == "" {
				p = "/"
			}
			rawURL = "https://" + host + p
		}
		u, err := url.Parse(rawURL)
		if err != nil || u.Host == "" {
			continue
		}
		hc := &http.Cookie{
			Name:     rec.Name,
			Value:    rec.Value,
			Domain:   rec.Domain,
			Path:     rec.Path,
			Secure:   rec.Secure,
			HttpOnly: rec.HttpOnly,
		}
		if hc.Path == "" {
			hc.Path = "/"
		}
		if rec.Expires > 0 {
			hc.Expires = time.Unix(rec.Expires, 0)
		}
		j.SetCookies(u, []*http.Cookie{hc})
		imported++
	}
	return imported
}

func (j *trackingCookieJar) Reset() {
	if j == nil {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.inner, _ = cookiejar.New(nil)
	j.records = make(map[string]PersistedCookie)
}

func (j *trackingCookieJar) ReplaceFrom(src *trackingCookieJar) {
	if j == nil {
		return
	}
	exported := src.ExportCookies()
	// 先在锁外构建完整的新 CookieJar，再在单次锁内原子替换，彻底消除并发请求看到空/半残 Jar 的窗口
	tmp := newTrackingCookieJar()
	tmp.ImportCookies(exported)

	j.mu.Lock()
	j.inner = tmp.inner
	j.records = tmp.records
	j.mu.Unlock()
}

// ParsePersistedSessionPayload 解析云端 [QMD:SESSION] 解密后的明文载荷（兼容新版 JSON 与旧版纯 sid 文本）
func ParsePersistedSessionPayload(plainBytes []byte) (*PersistedWebmailSession, error) {
	trimmed := strings.TrimSpace(string(plainBytes))
	if trimmed == "" {
		return nil, fmt.Errorf("云端会话内容为空")
	}
	if strings.HasPrefix(trimmed, "{") {
		var sess PersistedWebmailSession
		if err := json.Unmarshal([]byte(trimmed), &sess); err != nil {
			return nil, fmt.Errorf("解析云端会话 JSON 失败: %w", err)
		}
		sess.Sid = strings.TrimSpace(sess.Sid)
		sess.Email = strings.TrimSpace(sess.Email)
		if sess.Sid == "" || sess.Sid == "getUrlParam" || len(sess.Sid) < 15 {
			return nil, fmt.Errorf("云端解析出的 sid 无效")
		}
		if sess.Version <= 0 {
			sess.Version = 2
		}
		return &sess, nil
	}
	if trimmed == "getUrlParam" || len(trimmed) < 15 {
		return nil, fmt.Errorf("云端解析出的 sid 无效")
	}
	return &PersistedWebmailSession{
		Version: 1,
		Sid:     trimmed,
	}, nil
}

// MarshalPersistedSessionPayload 序列化完整 Webmail 会话载荷
func MarshalPersistedSessionPayload(sess PersistedWebmailSession) ([]byte, error) {
	sess.Sid = strings.TrimSpace(sess.Sid)
	if sess.Sid == "" || sess.Sid == "getUrlParam" || len(sess.Sid) < 15 {
		return nil, fmt.Errorf("无效 sid")
	}
	if sess.Version <= 0 {
		sess.Version = 2
	}
	if sess.SavedAt <= 0 {
		sess.SavedAt = time.Now().Unix()
	}
	return json.Marshal(sess)
}

// WebmailSession 保存通过扫码获得的网页版 Session 与 Cookie
type WebmailSession struct {
	Uin        string            `json:"uin"`
	Email      string            `json:"email,omitempty"`
	Sid        string            `json:"sid"`
	Cookies    map[string]string `json:"cookies"`
	ExpiresAt  int64             `json:"expires_at"`
	IsLoggedIn bool              `json:"is_logged_in"`
}

// WebmailClient 负责对接新版 QQ 邮箱网页版 (wx.mail.qq.com / ptlogin2 / 微信扫码)
type WebmailClient struct {
	client       *http.Client
	jar          *trackingCookieJar
	session      WebmailSession
	invalidSid   string
	qmdFolderMap map[string]string
	isChecking   bool
	baseURL      string // 默认 https://wx.mail.qq.com，测试可覆写
	persistWg          sync.WaitGroup
	qrCheckMu          sync.Mutex
	lastConfirmedQRSig string
	mu                 sync.RWMutex
	sendMu       sync.Mutex
	lastSendAt   time.Time
}

const minWebmailSendInterval = 1000 * time.Millisecond

// lockSendSlot 对 Webmail 发信投递阶段进行串行错峰（附件直传本身保持全并发），避免多路同时发信撞上 -20003 频控
func (w *WebmailClient) lockSendSlot(minInterval time.Duration) func() {
	w.sendMu.Lock()
	if minInterval > 0 && !w.lastSendAt.IsZero() {
		if wait := minInterval - time.Since(w.lastSendAt); wait > 0 {
			time.Sleep(wait)
		}
	}
	return func() {
		w.lastSendAt = time.Now()
		w.sendMu.Unlock()
	}
}

// getWebmailUploadRetryBackoff HTTP 协同上传分片入库 -20003 频控退避：800ms → 1.6s → 2.4s → 3.2s
func getWebmailUploadRetryBackoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	return time.Duration(attempt) * 800 * time.Millisecond
}

var GlobalWebmailClient *WebmailClient

func newWebmailClient() *WebmailClient {
	jar := newTrackingCookieJar()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DisableKeepAlives = false
	tr.MaxIdleConnsPerHost = 30
	tr.ResponseHeaderTimeout = 30 * time.Second
	return &WebmailClient{
		jar: jar,
		client: &http.Client{
			Transport: tr,
			Jar:       jar,
			Timeout:   0, // 不设客户端总死限，保障 50MB 大文件流式传输；单个元数据请求各自使用 context 超时 + Transport 响应头超时
		},
		qmdFolderMap: make(map[string]string),
		isChecking:   false,
		baseURL:      "https://wx.mail.qq.com",
	}
}

func init() {
	GlobalWebmailClient = newWebmailClient()
}

func (w *WebmailClient) apiBaseURL() string {
	if w != nil && strings.TrimSpace(w.baseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(w.baseURL), "/")
	}
	return "https://wx.mail.qq.com"
}

// applyFallbackSidCookies 仅在 CookieJar 尚未持有对应名称 Cookie 时补充 sid 回退 Cookie，避免覆盖腾讯真实下发的 qm_sid 等凭证
func applyFallbackSidCookies(req *http.Request, jar http.CookieJar, sid string) {
	if req == nil || strings.TrimSpace(sid) == "" {
		return
	}
	existing := make(map[string]bool)
	if jar != nil && req.URL != nil {
		for _, c := range jar.Cookies(req.URL) {
			if c != nil && c.Name != "" {
				existing[c.Name] = true
			}
		}
	}
	for _, name := range []string{"xm_sid", "sid", "qm_sid"} {
		if !existing[name] {
			req.AddCookie(&http.Cookie{Name: name, Value: sid})
		}
	}
}

func ensureSidFallbackCookiesInJar(jar *trackingCookieJar, baseURL, sid string) {
	if jar == nil || strings.TrimSpace(sid) == "" {
		return
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return
	}
	existing := make(map[string]bool)
	for _, c := range jar.Cookies(u) {
		if c != nil && c.Name != "" {
			existing[c.Name] = true
		}
	}
	var toSet []*http.Cookie
	for _, name := range []string{"xm_sid", "sid", "qm_sid"} {
		if !existing[name] {
			toSet = append(toSet, &http.Cookie{
				Name:   name,
				Value:  sid,
				Path:   "/",
				Domain: u.Hostname(),
			})
		}
	}
	if len(toSet) > 0 {
		jar.SetCookies(u, toSet)
	}
}

func (w *WebmailClient) WaitForPendingSaves(timeout time.Duration) {
	if w == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		w.persistWg.Wait()
		close(done)
	}()
	if timeout <= 0 {
		<-done
		return
	}
	select {
	case <-done:
	case <-time.After(timeout):
		w.LogWarn("等待云端 Webmail 会话保存超时 (%v)", timeout)
	}
}

func (w *WebmailClient) SetChecking(checking bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.isChecking = checking
}

func (w *WebmailClient) IsChecking() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.isChecking
}

// hash33 腾讯 ptlogin2 标准 qrsig 签名算法
func hash33(str string) int64 {
	var hash int64 = 0
	for i := 0; i < len(str); i++ {
		hash += (hash << 5) + int64(str[i])
	}
	return 2147483647 & hash
}

// QRLoginContext 扫码会话上下文 (同时支持手机 QQ 与 微信)
type QRLoginContext struct {
	QRSig     string `json:"qrsig"`
	UUID      string `json:"uuid"`
	QRCodeB64 string `json:"qr_code_b64"`
	CreatedAt int64  `json:"created_at"`
	Type      string `json:"type"` // "qq" 或 "wx"
}

// GetQQLoginQRCode 拉取手机 QQ 官方邮箱专用扫码二维码 (appid=522005705, daid=4)
func (w *WebmailClient) GetQQLoginQRCode() (*QRLoginContext, error) {
	w.qrCheckMu.Lock()
	if !w.IsSessionValid() && w.jar != nil {
		w.jar.Reset()
	}
	w.qrCheckMu.Unlock()

	randVal := fmt.Sprintf("%.16f", rand.Float64())
	qrURL := fmt.Sprintf("https://ssl.ptlogin2.qq.com/ptqrshow?appid=522005705&e=2&l=M&s=3&d=72&v=4&t=%s&daid=4", randVal)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", qrURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Referer", "https://xui.ptlogin2.qq.com/")

	resp, err := w.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("拉取 QQ 二维码失败: %w", err)
	}
	defer resp.Body.Close()

	var qrsig string
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "qrsig" {
			qrsig = cookie.Value
			break
		}
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取 QQ 二维码失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(qrsig) == "" || len(bodyBytes) == 0 {
		return nil, fmt.Errorf("腾讯未返回有效的二维码凭证 (HTTP %d, qrsig=%v)", resp.StatusCode, strings.TrimSpace(qrsig) != "")
	}

	b64Image := "data:image/png;base64," + base64.StdEncoding.EncodeToString(bodyBytes)

	resCtx := &QRLoginContext{
		QRSig:     qrsig,
		QRCodeB64: b64Image,
		CreatedAt: time.Now().Unix(),
		Type:      "qq",
	}

	return resCtx, nil
}

// GetWebmailUserInfo 获取当前 sid 对应的 QQ 邮箱账号与 UIN (用于防乱扫串号校验)
func (w *WebmailClient) GetWebmailUserInfo(sid string) (email string, uin int64, err error) {
	return w.getWebmailUserInfoWithJar(sid, w.jar)
}

func (w *WebmailClient) getWebmailUserInfoWithJar(sid string, jar http.CookieJar) (email string, uin int64, err error) {
	cleanSid := strings.TrimSpace(sid)
	if cleanSid == "" || cleanSid == "getUrlParam" || len(cleanSid) < 15 {
		return "", 0, fmt.Errorf("无效 sid")
	}

	base := w.apiBaseURL()
	homeURL := base + "/home/home"
	formData := url.Values{}
	formData.Set("language", "zh")
	formData.Set("r", fmt.Sprintf("%d", time.Now().UnixNano()/1e6))
	formData.Set("sid", cleanSid)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "POST", homeURL, strings.NewReader(formData.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Referer", base+"/")
	req.Header.Set("Origin", base)
	applyFallbackSidCookies(req, jar, cleanSid)

	httpCli := w.client
	if jar != nil && (w.client == nil || jar != w.client.Jar) {
		var tr http.RoundTripper
		if w.client != nil {
			tr = w.client.Transport
		}
		httpCli = &http.Client{Transport: tr, Jar: jar}
	}

	resp, err := httpCli.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(resp.Body)
	var homeResp struct {
		Head struct {
			Ret int    `json:"ret"`
			Msg string `json:"msg"`
		} `json:"head"`
		Body struct {
			Email string      `json:"email"`
			Uin   interface{} `json:"uin"`
		} `json:"body"`
	}

	if err := json.Unmarshal(bodyBytes, &homeResp); err != nil {
		return "", 0, err
	}
	if homeResp.Head.Ret != 0 {
		return "", 0, fmt.Errorf("腾讯返回: ret=%d, msg=%s", homeResp.Head.Ret, homeResp.Head.Msg)
	}

	var parsedUIN int64
	switch v := homeResp.Body.Uin.(type) {
	case float64:
		parsedUIN = int64(v)
	case string:
		parsedUIN, _ = strconv.ParseInt(v, 10, 64)
	}

	return strings.TrimSpace(homeResp.Body.Email), parsedUIN, nil
}

// CheckSidStatus 向腾讯官方 /list/folderlist 发起真实探活，并区分“有效 / 明确过期 / 临时网络异常”
func (w *WebmailClient) CheckSidStatus(sid string) (SidCheckStatus, int, string) {
	return w.checkSidStatusWithJar(sid, w.jar)
}

func (w *WebmailClient) checkSidStatusWithJar(sid string, jar http.CookieJar) (SidCheckStatus, int, string) {
	cleanSid := strings.TrimSpace(sid)
	if cleanSid == "" || cleanSid == "getUrlParam" || len(cleanSid) < 15 {
		return SidCheckExpired, -1, "无效 sid"
	}

	base := w.apiBaseURL()
	folderURL := base + "/list/folderlist"
	formData := url.Values{}
	formData.Set("language", "zh")
	formData.Set("r", fmt.Sprintf("%d", time.Now().UnixNano()/1e6))
	formData.Set("sid", cleanSid)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "POST", folderURL, strings.NewReader(formData.Encode()))
	if err != nil {
		w.LogError("SID 探活请求构造失败: %v", err)
		return SidCheckTransient, 0, err.Error()
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Referer", base+"/")
	req.Header.Set("Origin", base)
	applyFallbackSidCookies(req, jar, cleanSid)

	httpCli := w.client
	if jar != nil && (w.client == nil || jar != w.client.Jar) {
		var tr http.RoundTripper
		if w.client != nil {
			tr = w.client.Transport
		}
		httpCli = &http.Client{Transport: tr, Jar: jar}
	}

	resp, err := httpCli.Do(req)
	if err != nil {
		w.LogWarn("SID 探活网络异常（保留会话待重试）: %v", err)
		return SidCheckTransient, 0, err.Error()
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(resp.Body)

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		w.LogError("SID 探活未授权 (HTTP %d)", resp.StatusCode)
		return SidCheckExpired, resp.StatusCode, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		w.LogWarn("SID 探活 HTTP %d（视为临时异常，不清理云端会话）", resp.StatusCode)
		return SidCheckTransient, resp.StatusCode, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}

	var res struct {
		Head struct {
			Ret int    `json:"ret"`
			Msg string `json:"msg"`
		} `json:"head"`
	}
	if err := json.Unmarshal(bodyBytes, &res); err != nil {
		bodyStr := string(bodyBytes)
		lower := strings.ToLower(bodyStr)
		preview := bodyStr
		if len(preview) > 120 {
			preview = preview[:120]
		}
		if strings.Contains(lower, "ptlogin") || strings.Contains(lower, "loginpage") || strings.Contains(lower, "cgi-bin/login") {
			w.LogError("SID 探活被重定向至登录页 (HTTP %d): %s", resp.StatusCode, preview)
			return SidCheckExpired, -20002, "跳转登录页"
		}
		w.LogWarn("SID 探活响应非 JSON (HTTP %d，视为临时异常): %s", resp.StatusCode, preview)
		return SidCheckTransient, 0, "响应解析失败"
	}
	if res.Head.Ret == 0 {
		w.LogDebug("Webmail 会话有效")
		return SidCheckValid, 0, ""
	}
	if res.Head.Ret == -20003 {
		w.LogWarn("SID 探活触发频控 (Ret=-20003，视为临时异常，不清理云端会话)")
		return SidCheckTransient, res.Head.Ret, res.Head.Msg
	}
	w.LogError("SID 已失效 (Ret=%d, Msg=%s)", res.Head.Ret, res.Head.Msg)
	return SidCheckExpired, res.Head.Ret, res.Head.Msg
}

// CheckSidActive 主动向腾讯官方 /list/folderlist 进行毫秒级保活探活 (真实 CGI 探活，100% 权威可靠)
func (w *WebmailClient) CheckSidActive(sid string) bool {
	status, _, _ := w.CheckSidStatus(sid)
	return status == SidCheckValid
}

// CheckQRLoginStatus 检查手机 QQ 扫码认证状态
func (w *WebmailClient) CheckQRLoginStatus(qrsig string) (code int, sid string, tipMsg string, err error) {
	defer func() {
		if r := recover(); r != nil {
			code = -1
			tipMsg = fmt.Sprintf("QQ 扫码处理异常: %v", r)
			err = fmt.Errorf("panic: %v", r)
		}
	}()

	if qrsig == "" {
		return -1, "", "qrsig 为空", fmt.Errorf("qrsig 为空")
	}

	w.qrCheckMu.Lock()
	defer w.qrCheckMu.Unlock()

	// 防前端 1.8s 轮询并发重入：若同一 qrsig 已在上一轮完成登录且当前会话有效，直接返回成功避免二次请求 ptqrlogin 误报 65
	w.mu.RLock()
	confirmedSig := w.lastConfirmedQRSig
	w.mu.RUnlock()
	if confirmedSig != "" && confirmedSig == qrsig && w.IsSessionValid() {
		sess := w.GetSession()
		return 0, sess.Sid, "手机 QQ 扫码成功，账号校验一致，已就绪云端秒发！", nil
	}

	ptbkn := hash33(qrsig)
	u1 := "https%3A%2F%2Fmail.qq.com%2Fcgi-bin%2Flogin%3Fvt%3Dpassport%26vm%3Dwpt%26ft%3Dloginpage%26target%3D"
	pollURL := fmt.Sprintf("https://ssl.ptlogin2.qq.com/ptqrlogin?u1=%s&ptqrtoken=%d&ptredirect=0&h=1&t=1&g=1&from_ui=1&ptlang=2052&action=0-0-%d&js_ver=240321&js_type=1&login_sig=&pt_uistyle=40&aid=522005705&daid=4&has_onekey=1", u1, ptbkn, time.Now().UnixNano()/1e6)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", pollURL, nil)
	if err != nil {
		return -1, "", "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Referer", "https://xui.ptlogin2.qq.com/")
	req.Header.Set("Cookie", fmt.Sprintf("qrsig=%s", qrsig))

	resp, err := w.client.Do(req)
	if err != nil {
		return -1, "", "", err
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(resp.Body)
	respStr := string(bodyBytes)

	matches := ptuiCBRegex.FindStringSubmatch(respStr)
	if len(matches) < 6 {
		return -1, "", respStr, fmt.Errorf("无法解析腾讯登录响应: %s", respStr)
	}

	code, _ = strconv.Atoi(matches[1])
	jumpURL := matches[3]
	tipMsg = matches[5]

	if code == 0 {
		// 使用独立临时 CookieJar 完成跳转换票与账号归属强校验，绝不污染当前活跃会话的 w.jar
		sid, probeJar, err := w.exchangeForMailSessionIsolated(jumpURL, resp.Cookies())
		if err != nil {
			return -1, "", fmt.Sprintf("扫码成功，但在换取邮箱会话时失败: %v", err), err
		}

		// 防乱扫串号强校验：在隔离 probeJar 上核对扫码账号与当前网盘配置账号是否一致 (未通过核验绝不触碰当前活跃会话)
		scannedEmail, _, userErr := w.getWebmailUserInfoWithJar(sid, probeJar)
		if userErr != nil || scannedEmail == "" {
			errMsg := fmt.Sprintf("❌ [安全校验失败] 无法核实扫码账号归属 (%v)，已终止绑定，请重新扫码！", userErr)
			w.LogError(errMsg)
			return -1, "", errMsg, fmt.Errorf("%s", errMsg)
		}

		cfgEmail := GetConfigSnapshot().Email
		targetEmail := strings.ToLower(strings.TrimSpace(cfgEmail))
		actualEmail := strings.ToLower(strings.TrimSpace(scannedEmail))
		if targetEmail != "" && !strings.EqualFold(targetEmail, actualEmail) {
			errMsg := fmt.Sprintf("❌ [安全拦截] 扫码的 QQ 账号 (%s) 与当前网盘配置账号 (%s) 不一致！已自动终止授权，防止串号！请换用当前账号对应的手机 QQ 扫码。", scannedEmail, cfgEmail)
			w.LogError(errMsg)
			return -1, "", errMsg, fmt.Errorf("%s", errMsg)
		}

		// 校验完全一致后，才原子替换全局 CookieJar 并提交会话
		if w.jar != nil && probeJar != nil {
			w.jar.ReplaceFrom(probeJar)
		}
		w.CommitSession(sid, scannedEmail, true)
		w.mu.Lock()
		w.lastConfirmedQRSig = qrsig
		w.mu.Unlock()
		return 0, sid, "手机 QQ 扫码成功，账号校验一致，已就绪云端秒发！", nil
	}

	return code, "", tipMsg, nil
}

// exchangeForMailSessionIsolated 在独立临时 CookieJar 中跟随授权跳转并换取 wx.mail.qq.com 的 sid 与 Cookie，绝不污染全局 w.jar
func (w *WebmailClient) exchangeForMailSessionIsolated(jumpURL string, loginCookies []*http.Cookie) (string, *trackingCookieJar, error) {
	if jumpURL == "" {
		return "", nil, fmt.Errorf("跳转 URL 为空")
	}

	probeJar := newTrackingCookieJar()
	probeClient := &http.Client{
		Transport: w.client.Transport,
		Jar:       probeJar,
		Timeout:   20 * time.Second,
	}

	// 1. 请求跳转 URL 获取授权票据与 Cookie
	req, err := http.NewRequest("GET", jumpURL, nil)
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	for _, c := range loginCookies {
		req.AddCookie(c)
	}

	resp, err := probeClient.Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("请求登录跳转链失败: %w", err)
	}
	defer resp.Body.Close()

	// 优先从 jumpURL 重定向落地 URL 中解析 sid
	sid := ""
	jumpFinalURL := resp.Request.URL.String()
	if u, err := url.Parse(jumpFinalURL); err == nil {
		sid = u.Query().Get("sid")
	}

	// 从跳转响应 Cookies 中提取
	if sid == "" {
		for _, c := range resp.Cookies() {
			if c.Name == "sid" || c.Name == "qm_sid" || c.Name == "xm_sid" {
				sid = c.Value
				break
			}
		}
	}

	// 2. 请求进入 QQ 邮箱 Web 端换取 sid
	mailHomeURL := "https://wx.mail.qq.com/home/index"
	mReq, _ := http.NewRequest("GET", mailHomeURL, nil)
	mReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	mReq.Header.Set("Referer", "https://mail.qq.com/")

	mResp, err := probeClient.Do(mReq)
	if err == nil && mResp != nil {
		defer mResp.Body.Close()
		finalURL := mResp.Request.URL.String()
		if sid == "" {
			if u, err := url.Parse(finalURL); err == nil {
				sid = u.Query().Get("sid")
			}
		}
		if sid == "" {
			for _, c := range mResp.Cookies() {
				if c.Name == "sid" || c.Name == "qm_sid" || c.Name == "xm_sid" {
					sid = c.Value
					break
				}
			}
		}
		if (sid == "" || sid == "getUrlParam" || len(sid) < 15) && mResp.Body != nil {
			body, _ := io.ReadAll(mResp.Body)
			if sm := webmailSidRegex.FindStringSubmatch(string(body)); len(sm) > 1 {
				if sm[1] != "getUrlParam" {
					sid = sm[1]
				}
			}
		}
	}

	// 从隔离 probeJar 中跨域提取
	if sid == "" {
		for _, domain := range []string{"https://wx.mail.qq.com", "https://mail.qq.com", "https://qq.com"} {
			u, _ := url.Parse(domain)
			for _, c := range probeJar.Cookies(u) {
				if (c.Name == "sid" || c.Name == "qm_sid" || c.Name == "xm_sid") && c.Value != "" && c.Value != "getUrlParam" {
					sid = c.Value
					break
				}
			}
			if sid != "" {
				break
			}
		}
	}

	if sid == "" || sid == "getUrlParam" || len(sid) < 15 {
		return "", nil, fmt.Errorf("未能自动提取到真实有效 sid (捕获为: %s)，请直接在已登录网页版的浏览器地址栏复制 sid (形如 zV9xRYwuYnYu1mxqAB9OMAAA)", sid)
	}
	return sid, probeJar, nil
}

func maskSidForLog(sid string) string {
	s := strings.TrimSpace(sid)
	if len(s) <= 8 {
		if s == "" {
			return ""
		}
		return "****"
	}
	return s[:4] + "****" + s[len(s)-4:]
}

// ClearSessionForAccountSwitch 切换账号时重置内存会话与 CookieJar，但不将旧账号有效 sid 写入 invalidSid，保证切回原账号可秒恢复
func (w *WebmailClient) ClearSessionForAccountSwitch() {
	w.mu.Lock()
	w.invalidSid = ""
	w.lastConfirmedQRSig = ""
	w.session = WebmailSession{}
	if w.jar != nil {
		w.jar.Reset()
	}
	w.mu.Unlock()
}

// ClearSession 彻底重置当前内存会话与 CookieJar，杜绝串号拦截或过期失效后残留旧 Cookie
func (w *WebmailClient) ClearSession() {
	w.mu.Lock()
	if w.session.Sid != "" {
		w.invalidSid = w.session.Sid
	}
	w.session = WebmailSession{}
	if w.jar != nil {
		w.jar.Reset()
	}
	w.mu.Unlock()
}

func (w *WebmailClient) GetInvalidSid() string {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.invalidSid
}

// ExportPersistedSession 导出当前内存中的完整 Webmail 会话（sid + 全量登录态 Cookie）
func (w *WebmailClient) ExportPersistedSession() PersistedWebmailSession {
	w.mu.RLock()
	sid := strings.TrimSpace(w.session.Sid)
	email := strings.TrimSpace(w.session.Email)
	jar := w.jar
	w.mu.RUnlock()
	if email == "" {
		configLock.RLock()
		email = strings.TrimSpace(GlobalConfig.Email)
		configLock.RUnlock()
	}
	var cookies []PersistedCookie
	if jar != nil {
		cookies = jar.ExportCookies()
	}
	return PersistedWebmailSession{
		Version: 2,
		Sid:     sid,
		Email:   email,
		Cookies: cookies,
		SavedAt: time.Now().Unix(),
	}
}

func buildSessionCookieMap(cookies []PersistedCookie) map[string]string {
	m := make(map[string]string, len(cookies))
	for _, c := range cookies {
		if c.Name != "" {
			m[c.Name] = c.Value
		}
	}
	return m
}

// RestoreSession 从云端恢复旧版纯 sid 会话令牌（兼容接口）
func (w *WebmailClient) RestoreSession(sid string) bool {
	return w.RestoreSessionData(&PersistedWebmailSession{
		Version: 1,
		Sid:     sid,
	})
}

// RestoreSessionData 从云端完整会话载荷（sid + 全量 Cookie）恢复登录态：先灌入隔离 CookieJar 再向腾讯官方探活
func (w *WebmailClient) RestoreSessionData(sess *PersistedWebmailSession) bool {
	w.SetChecking(true)
	defer w.SetChecking(false)

	if sess == nil {
		return false
	}
	cleanSid := strings.TrimSpace(sess.Sid)
	if cleanSid == "" || cleanSid == "getUrlParam" || len(cleanSid) < 15 {
		return false
	}

	w.mu.RLock()
	isInv := (cleanSid == w.invalidSid)
	w.mu.RUnlock()
	if isInv {
		return false
	}

	configLock.RLock()
	activeEmail := strings.TrimSpace(GlobalConfig.Email)
	configLock.RUnlock()
	var expectedEpoch int64
	if GlobalEngine != nil {
		expectedEpoch = GlobalEngine.AccountEpoch()
	}
	if sess.Email != "" && activeEmail != "" && !strings.EqualFold(strings.TrimSpace(sess.Email), activeEmail) {
		w.LogWarn("云端会话归属账号 (%s) 与当前账号 (%s) 不一致，跳过恢复", sess.Email, activeEmail)
		return false
	}

	// 构造隔离探活 Jar：先完整导入云端保存的登录 Cookie，仅补齐缺失的 sid 回退项，绝不覆盖真实 qm_sid 等凭证
	probeJar := newTrackingCookieJar()
	importedCount := probeJar.ImportCookies(sess.Cookies)
	ensureSidFallbackCookiesInJar(probeJar, w.apiBaseURL(), cleanSid)

	// 权威探活：携带完整 Cookie 向腾讯官方目录 CGI 发起探活
	status, retCode, retMsg := w.checkSidStatusWithJar(cleanSid, probeJar)
	if GlobalEngine != nil && GlobalEngine.AccountEpoch() != expectedEpoch {
		return false
	}
	if status == SidCheckTransient {
		w.LogWarn("云端会话探活遇到临时异常 (ret=%d, msg=%s, cookies=%d)，保留云端凭证待后续重试", retCode, retMsg, importedCount)
		return false
	}
	if status != SidCheckValid {
		w.mu.Lock()
		w.invalidSid = cleanSid
		w.session = WebmailSession{}
		if w.jar != nil {
			w.jar.Reset()
		}
		w.mu.Unlock()

		if GlobalEngine != nil && GlobalEngine.AccountEpoch() == expectedEpoch {
			GlobalEngine.LogError("WEBMAIL", fmt.Sprintf("⚠️ [云端会话已失效] 云端 Webmail sid (%s, cookies=%d) 已在腾讯官方过期 (ret=%d, msg=%s)，自动清理云端过期凭证...", maskSidForLog(cleanSid), importedCount, retCode, retMsg))
			go func(ep int64) {
				if GlobalEngine != nil && GlobalEngine.AccountEpoch() == ep {
					GlobalEngine.DeleteCloudSession()
				}
			}(expectedEpoch)
		}
		return false
	}

	// 探活通过后核验账号归属（仅在明确不匹配时拦截；若 home 接口偶发超时不误杀有效会话）
	verifiedEmail := strings.TrimSpace(sess.Email)
	if scannedEmail, _, uErr := w.getWebmailUserInfoWithJar(cleanSid, probeJar); uErr == nil && scannedEmail != "" {
		if activeEmail != "" && !strings.EqualFold(activeEmail, scannedEmail) {
			w.LogError("云端会话实测账号 (%s) 与当前账号 (%s) 不一致，拒绝恢复并清理错误凭证", scannedEmail, activeEmail)
			w.ClearSession()
			if GlobalEngine != nil && GlobalEngine.AccountEpoch() == expectedEpoch {
				go func(ep int64) {
					if GlobalEngine != nil && GlobalEngine.AccountEpoch() == ep {
						GlobalEngine.DeleteCloudSession()
					}
				}(expectedEpoch)
			}
			return false
		}
		verifiedEmail = scannedEmail
	}

	// 提交前再次确认当前账号未在探活期间切换，杜绝跨账号覆盖 live 会话
	if GlobalEngine != nil && GlobalEngine.AccountEpoch() != expectedEpoch {
		return false
	}
	if curEmail := strings.TrimSpace(GetConfigSnapshot().Email); activeEmail != "" && curEmail != "" && !strings.EqualFold(activeEmail, curEmail) {
		return false
	}

	exportedAfterProbe := probeJar.ExportCookies()
	w.mu.Lock()
	w.invalidSid = ""
	if w.jar != nil {
		w.jar.ReplaceFrom(probeJar)
	}
	w.session = WebmailSession{
		Email:      verifiedEmail,
		Sid:        cleanSid,
		Cookies:    buildSessionCookieMap(exportedAfterProbe),
		ExpiresAt:  time.Now().Add(30 * 24 * time.Hour).Unix(),
		IsLoggedIn: true,
	}
	w.mu.Unlock()

	if GlobalEngine != nil {
		GlobalEngine.LogInfo("WEBMAIL", fmt.Sprintf("✔ [云端会话恢复成功] 成功激活 Webmail sid: %s (导入 Cookie %d 条，探活通过，免扫码极速通道已就绪)", maskSidForLog(cleanSid), len(exportedAfterProbe)))
	}
	return true
}

// CommitSession 提交当前已鉴权的会话与全量 Cookie 至内存，并同步或受控异步写入云端 [QMD:SESSION]
func (w *WebmailClient) CommitSession(sid, verifiedEmail string, syncCloudSave bool) {
	cleanSid := strings.TrimSpace(sid)
	if cleanSid == "getUrlParam" || len(cleanSid) < 15 {
		if GlobalEngine != nil {
			GlobalEngine.LogError("WEBMAIL", fmt.Sprintf("❌ [拦截无效sid] 拒绝设置无效 sid: [%s]！sid 必须是从浏览器地址栏复制的真实 24 位令牌 (如 zV9xRYwuYnYu1mxqAB9OMAAA)", cleanSid))
		}
		return
	}

	email := strings.TrimSpace(verifiedEmail)
	if email == "" {
		configLock.RLock()
		email = strings.TrimSpace(GlobalConfig.Email)
		configLock.RUnlock()
	}

	w.mu.Lock()
	if w.jar != nil {
		ensureSidFallbackCookiesInJar(w.jar, w.apiBaseURL(), cleanSid)
	}
	exportedCookies := []PersistedCookie(nil)
	if w.jar != nil {
		exportedCookies = w.jar.ExportCookies()
	}
	w.invalidSid = ""
	w.session = WebmailSession{
		Email:      email,
		Sid:        cleanSid,
		Cookies:    buildSessionCookieMap(exportedCookies),
		ExpiresAt:  time.Now().Add(30 * 24 * time.Hour).Unix(),
		IsLoggedIn: true,
	}
	w.mu.Unlock()

	persisted := PersistedWebmailSession{
		Version: 2,
		Sid:     cleanSid,
		Email:   email,
		Cookies: exportedCookies,
		SavedAt: time.Now().Unix(),
	}

	if GlobalEngine == nil {
		return
	}

	saveFn := func() {
		if err := GlobalEngine.SaveCloudSessionData(persisted); err != nil {
			GlobalEngine.LogError("WEBMAIL", fmt.Sprintf("⚠️ Webmail 会话同步至云端失败（重启后可能需要重新扫码）: %v", err))
		} else {
			GlobalEngine.LogInfo("WEBMAIL", fmt.Sprintf("✔ [Webmail 会话已绑定并落云] sid=%s (已保存 %d 条 Cookie 至「收到的文件」)", maskSidForLog(cleanSid), len(exportedCookies)))
		}
	}

	if syncCloudSave {
		w.persistWg.Add(1)
		defer w.persistWg.Done()
		saveFn()
	} else {
		w.persistWg.Add(1)
		go func() {
			defer w.persistWg.Done()
			saveFn()
		}()
	}
}

// SetManualSession 支持用户手动录入或从前端传入 sid，纯内存与云端同步，本地零文件留存
func (w *WebmailClient) SetManualSession(sid string) {
	w.CommitSession(sid, "", false)
}

// IsSessionValid 判断当前是否有可用的 Web 登录态
func (w *WebmailClient) IsSessionValid() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.session.IsLoggedIn && w.session.Sid != "" && w.session.Sid != "getUrlParam" && len(w.session.Sid) >= 15 && time.Now().Unix() < w.session.ExpiresAt
}

// GetSession 获取当前会话信息
func (w *WebmailClient) LogDebug(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	if GlobalEngine != nil {
		GlobalEngine.LogDebug("WEBMAIL", msg)
	}
}

// Log 输出运行日志
func (w *WebmailClient) Log(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	if GlobalEngine != nil {
		GlobalEngine.LogInfo("WEBMAIL", msg)
	} else {
		fmt.Printf("[INFO] [WEBMAIL] %s\n", msg)
	}
}

// LogWarn 输出警告级诊断日志
func (w *WebmailClient) LogWarn(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	if GlobalEngine != nil {
		GlobalEngine.LogWarn("WEBMAIL", msg)
	} else {
		fmt.Printf("[WARN] [WEBMAIL] %s\n", msg)
	}
}

// LogError 输出错误级诊断日志
func (w *WebmailClient) LogError(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	if GlobalEngine != nil {
		GlobalEngine.LogError("WEBMAIL", msg)
	} else {
		fmt.Printf("[ERROR] [WEBMAIL] %s\n", msg)
	}
}

func (w *WebmailClient) GetSession() WebmailSession {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.session
}

// FindDirIDByFolderName 根据隔离空间文件夹名称全量递归反查腾讯 Web 端的 dirid (严格对齐抓包 POST 协议)
func (w *WebmailClient) FindDirIDByFolderName(folderName string) (string, error) {
	w.mu.RLock()
	sid := w.session.Sid
	w.mu.RUnlock()

	if sid == "" || sid == "getUrlParam" || len(sid) < 15 {
		w.LogError("Webmail 登录态无效")
		return "", fmt.Errorf("Webmail sid 无效，请重新扫码登录")
	}

	cleanTarget := strings.ToLower(ToDisplayFolder(folderName))
	canonicalTarget := strings.ToLower(ToCanonicalFolder(folderName))

	folderURL := "https://wx.mail.qq.com/list/folderlist"
	formData := url.Values{}
	formData.Set("language", "zh")
	formData.Set("r", fmt.Sprintf("%d", time.Now().UnixNano()/1e6))
	formData.Set("sid", sid)

	w.LogDebug("查询目录列表: %s", folderName)

	reqCtx, reqCancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer reqCancel()
	req, err := http.NewRequestWithContext(reqCtx, "POST", folderURL, strings.NewReader(formData.Encode()))
	if err != nil {
		w.LogError("目录请求构造失败: %v", err)
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Referer", "https://wx.mail.qq.com/")
	req.Header.Set("Origin", "https://wx.mail.qq.com")
	applyFallbackSidCookies(req, w.jar, sid)

	resp, err := w.client.Do(req)
	if err != nil {
		w.LogError("目录请求失败: %v", err)
		return "", err
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(resp.Body)
	w.LogDebug("目录响应: HTTP %d (%d B)", resp.StatusCode, len(bodyBytes))

	if resp.StatusCode != 200 {
		w.LogError("目录响应异常: HTTP %d", resp.StatusCode)
		return "", fmt.Errorf("HTTP 状态码异常: %d", resp.StatusCode)
	}

	var headEnvelope struct {
		Head struct {
			Ret int    `json:"ret"`
			Msg string `json:"msg"`
		} `json:"head"`
	}
	if err := json.Unmarshal(bodyBytes, &headEnvelope); err != nil {
		w.LogError("目录 JSON 解析失败: %v", err)
		return "", fmt.Errorf("目录 JSON 解析失败: %w", err)
	}
	if headEnvelope.Head.Ret != 0 {
		w.handleRetCode(headEnvelope.Head.Ret)
		w.LogError("目录查询被拒: ret=%d, msg=%s", headEnvelope.Head.Ret, headEnvelope.Head.Msg)
		return "", fmt.Errorf("腾讯目录查询返回错误 (ret=%d): %s", headEnvelope.Head.Ret, headEnvelope.Head.Msg)
	}

	type FolderEntry struct {
		ID   string
		Name string
	}
	var discoveredFolders []FolderEntry

	var rawData interface{}
	if err := json.Unmarshal(bodyBytes, &rawData); err == nil {
		var collectDirs func(v interface{})
		collectDirs = func(v interface{}) {
		switch node := v.(type) {
		case map[string]interface{}:
			nameVal, _ := node["name"].(string)
			var dirID string
			for _, k := range []string{"dirid", "dir", "id", "folderid"} {
				if d, ok := node[k]; ok {
					dirID = fmt.Sprintf("%v", d)
					break
				}
			}
			if nameVal != "" && dirID != "" {
				discoveredFolders = append(discoveredFolders, FolderEntry{
					ID:   dirID,
					Name: decodeModifiedUTF7(nameVal),
				})
			}
			for _, val := range node {
				collectDirs(val)
			}
		case []interface{}:
			for _, item := range node {
				collectDirs(item)
			}
		}
		}
		collectDirs(rawData)
	} else {
		w.LogError("目录 JSON 解析失败: %v", err)
	}

	var folderNames []string
	var matchedDirID string
	newQmdMap := make(map[string]string)

	// 第一轮：严格精确匹配，杜绝短目录名（如 "a"）用 Contains 误命中系统目录（如 Drafts/Trash）或前缀兄弟目录
	for _, f := range discoveredFolders {
		folderNames = append(folderNames, fmt.Sprintf("%s(dirid=%s)", f.Name, f.ID))
		rawLower := strings.ToLower(strings.TrimSpace(f.Name))
		dispLower := strings.ToLower(strings.TrimSpace(ToDisplayFolder(f.Name)))
		if strings.HasPrefix(strings.ToUpper(f.Name), "QMD_") {
			newQmdMap[f.Name] = f.ID
		}
		if matchedDirID == "" {
			if dispLower == cleanTarget || rawLower == cleanTarget || rawLower == canonicalTarget {
				matchedDirID = f.ID
			}
		}
	}
	// 第二轮回退：仅匹配带路径前缀的精确末级目录名（如 "其他文件夹/QMD_xxx"）
	if matchedDirID == "" {
		for _, f := range discoveredFolders {
			rawLower := strings.ToLower(strings.TrimSpace(f.Name))
			if strings.HasSuffix(rawLower, "/"+canonicalTarget) || strings.HasSuffix(rawLower, "/"+cleanTarget) {
				matchedDirID = f.ID
				break
			}
		}
	}

	w.mu.Lock()
	w.qmdFolderMap = newQmdMap
	w.mu.Unlock()

	w.LogDebug("云端目录共 %d 个: [%s]", len(discoveredFolders), strings.Join(folderNames, ", "))

	if matchedDirID != "" {
		w.LogDebug("目录映射: [%s] -> dirid=%s", folderName, matchedDirID)
		return matchedDirID, nil
	}

	w.LogError("未找到目录 [%s]", folderName)
	return "", fmt.Errorf("未能在线检索到目录 [%s] 的 dirid (请核对云端目录清单)", folderName)
}

// GetAllQMDFolderDirIDs 获取云端发现的所有 QMD_ 隔离空间目录映射 (用于跨空间智能分片寻址)
func (w *WebmailClient) GetAllQMDFolderDirIDs() map[string]string {
	w.mu.RLock()
	defer w.mu.RUnlock()
	res := make(map[string]string)
	for k, v := range w.qmdFolderMap {
		res[k] = v
	}
	return res
}

// WebmailMailItem 邮件列表项
type WebmailMailItem struct {
	MailID       string `json:"mailid"`
	Subject      string `json:"subject"`
	AttachName   string `json:"attach_name"`
	AttachFileID string `json:"attach_fileid"`
}

// GetMailAttachmentInfo 抓包实测专用：通过 /read/readmail 精准获取邮件真实附件 fileid 与名称
func (w *WebmailClient) GetMailAttachmentInfo(mailID string) (attachName, fileID string, err error) {
	w.mu.RLock()
	sid := w.session.Sid
	w.mu.RUnlock()

	readURL := "https://wx.mail.qq.com/read/readmail"
	formData := url.Values{}
	formData.Set("mailid", mailID)
	formData.Set("func", "1")
	formData.Set("language", "zh")
	formData.Set("r", fmt.Sprintf("%d", time.Now().UnixNano()/1e6))
	formData.Set("sid", sid)

	reqCtx, reqCancel := context.WithTimeout(context.Background(), webmailControlTimeout)
	defer reqCancel()
	req, err := http.NewRequestWithContext(reqCtx, "POST", readURL, strings.NewReader(formData.Encode()))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Referer", "https://wx.mail.qq.com/")
	req.Header.Set("Origin", "https://wx.mail.qq.com")
	applyFallbackSidCookies(req, w.jar, sid)

	resp, err := w.client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("读取邮件详情 HTTP %d", resp.StatusCode)
	}

	bodyBytes, _ := io.ReadAll(resp.Body)
	var readResp struct {
		Head struct {
			Ret int    `json:"ret"`
			Msg string `json:"msg"`
		} `json:"head"`
		Body struct {
			Item struct {
				NormalAttach []struct {
					FileID string `json:"fileid"`
					Name   string `json:"name"`
				} `json:"normal_attach"`
			} `json:"item"`
		} `json:"body"`
	}

	if err := json.Unmarshal(bodyBytes, &readResp); err != nil {
		return "", "", err
	}
	if readResp.Head.Ret != 0 {
		w.handleRetCode(readResp.Head.Ret)
		return "", "", fmt.Errorf("读取邮件详情失败: ret=%d, msg=%s", readResp.Head.Ret, readResp.Head.Msg)
	}

	if len(readResp.Body.Item.NormalAttach) > 0 {
		return readResp.Body.Item.NormalAttach[0].Name, readResp.Body.Item.NormalAttach[0].FileID, nil
	}
	return "", "", fmt.Errorf("邮件中未发现 normal_attach 普通附件")
}

// DownloadAttachmentBytesWithProgress 通过 Webmail HTTP 原生流式通道高速拉取切片附件 (对齐 HAR 抓包协议)
func (w *WebmailClient) DownloadAttachmentBytesWithProgress(mailID, fileID, attachName string, progressCb func(int) bool) ([]byte, error) {
	w.mu.RLock()
	sid := w.session.Sid
	w.mu.RUnlock()

	if sid == "" {
		return nil, fmt.Errorf("Webmail 会话已失效，请重新扫码")
	}

	// 若未显式传入 fileID，自动调用 readmail 补齐
	if fileID == "" {
		realName, realFID, err := w.GetMailAttachmentInfo(mailID)
		if err != nil {
			return nil, fmt.Errorf("获取邮件附件 fileid 失败: %w", err)
		}
		fileID = realFID
		if attachName == "" {
			attachName = realName
		}
	}

	downURL := fmt.Sprintf("https://wx.mail.qq.com/attach/download?mailid=%s&fileid=%s&name=%s&sid=%s",
		url.QueryEscape(mailID),
		url.QueryEscape(fileID),
		url.QueryEscape(attachName),
		url.QueryEscape(sid),
	)

	dlCtx, dlCancel := context.WithTimeout(context.Background(), webmailTransferTimeout)
	defer dlCancel()
	req, err := http.NewRequestWithContext(dlCtx, "GET", downURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Referer", "https://wx.mail.qq.com/")
	applyFallbackSidCookies(req, w.jar, sid)

	resp, err := w.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HTTP 附件请求失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP 下载返回异常状态码: %d", resp.StatusCode)
	}

	// 快速探测是否返回了 JSON/HTML 错误（支持超过 512 字节的完整错误响应，且回退时完整保留已读前缀绝不截断）
	peekBuf := make([]byte, 512)
	nPeek, pErr := io.ReadFull(resp.Body, peekBuf)
	if pErr != nil && pErr != io.EOF && pErr != io.ErrUnexpectedEOF {
		return nil, fmt.Errorf("读取 HTTP 响应流失败: %w", pErr)
	}
	initialData := peekBuf[:nPeek]
	ctLower := strings.ToLower(resp.Header.Get("Content-Type"))
	trimmedPeek := bytes.TrimSpace(initialData)
	if strings.Contains(ctLower, "application/json") || strings.Contains(ctLower, "text/html") || bytes.HasPrefix(trimmedPeek, []byte(`{"head":`)) {
		restErr, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		fullErrBody := append(append([]byte(nil), initialData...), restErr...)
		var errResp struct {
			Head struct {
				Ret int    `json:"ret"`
				Msg string `json:"msg"`
			} `json:"head"`
		}
		if json.Unmarshal(bytes.TrimSpace(fullErrBody), &errResp) == nil && errResp.Head.Ret != 0 {
			w.handleRetCode(errResp.Head.Ret)
			return nil, fmt.Errorf("腾讯返回错误 (ret=%d): %s", errResp.Head.Ret, errResp.Head.Msg)
		}
		if strings.Contains(ctLower, "text/html") {
			return nil, fmt.Errorf("腾讯返回非二进制 HTML 响应 (可能登录态失效)")
		}
		if strings.Contains(ctLower, "application/json") {
			return nil, fmt.Errorf("腾讯返回非二进制 JSON 响应: %s", string(fullErrBody))
		}
		initialData = fullErrBody
	}

	// 流式读取完整二进制数据
	var buf bytes.Buffer
	if resp.ContentLength > 0 {
		buf.Grow(int(resp.ContentLength))
	}
	buf.Write(initialData)
	if progressCb != nil && len(initialData) > 0 {
		if !progressCb(len(initialData)) {
			return nil, fmt.Errorf("传输已被用户中断")
		}
	}

	chunkBuf := make([]byte, 128*1024)
	for {
		n, rErr := resp.Body.Read(chunkBuf)
		if n > 0 {
			buf.Write(chunkBuf[:n])
			if progressCb != nil {
				if !progressCb(n) {
					return nil, fmt.Errorf("传输已被用户中断")
				}
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				break
			}
			return nil, fmt.Errorf("HTTP 下载流中断: %w", rErr)
		}
	}

	return buf.Bytes(), nil
}

// LocateWebmailChunkMap 检索目标隔离空间中匹配该文件的所有切片邮件，构建 [partIdx -> WebmailMailItem] 映射
func (w *WebmailClient) LocateWebmailChunkMap(folderName, hash12, fileID string) (map[int]WebmailMailItem, error) {
	dirID, err := w.FindDirIDByFolderName(folderName)
	if err != nil {
		return nil, err
	}

	mailList, err := w.FetchFolderMailList(dirID)
	if err != nil {
		return nil, err
	}

	exactRes := make(map[int]WebmailMailItem)
	hashRes := make(map[int]WebmailMailItem)
	for _, m := range mailList {
		if !strings.HasPrefix(m.Subject, "[QMD:DATA]|") && !strings.HasPrefix(m.Subject, "[QMD:SHARE:DATA]|") {
			continue
		}

		pIdx, ok := parseChunkPartIndexFromSubject(m.Subject)
		if !ok {
			continue
		}

		matchedByID := fileID != "" && strings.Contains(m.Subject, "|"+fileID+"|")
		matchedByHash := hash12 != "" && strings.Contains(m.Subject, hash12)
		if matchedByID {
			exactRes[pIdx] = m
		} else if matchedByHash {
			hashRes[pIdx] = m
		}
	}
	if len(exactRes) > 0 {
		return exactRes, nil
	}
	return hashRes, nil
}

// FetchFolderMailList 根据隔离空间 dirid 拉取分片邮件列表 (对齐抓包 POST 协议)
func (w *WebmailClient) FetchFolderMailList(dirID string) ([]WebmailMailItem, error) {
	w.mu.RLock()
	sid := w.session.Sid
	w.mu.RUnlock()

	if sid == "" {
		return nil, fmt.Errorf("Web 会话已失效，请重新扫码")
	}

	listURL := "https://wx.mail.qq.com/list/maillist"
	w.LogDebug("拉取目录 dirid=%s 邮件列表", dirID)

	var results []WebmailMailItem
	seenMailID := make(map[string]bool)
	const pageSize = 100

	for pageNow := 0; pageNow < 1000; pageNow++ {
		formData := url.Values{}
		formData.Set("dir", dirID)
		formData.Set("dirid", dirID)
		formData.Set("page_now", fmt.Sprintf("%d", pageNow))
		formData.Set("page_size", fmt.Sprintf("%d", pageSize))
		formData.Set("enable_topmail", "true")
		formData.Set("func", "1")
		formData.Set("sort_type", "1")
		formData.Set("sort_direction", "1")
		formData.Set("language", "zh")
		formData.Set("r", fmt.Sprintf("%d", time.Now().UnixNano()/1e6))
		formData.Set("sid", sid)

		pageCtx, pageCancel := context.WithTimeout(context.Background(), webmailControlTimeout)
		req, err := http.NewRequestWithContext(pageCtx, "POST", listURL, strings.NewReader(formData.Encode()))
		if err != nil {
			pageCancel()
			w.LogError("邮件列表请求构造失败: %v", err)
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		req.Header.Set("Referer", "https://wx.mail.qq.com/")
		req.Header.Set("Origin", "https://wx.mail.qq.com")
		applyFallbackSidCookies(req, w.jar, sid)

		resp, err := w.client.Do(req)
		if err != nil {
			pageCancel()
			w.LogError("邮件列表请求失败: %v", err)
			return nil, fmt.Errorf("读取云端邮件列表失败: %w", err)
		}

		statusCode := resp.StatusCode
		bodyBytes, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		pageCancel()
		if err != nil {
			return nil, err
		}
		if statusCode != http.StatusOK {
			return nil, fmt.Errorf("读取云端邮件列表 HTTP %d", statusCode)
		}

		var listResp struct {
			Head struct {
				Ret int    `json:"ret"`
				Msg string `json:"msg"`
			} `json:"head"`
			Body struct {
				List []struct {
					EmailID string `json:"emailid"`
					Subject string `json:"subject"`
					TID     string `json:"tid"`
				} `json:"list"`
			} `json:"body"`
		}

		if err := json.Unmarshal(bodyBytes, &listResp); err != nil {
			w.LogError("邮件列表解析失败: %v", err)
			return nil, fmt.Errorf("解析邮件列表 JSON 异常: %w", err)
		}

		if listResp.Head.Ret != 0 {
			w.handleRetCode(listResp.Head.Ret)
			return nil, fmt.Errorf("腾讯返回错误: ret=%d, msg=%s", listResp.Head.Ret, listResp.Head.Msg)
		}

		if len(listResp.Body.List) == 0 {
			break
		}

		addedThisPage := 0
		for _, m := range listResp.Body.List {
			if m.EmailID == "" || m.Subject == "" {
				continue
			}
			// 自适应会话聚合模式：若 emailid 为 C{dirid}T{tid} 壳子 ID，自动展开获取真实子邮件 ZL0012_... 列表；展开失败绝不把壳子 ID 当普通邮件返回
			if strings.HasPrefix(m.EmailID, "C") {
				tid := m.TID
				if tid == "" {
					if tIdx := strings.IndexByte(m.EmailID, 'T'); tIdx > 1 && tIdx+1 < len(m.EmailID) {
						tid = m.EmailID[tIdx+1:]
					}
				}
				if tid != "" {
					if subItems, subErr := w.fetchColloSublist(dirID, tid, sid); subErr == nil && len(subItems) > 0 {
						for _, sub := range subItems {
							if !seenMailID[sub.MailID] {
								seenMailID[sub.MailID] = true
								results = append(results, sub)
								addedThisPage++
							}
						}
					} else if subErr != nil {
						w.LogWarn("展开会话聚合邮件 %s 失败: %v", m.EmailID, subErr)
					}
				}
				continue
			}
			if !seenMailID[m.EmailID] {
				seenMailID[m.EmailID] = true
				results = append(results, WebmailMailItem{
					MailID:  m.EmailID,
					Subject: m.Subject,
				})
				addedThisPage++
			}
		}

		if len(listResp.Body.List) < pageSize || addedThisPage == 0 {
			break
		}
	}

	w.LogDebug("dirid=%s 解析邮件 %d 封", dirID, len(results))
	return results, nil
}

// fetchColloSublist 展开会话聚合邮件 (C...T...)，拉取 sublist 中每封子邮件真实的 emailid
func (w *WebmailClient) fetchColloSublist(dirID, tid, sid string) ([]WebmailMailItem, error) {
	colloURL := "https://wx.mail.qq.com/list/collo_maillist"
	formData := url.Values{}
	formData.Set("dirid", dirID)
	formData.Set("tid", tid)
	formData.Set("language", "zh")
	formData.Set("r", fmt.Sprintf("%d", time.Now().UnixNano()/1e6))
	formData.Set("sid", sid)

	colloCtx, colloCancel := context.WithTimeout(context.Background(), webmailControlTimeout)
	defer colloCancel()
	req, err := http.NewRequestWithContext(colloCtx, "POST", colloURL, strings.NewReader(formData.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Referer", "https://wx.mail.qq.com/")
	req.Header.Set("Origin", "https://wx.mail.qq.com")
	applyFallbackSidCookies(req, w.jar, sid)

	resp, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("collo_maillist HTTP %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var colloResp struct {
		Head struct {
			Ret int    `json:"ret"`
			Msg string `json:"msg"`
		} `json:"head"`
		Body struct {
			Sublist []struct {
				EmailID string `json:"emailid"`
				Subject string `json:"subject"`
			} `json:"sublist"`
		} `json:"body"`
	}

	if err := json.Unmarshal(bodyBytes, &colloResp); err != nil {
		return nil, err
	}
	if colloResp.Head.Ret != 0 {
		w.handleRetCode(colloResp.Head.Ret)
		return nil, fmt.Errorf("collo_maillist ret=%d, msg=%s", colloResp.Head.Ret, colloResp.Head.Msg)
	}

	var subItems []WebmailMailItem
	for _, s := range colloResp.Body.Sublist {
		if s.EmailID != "" && s.Subject != "" {
			subItems = append(subItems, WebmailMailItem{
				MailID:  s.EmailID,
				Subject: s.Subject,
			})
		}
	}
	return subItems, nil
}

// ForwardChunkCloudFast 核心云端免流秒转：严格按照腾讯 Webmail 的两步握手协议 (func=2 预建 -> func=1 投递)
func (w *WebmailClient) ForwardChunkCloudFast(toEmail, subject, fwMailID, attachName, attachFileID, content string, onRetry func(int, time.Duration)) error {
	w.mu.RLock()
	sid := w.session.Sid
	w.mu.RUnlock()

	if sid == "" {
		return fmt.Errorf("未登录 Web 邮箱，请扫码授权")
	}

	// 如果传入时尚未填充 attachFileID，自动通过 /read/readmail 精准补齐
	if attachFileID == "" {
		realName, realFID, err := w.GetMailAttachmentInfo(fwMailID)
		if err != nil {
			return fmt.Errorf("获取邮件附件 fileid 失败: %w", err)
		}
		attachFileID = realFID
		if attachName == "" {
			attachName = realName
		}
	}

	sendURL := "https://wx.mail.qq.com/send/sendmail"
	attachJSON := marshalWebmailAttachJSON(attachName, attachFileID)
	cfgEmail := GetConfigSnapshot().Email

	w.LogDebug("预建转发草稿: fw=%s -> %s", fwMailID, toEmail)

	// 第一步：func=2 预建草稿，获取临时 mailid (全面接入智能阶梯避让重试，攻克 -20003 频控)
	var draftMailID string
	maxRetries := 10
	for attempt := 1; attempt <= maxRetries; attempt++ {
		form1 := url.Values{}
		form1.Set("func", "2")
		form1.Set("time_zone", "28800")
		form1.Set("time_zone_dst", "0")
		form1.Set("manual_save", "false")
		form1.Set("fw_mailid", fwMailID)
		form1.Set("subject", subject)
		form1.Set("to", fmt.Sprintf("<%s>", toEmail))
		form1.Set("from", fmt.Sprintf("<%s>", cfgEmail))
		form1.Set("attachment", attachJSON)
		if content != "" {
			form1.Set("content", fmt.Sprintf("<pre>%s</pre>", content))
		}
		form1.Set("is_text", "false")
		form1.Set("is_urgent", "false")
		form1.Set("is_resume", "false")
		form1.Set("save_to_send", "false")
		form1.Set("need_receipt", "false")
		form1.Set("separated_copy", "false")
		form1.Set("language", "zh")
		form1.Set("r", fmt.Sprintf("%d", time.Now().UnixNano()/1e6))
		form1.Set("sid", sid)

		ctx1, cancel1 := context.WithTimeout(context.Background(), webmailControlTimeout)
		req1, err := http.NewRequestWithContext(ctx1, "POST", sendURL, strings.NewReader(form1.Encode()))
		if err != nil {
			cancel1()
			return err
		}
		req1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req1.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		req1.Header.Set("Referer", "https://wx.mail.qq.com/")
		req1.Header.Set("Origin", "https://wx.mail.qq.com")
		applyFallbackSidCookies(req1, w.jar, sid)

		resp1, err := w.client.Do(req1)
		if err != nil {
			cancel1()
			return fmt.Errorf("第一步请求失败: %w", err)
		}

		status1 := resp1.StatusCode
		bodyBytes1, _ := io.ReadAll(resp1.Body)
		resp1.Body.Close()
		cancel1()
		if status1 != http.StatusOK {
			return fmt.Errorf("转发预建 HTTP %d", status1)
		}

		var stage1Resp struct {
			Head struct {
				Ret int    `json:"ret"`
				Msg string `json:"msg"`
			} `json:"head"`
			Body struct {
				MailID string `json:"mailid"`
			} `json:"body"`
		}
		if err := json.Unmarshal(bodyBytes1, &stage1Resp); err != nil {
			return fmt.Errorf("第一步响应解析异常: %w", err)
		}

		if stage1Resp.Head.Ret == 0 && stage1Resp.Body.MailID != "" {
			draftMailID = stage1Resp.Body.MailID
			break
		}

		// 若遇到 -20003 (发信频率过快/频控)，按用户指定阶梯执行避让重试：
		// 第1次 500ms，第2次 1s，第3次 2s，第4次 3s，后续每次 5s
		if stage1Resp.Head.Ret == -20003 && attempt < maxRetries {
			var backoff time.Duration
			switch attempt {
			case 1:
				backoff = 500 * time.Millisecond
			case 2:
				backoff = 1 * time.Second
			case 3:
				backoff = 2 * time.Second
			case 4:
				backoff = 3 * time.Second
			default:
				backoff = 5 * time.Second
			}
			if onRetry != nil {
				onRetry(attempt, backoff)
			}
			w.LogWarn("预建草稿频控 (-20003)，%v 后重试 (%d/%d)", backoff, attempt, maxRetries-1)
			time.Sleep(backoff)
			continue
		}

		w.handleRetCode(stage1Resp.Head.Ret)
		w.LogError("预建转发被拒: ret=%d, msg=%s", stage1Resp.Head.Ret, stage1Resp.Head.Msg)
		return fmt.Errorf("转发预建失败 (ret=%d): %s", stage1Resp.Head.Ret, stage1Resp.Head.Msg)
	}

	if draftMailID == "" {
		return fmt.Errorf("第一步预建草稿重试超出最大次数 (-20003)")
	}
	w.LogDebug("草稿已建 (%s)，准备投递", draftMailID)

	// 平滑缓冲微延时，确保云端分布式草稿写入完全就绪
	time.Sleep(80 * time.Millisecond)

	// 第二步：func=1 携带生成的 mailid 真实发送 (支持智能阶梯避让重试，完美攻克 -20003 频控)
	for attempt := 1; attempt <= maxRetries; attempt++ {
		form2 := url.Values{}
		form2.Set("func", "1")
		form2.Set("mailid", draftMailID)
		form2.Set("time_zone", "28800")
		form2.Set("time_zone_dst", "0")
		form2.Set("fw_mailid", fwMailID)
		form2.Set("subject", subject)
		form2.Set("to", fmt.Sprintf("<%s>", toEmail))
		form2.Set("from", fmt.Sprintf("<%s>", cfgEmail))
		form2.Set("attachment", attachJSON)
		if content != "" {
			form2.Set("content", fmt.Sprintf("<pre>%s</pre>", content))
		}
		form2.Set("is_text", "false")
		form2.Set("is_urgent", "false")
		form2.Set("is_resume", "false")
		form2.Set("save_to_send", "false")
		form2.Set("need_receipt", "false")
		form2.Set("separated_copy", "false")
		form2.Set("language", "zh")
		form2.Set("r", fmt.Sprintf("%d", time.Now().UnixNano()/1e6))
		form2.Set("sid", sid)

		ctx2, cancel2 := context.WithTimeout(context.Background(), webmailControlTimeout)
		req2, err := http.NewRequestWithContext(ctx2, "POST", sendURL, strings.NewReader(form2.Encode()))
		if err != nil {
			cancel2()
			return err
		}
		req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req2.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		req2.Header.Set("Referer", "https://wx.mail.qq.com/")
		req2.Header.Set("Origin", "https://wx.mail.qq.com")
		applyFallbackSidCookies(req2, w.jar, sid)

		resp2, err := w.client.Do(req2)
		if err != nil {
			cancel2()
			return fmt.Errorf("第二步请求失败: %w", err)
		}

		status2 := resp2.StatusCode
		bodyBytes2, _ := io.ReadAll(resp2.Body)
		resp2.Body.Close()
		cancel2()
		if status2 != http.StatusOK {
			return fmt.Errorf("转发投递 HTTP %d", status2)
		}

		var stage2Resp struct {
			Head struct {
				Ret int    `json:"ret"`
				Msg string `json:"msg"`
			} `json:"head"`
			Body struct {
				MessageID string `json:"messageid"`
			} `json:"body"`
		}
		if err := json.Unmarshal(bodyBytes2, &stage2Resp); err != nil {
			return fmt.Errorf("第二步响应解析异常: %w", err)
		}
		if stage2Resp.Head.Ret == 0 {
			w.Log("云端转发完成: %s", stage2Resp.Body.MessageID)
			return nil
		}

		// 若遇到 -20003 (发信频率过快/频控)，按用户指定阶梯执行避让重试：
		// 第1次 500ms，第2次 1s，第3次 2s，第4次 3s，后续每次 5s
		if stage2Resp.Head.Ret == -20003 && attempt < maxRetries {
			var backoff time.Duration
			switch attempt {
			case 1:
				backoff = 500 * time.Millisecond
			case 2:
				backoff = 1 * time.Second
			case 3:
				backoff = 2 * time.Second
			case 4:
				backoff = 3 * time.Second
			default:
				backoff = 5 * time.Second
			}
			if onRetry != nil {
				onRetry(attempt, backoff)
			}
			w.LogWarn("发信频控 (-20003)，%v 后重试 (%d/%d)", backoff, attempt, maxRetries-1)
			time.Sleep(backoff)
			continue
		}

		w.handleRetCode(stage2Resp.Head.Ret)
		w.LogError("投递被拒: ret=%d, msg=%s", stage2Resp.Head.Ret, stage2Resp.Head.Msg)
		return fmt.Errorf("腾讯云端拒绝发送 (ret=%d): %s", stage2Resp.Head.Ret, stage2Resp.Head.Msg)
	}
	return fmt.Errorf("重试超出最大次数")
}

// SendPlainMailCloudFast 通过腾讯 Webmail 接口直接发送纯文本/提货单邮件 (0 本地流量，免 SMTP，杜绝 535)
func (w *WebmailClient) SendPlainMailCloudFast(toEmail, subject, content string) error {
	w.mu.RLock()
	sid := w.session.Sid
	w.mu.RUnlock()

	if sid == "" {
		return fmt.Errorf("未登录 Webmail")
	}

	sendURL := "https://wx.mail.qq.com/send/sendmail"
	cfgEmail := GetConfigSnapshot().Email
	maxRetries := 10

	// 第一步：func=2 预建草稿 (全面接入智能阶梯避让重试，攻克 -20003 频控)
	var draftMailID string
	for attempt := 1; attempt <= maxRetries; attempt++ {
		form1 := url.Values{}
		form1.Set("func", "2")
		form1.Set("time_zone", "28800")
		form1.Set("time_zone_dst", "0")
		form1.Set("manual_save", "false")
		form1.Set("subject", subject)
		form1.Set("to", fmt.Sprintf("<%s>", toEmail))
		form1.Set("from", fmt.Sprintf("<%s>", cfgEmail))
		form1.Set("content", fmt.Sprintf("<pre>%s</pre>", content))
		form1.Set("is_text", "false")
		form1.Set("is_urgent", "false")
		form1.Set("is_resume", "false")
		form1.Set("save_to_send", "false")
		form1.Set("need_receipt", "false")
		form1.Set("separated_copy", "false")
		form1.Set("language", "zh")
		form1.Set("r", fmt.Sprintf("%d", time.Now().UnixNano()/1e6))
		form1.Set("sid", sid)

		ctx1, cancel1 := context.WithTimeout(context.Background(), webmailControlTimeout)
		req1, err := http.NewRequestWithContext(ctx1, "POST", sendURL, strings.NewReader(form1.Encode()))
		if err != nil {
			cancel1()
			return err
		}
		req1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req1.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		req1.Header.Set("Referer", "https://wx.mail.qq.com/")
		req1.Header.Set("Origin", "https://wx.mail.qq.com")
		applyFallbackSidCookies(req1, w.jar, sid)

		resp1, err := w.client.Do(req1)
		if err != nil {
			cancel1()
			return fmt.Errorf("提货单预建失败: %w", err)
		}

		status1 := resp1.StatusCode
		bodyBytes1, _ := io.ReadAll(resp1.Body)
		resp1.Body.Close()
		cancel1()
		if status1 != http.StatusOK {
			return fmt.Errorf("提货单预建 HTTP %d", status1)
		}

		var stage1Resp struct {
			Head struct {
				Ret int    `json:"ret"`
				Msg string `json:"msg"`
			} `json:"head"`
			Body struct {
				MailID string `json:"mailid"`
			} `json:"body"`
		}
		if err := json.Unmarshal(bodyBytes1, &stage1Resp); err != nil {
			return err
		}
		if stage1Resp.Head.Ret == 0 && stage1Resp.Body.MailID != "" {
			draftMailID = stage1Resp.Body.MailID
			break
		}

		if stage1Resp.Head.Ret == -20003 && attempt < maxRetries {
			var backoff time.Duration
			switch attempt {
			case 1:
				backoff = 500 * time.Millisecond
			case 2:
				backoff = 1 * time.Second
			case 3:
				backoff = 2 * time.Second
			case 4:
				backoff = 3 * time.Second
			default:
				backoff = 5 * time.Second
			}
			w.LogWarn("清单草稿频控 (-20003)，%v 后重试 (%d/%d)", backoff, attempt, maxRetries-1)
			time.Sleep(backoff)
			continue
		}

		w.handleRetCode(stage1Resp.Head.Ret)
		return fmt.Errorf("提货单预建被拒: ret=%d, msg=%s", stage1Resp.Head.Ret, stage1Resp.Head.Msg)
	}

	if draftMailID == "" {
		return fmt.Errorf("提货单预建超出最大重试次数")
	}

	time.Sleep(80 * time.Millisecond)

	// 第二步：func=1 真实投递
	for attempt := 1; attempt <= maxRetries; attempt++ {
		form2 := url.Values{}
		form2.Set("func", "1")
		form2.Set("mailid", draftMailID)
		form2.Set("time_zone", "28800")
		form2.Set("time_zone_dst", "0")
		form2.Set("subject", subject)
		form2.Set("to", fmt.Sprintf("<%s>", toEmail))
		form2.Set("from", fmt.Sprintf("<%s>", cfgEmail))
		form2.Set("content", fmt.Sprintf("<pre>%s</pre>", content))
		form2.Set("is_text", "false")
		form2.Set("is_urgent", "false")
		form2.Set("is_resume", "false")
		form2.Set("save_to_send", "false")
		form2.Set("need_receipt", "false")
		form2.Set("separated_copy", "false")
		form2.Set("language", "zh")
		form2.Set("r", fmt.Sprintf("%d", time.Now().UnixNano()/1e6))
		form2.Set("sid", sid)

		ctx2, cancel2 := context.WithTimeout(context.Background(), webmailControlTimeout)
		req2, err := http.NewRequestWithContext(ctx2, "POST", sendURL, strings.NewReader(form2.Encode()))
		if err != nil {
			cancel2()
			return err
		}
		req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req2.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		req2.Header.Set("Referer", "https://wx.mail.qq.com/")
		req2.Header.Set("Origin", "https://wx.mail.qq.com")
		applyFallbackSidCookies(req2, w.jar, sid)

		resp2, err := w.client.Do(req2)
		if err != nil {
			cancel2()
			return fmt.Errorf("提货单投递网络失败: %w", err)
		}

		status2 := resp2.StatusCode
		bodyBytes2, _ := io.ReadAll(resp2.Body)
		resp2.Body.Close()
		cancel2()
		if status2 != http.StatusOK {
			return fmt.Errorf("提货单投递 HTTP %d", status2)
		}

		var stage2Resp struct {
			Head struct {
				Ret int    `json:"ret"`
				Msg string `json:"msg"`
			} `json:"head"`
			Body struct {
				MessageID string `json:"messageid"`
			} `json:"body"`
		}
		if err := json.Unmarshal(bodyBytes2, &stage2Resp); err != nil {
			return err
		}
		if stage2Resp.Head.Ret == 0 {
			w.Log("分享清单已送达: %s", stage2Resp.Body.MessageID)
			return nil
		}

		if stage2Resp.Head.Ret == -20003 && attempt < maxRetries {
			var backoff time.Duration
			switch attempt {
			case 1:
				backoff = 500 * time.Millisecond
			case 2:
				backoff = 1 * time.Second
			case 3:
				backoff = 2 * time.Second
			case 4:
				backoff = 3 * time.Second
			default:
				backoff = 5 * time.Second
			}
			w.LogWarn("清单投递频控 (-20003)，%v 后重试 (%d/%d)", backoff, attempt, maxRetries-1)
			time.Sleep(backoff)
			continue
		}

		w.handleRetCode(stage2Resp.Head.Ret)
		return fmt.Errorf("提货单发送被拒: ret=%d, msg=%s", stage2Resp.Head.Ret, stage2Resp.Head.Msg)
	}
	return fmt.Errorf("提货单投递超出最大重试次数")
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

type progressReader struct {
	reader     io.Reader
	total      int64
	read       int64
	progressCb func(int) bool
}

func (pr *progressReader) Read(p []byte) (n int, err error) {
	n, err = pr.reader.Read(p)
	if n > 0 {
		pr.read += int64(n)
		if pr.progressCb != nil {
			if !pr.progressCb(n) {
				return n, fmt.Errorf("传输已被用户中断")
			}
		}
	}
	return n, err
}

// decodeBase64Safe 支持标准 Base64 及 URL Safe Base64 自动补齐填充
func decodeBase64Safe(s string) ([]byte, error) {
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	for len(s)%4 != 0 {
		s += "="
	}
	return base64.StdEncoding.DecodeString(s)
}

// rushaSHA1 纯 Go 完美复刻腾讯网页版前端 Rusha.js 累积哈希算法
// 针对 5MB 满块芯片直接提取中间未填充的 5 个 32 位寄存器 (按小端序 Hex 输出，对齐 getState().sha1)
type rushaSHA1 struct {
	h      [5]uint32
	offset int
}

func newRushaSHA1() *rushaSHA1 {
	return &rushaSHA1{
		h: [5]uint32{
			0x67452301,
			0xEFCDAB89,
			0x98BADCFE,
			0x10325476,
			0xC3D2E1F0,
		},
	}
}

func (r *rushaSHA1) Update(p []byte) {
	for len(p) >= 64 {
		r.block(p[:64])
		p = p[64:]
		r.offset += 64
	}
}

func (r *rushaSHA1) block(p []byte) {
	var w [80]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(p[i*4 : (i+1)*4])
	}
	for i := 16; i < 80; i++ {
		w[i] = bits.RotateLeft32(w[i-3]^w[i-8]^w[i-14]^w[i-16], 1)
	}

	a, b, c, d, e := r.h[0], r.h[1], r.h[2], r.h[3], r.h[4]

	for i := 0; i < 20; i++ {
		t := bits.RotateLeft32(a, 5) + (b&c | ^b&d) + e + 0x5A827999 + w[i]
		e, d, c, b, a = d, c, bits.RotateLeft32(b, 30), a, t
	}
	for i := 20; i < 40; i++ {
		t := bits.RotateLeft32(a, 5) + (b ^ c ^ d) + e + 0x6ED9EBA1 + w[i]
		e, d, c, b, a = d, c, bits.RotateLeft32(b, 30), a, t
	}
	for i := 40; i < 60; i++ {
		t := bits.RotateLeft32(a, 5) + (b&c | b&d | c&d) + e + 0x8F1BBCDC + w[i]
		e, d, c, b, a = d, c, bits.RotateLeft32(b, 30), a, t
	}
	for i := 60; i < 80; i++ {
		t := bits.RotateLeft32(a, 5) + (b ^ c ^ d) + e + 0xCA62C1D6 + w[i]
		e, d, c, b, a = d, c, bits.RotateLeft32(b, 30), a, t
	}

	r.h[0] += a
	r.h[1] += b
	r.h[2] += c
	r.h[3] += d
	r.h[4] += e
}

// GetStateSha1 返回对应前端 rusha.getState().sha1 的 40 字符小端序 Hex 串
func (r *rushaSHA1) GetStateSha1() string {
	buf := make([]byte, 20)
	for i := 0; i < 5; i++ {
		binary.LittleEndian.PutUint32(buf[i*4:(i+1)*4], r.h[i])
	}
	return hex.EncodeToString(buf)
}

// UploadAttachmentBytes 逆向重构版：完美对齐新版腾讯 QQ 邮箱 (wx.mail.qq.com) 官方 4 步握手协议
// 1. /attach/get_enc_key -> 2. AES-128-CTR 硬件级加密与双向哈希 -> 3. /attach/create -> 4. FTN 直传集群 (支持秒传免传)
func (w *WebmailClient) UploadAttachmentBytes(fileName string, data []byte, progressCb func(int) bool) (string, error) {
	w.mu.RLock()
	sid := w.session.Sid
	w.mu.RUnlock()

	if sid == "" {
		return "", fmt.Errorf("未登录 Webmail")
	}

	dataLen := len(data)
	// 单遍同步计算 MD5 与 SHA1，减少对 50MB 切片的内存带宽扫描次数
	md5Hasher := md5.New()
	sha1Hasher := sha1.New()
	_, _ = io.MultiWriter(md5Hasher, sha1Hasher).Write(data)
	rawMd5 := hex.EncodeToString(md5Hasher.Sum(nil))
	rawSha1 := hex.EncodeToString(sha1Hasher.Sum(nil))

	// 第一步：POST /attach/get_enc_key 获取腾讯云端动态分配的 AES-128-CTR 密钥与 IV
	rVal := fmt.Sprintf("%d", time.Now().UnixNano()/1e6)
	keyForm := url.Values{}
	keyForm.Set("bizid", "50")
	keyForm.Set("size", strconv.Itoa(dataLen))
	keyForm.Set("md5", rawMd5)
	keyForm.Set("filename", fileName)
	keyForm.Set("language", "zh")
	keyForm.Set("r", rVal)
	keyForm.Set("sid", sid)

	keyURL := "https://wx.mail.qq.com/attach/get_enc_key"
	keyCtx, keyCancel := context.WithTimeout(context.Background(), webmailControlTimeout)
	keyReq, err := http.NewRequestWithContext(keyCtx, "POST", keyURL, strings.NewReader(keyForm.Encode()))
	if err != nil {
		keyCancel()
		return "", fmt.Errorf("构建 get_enc_key 请求失败: %w", err)
	}
	keyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	keyReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	keyReq.Header.Set("Referer", "https://wx.mail.qq.com/")
	keyReq.Header.Set("Origin", "https://wx.mail.qq.com")
	applyFallbackSidCookies(keyReq, w.jar, sid)

	keyResp, err := w.client.Do(keyReq)
	if err != nil {
		keyCancel()
		return "", fmt.Errorf("请求 get_enc_key 失败: %w", err)
	}
	keyRespBody, _ := io.ReadAll(keyResp.Body)
	keyResp.Body.Close()
	keyCancel()

	if keyResp.StatusCode != 200 {
		return "", fmt.Errorf("get_enc_key 腾讯返回 HTTP %d: %s", keyResp.StatusCode, string(keyRespBody))
	}

	var keyResult struct {
		Head struct {
			Ret int    `json:"ret"`
			Msg string `json:"msg"`
		} `json:"head"`
		Body struct {
			KeyB64 string `json:"key_b64"`
			IvB64  string `json:"iv_b64"`
		} `json:"body"`
	}
	if err := json.Unmarshal(keyRespBody, &keyResult); err != nil || keyResult.Head.Ret != 0 || keyResult.Body.KeyB64 == "" {
		w.handleRetCode(keyResult.Head.Ret)
		return "", fmt.Errorf("解析 get_enc_key 失败 (ret=%d): %s", keyResult.Head.Ret, string(keyRespBody))
	}

	keyBytes, err := decodeBase64Safe(keyResult.Body.KeyB64)
	if err != nil {
		return "", fmt.Errorf("解码 key_b64 失败: %w", err)
	}
	ivBytes, err := decodeBase64Safe(keyResult.Body.IvB64)
	if err != nil {
		return "", fmt.Errorf("解码 iv_b64 失败: %w", err)
	}

	// 第二步：执行 AES-128-CTR 加密 (字节数严格 100% 保持一致，无任何膨胀)
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		return "", fmt.Errorf("初始化 AES 失败: %w", err)
	}
	if len(ivBytes) != block.BlockSize() {
		return "", fmt.Errorf("无效的 AES IV 长度: %d (期望 %d)", len(ivBytes), block.BlockSize())
	}
	ctrStream := cipher.NewCTR(block, ivBytes)
	encData := make([]byte, dataLen)
	ctrStream.XORKeyStream(encData, data)

	encSha1Bytes := sha1.Sum(encData)
	encSha1 := hex.EncodeToString(encSha1Bytes[:])

	// 第三步：POST /attach/create 创建云端附件记录 (支持极速秒传)
	createForm := url.Values{}
	createForm.Set("sha", rawSha1)
	createForm.Set("md5", rawMd5)
	createForm.Set("name", fileName)
	createForm.Set("size", strconv.Itoa(dataLen))
	createForm.Set("bizid", "50")
	createForm.Set("support_cstore", "true")
	createForm.Set("enc_iv", keyResult.Body.IvB64)
	createForm.Set("enc_key", keyResult.Body.KeyB64)
	createForm.Set("enc_sha", encSha1)
	createForm.Set("enc_size", strconv.Itoa(dataLen))
	createForm.Set("create_from", "compose")
	createForm.Set("language", "zh")
	createForm.Set("r", fmt.Sprintf("%d", time.Now().UnixNano()/1e6))
	createForm.Set("sid", sid)

	createURL := "https://wx.mail.qq.com/attach/create"
	createCtx, createCancel := context.WithTimeout(context.Background(), webmailControlTimeout)
	createReq, err := http.NewRequestWithContext(createCtx, "POST", createURL, strings.NewReader(createForm.Encode()))
	if err != nil {
		createCancel()
		return "", fmt.Errorf("构建 attach/create 请求失败: %w", err)
	}
	createReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	createReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	createReq.Header.Set("Referer", "https://wx.mail.qq.com/")
	createReq.Header.Set("Origin", "https://wx.mail.qq.com")
	applyFallbackSidCookies(createReq, w.jar, sid)

	createResp, err := w.client.Do(createReq)
	if err != nil {
		createCancel()
		return "", fmt.Errorf("请求 attach/create 失败: %w", err)
	}
	createRespBody, _ := io.ReadAll(createResp.Body)
	createResp.Body.Close()
	createCancel()

	if createResp.StatusCode != 200 {
		return "", fmt.Errorf("attach/create 腾讯返回 HTTP %d: %s", createResp.StatusCode, string(createRespBody))
	}

	var createResult struct {
		Head struct {
			Ret int    `json:"ret"`
			Msg string `json:"msg"`
		} `json:"head"`
		Body struct {
			FileID    string `json:"fileid"`
			IsExist   bool   `json:"is_exist"`
			DNS       string `json:"dns"`
			UploadKey string `json:"upload_key"`
		} `json:"body"`
	}
	if err := json.Unmarshal(createRespBody, &createResult); err != nil || createResult.Head.Ret != 0 || createResult.Body.FileID == "" {
		w.handleRetCode(createResult.Head.Ret)
		return "", fmt.Errorf("解析 attach/create 失败 (ret=%d): %s", createResult.Head.Ret, string(createRespBody))
	}

	fileID := createResult.Body.FileID

	// 极速秒传命中：如果腾讯云端已有相同文件，直接返回 fileid，0 流量秒过！
	if createResult.Body.IsExist {
		w.LogDebug("HTTP 命中秒传: %s", fileName)
		if progressCb != nil {
			progressCb(dataLen)
		}
		return fileID, nil
	}

	// 第四步：将加密数据直传腾讯 FTN 分布式存储集群 (gzc-dfsup.mail.ftn.qq.com)
	dns := createResult.Body.DNS
	if dns == "" {
		dns = "gzc-dfsup.mail.ftn.qq.com"
	}
	uKey := createResult.Body.UploadKey
	appID := 1371 // attach 专用应用 ID

	chipSize := 5242880 // 5MB 芯片切片标准
	chipsCount := (dataLen + chipSize - 1) / chipSize

	if chipsCount <= 1 {
		// 单片极速直传 (<= 5MB)
		putURL := fmt.Sprintf("https://%s/%d/%s?ukey=%s", dns, appID, url.PathEscape(fileID), url.QueryEscape(uKey))
		upReader := &progressReader{
			reader:     bytes.NewReader(encData),
			total:      int64(dataLen),
			progressCb: progressCb,
		}
		putCtx, putCancel := context.WithTimeout(context.Background(), webmailTransferTimeout)
		putReq, err := http.NewRequestWithContext(putCtx, "PUT", putURL, upReader)
		if err != nil {
			putCancel()
			return "", fmt.Errorf("构建 FTN 单片 PUT 失败: %w", err)
		}
		putReq.ContentLength = int64(dataLen)
		putReq.Header.Set("Content-Type", "application/octet-stream")
		putReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		putReq.Header.Set("Referer", "https://wx.mail.qq.com/")
		putReq.Header.Set("Origin", "https://wx.mail.qq.com")

		putResp, err := w.client.Do(putReq)
		if err != nil {
			putCancel()
			return "", fmt.Errorf("FTN 单片直传失败: %w", err)
		}
		putRespBody, _ := io.ReadAll(putResp.Body)
		putResp.Body.Close()
		putCancel()

		if putResp.StatusCode != 200 {
			errCode := putResp.Header.Get("X-Error-Code")
			errMsg := putResp.Header.Get("X-Error-Message")
			return "", fmt.Errorf("FTN 单片直传返回 HTTP %d (code=%s, msg=%s): %s", putResp.StatusCode, errCode, errMsg, string(putRespBody))
		}
	} else {
		// 多芯片分片上传 (针对 50MB 等大分片): ?init -> 多路 PUT -> ?complete
		type chipPart struct {
			EndOffset    int    `json:"endoffset"`
			PartNumber   int    `json:"partnumber"`
			CumulateSha1 string `json:"cumulatesha1"`
		}
		rusha := newRushaSHA1()
		parts := make([]chipPart, 0, chipsCount)
		for p := 1; p <= chipsCount; p++ {
			startOffset := (p - 1) * chipSize
			endOffset := p * chipSize
			if endOffset > dataLen {
				endOffset = dataLen
			}
			chunkSlice := encData[startOffset:endOffset]
			var cumSha string
			if p == chipsCount {
				// 最后一个芯片：携带标准完整 SHA-1
				cumSha = encSha1
			} else {
				// 中间 5MB 满块芯片：累积更新 SHA-1 并提取 Rusha 内部寄存器小端序 Hex (getState().sha1)
				rusha.Update(chunkSlice)
				cumSha = rusha.GetStateSha1()
			}
			parts = append(parts, chipPart{
				EndOffset:    endOffset,
				PartNumber:   p,
				CumulateSha1: cumSha,
			})
		}

		initPayload, _ := json.Marshal(map[string]interface{}{
			"partcount": len(parts),
			"parts":     parts,
		})

		initURL := fmt.Sprintf("https://%s/%d/%s?init&ukey=%s", dns, appID, url.PathEscape(fileID), url.QueryEscape(uKey))
		initCtx, initCancel := context.WithTimeout(context.Background(), webmailControlTimeout)
		initReq, err := http.NewRequestWithContext(initCtx, "POST", initURL, bytes.NewReader(initPayload))
		if err != nil {
			initCancel()
			return "", fmt.Errorf("构建 FTN ?init 失败: %w", err)
		}
		initReq.ContentLength = int64(len(initPayload))
		initReq.Header.Set("Content-Type", "application/octet-stream")
		initReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		initReq.Header.Set("Referer", "https://wx.mail.qq.com/")
		initReq.Header.Set("Origin", "https://wx.mail.qq.com")

		initResp, err := w.client.Do(initReq)
		if err != nil {
			initCancel()
			return "", fmt.Errorf("FTN ?init 请求失败: %w", err)
		}
		initRespBody, _ := io.ReadAll(initResp.Body)
		initResp.Body.Close()
		initCancel()
		if initResp.StatusCode != 200 {
			errCode := initResp.Header.Get("X-Error-Code")
			errMsg := initResp.Header.Get("X-Error-Message")
			return "", fmt.Errorf("FTN ?init 返回 HTTP %d (code=%s, msg=%s): %s", initResp.StatusCode, errCode, errMsg, string(initRespBody))
		}

		// 循环上传每一个 5MB 芯片
		type completePart struct {
			PartNumber int    `json:"partnumber"`
			ETag       string `json:"ETag"`
		}
		completeParts := make([]completePart, 0, chipsCount)

		for p := 1; p <= chipsCount; p++ {
			startOffset := (p - 1) * chipSize
			endOffset := p * chipSize
			if endOffset > dataLen {
				endOffset = dataLen
			}
			chunkSlice := encData[startOffset:endOffset]
			partLen := int64(len(chunkSlice))

			chipURL := fmt.Sprintf("https://%s/%d/%s?ukey=%s&partnumber=%d", dns, appID, url.PathEscape(fileID), url.QueryEscape(uKey), p)
			upReader := &progressReader{
				reader:     bytes.NewReader(chunkSlice),
				total:      partLen,
				progressCb: progressCb,
			}

			chipCtx, chipCancel := context.WithTimeout(context.Background(), webmailTransferTimeout)
			chipReq, err := http.NewRequestWithContext(chipCtx, "PUT", chipURL, upReader)
			if err != nil {
				chipCancel()
				return "", fmt.Errorf("构建 FTN Part %d PUT 失败: %w", p, err)
			}
			chipReq.ContentLength = partLen
			chipReq.Header.Set("Content-Type", "application/octet-stream")
			chipReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
			chipReq.Header.Set("Referer", "https://wx.mail.qq.com/")
			chipReq.Header.Set("Origin", "https://wx.mail.qq.com")

			chipResp, err := w.client.Do(chipReq)
			if err != nil {
				chipCancel()
				return "", fmt.Errorf("FTN Part %d 直传失败: %w", p, err)
			}
			chipRespBody, _ := io.ReadAll(chipResp.Body)
			chipResp.Body.Close()
			chipCancel()
			if chipResp.StatusCode != 200 {
				errCode := chipResp.Header.Get("X-Error-Code")
				errMsg := chipResp.Header.Get("X-Error-Message")
				return "", fmt.Errorf("FTN Part %d 返回 HTTP %d (code=%s, msg=%s): %s", p, chipResp.StatusCode, errCode, errMsg, string(chipRespBody))
			}

			eTag := chipResp.Header.Get("ETag")
			if eTag == "" {
				eTag = chipResp.Header.Get("Etag")
			}
			completeParts = append(completeParts, completePart{
				PartNumber: p,
				ETag:       eTag,
			})
		}

		// 发送 ?complete 结束标记
		compPayload, _ := json.Marshal(map[string]interface{}{
			"partcount": len(completeParts),
			"parts":     completeParts,
		})

		compURL := fmt.Sprintf("https://%s/%d/%s?complete&ukey=%s", dns, appID, url.PathEscape(fileID), url.QueryEscape(uKey))
		compCtx, compCancel := context.WithTimeout(context.Background(), webmailControlTimeout)
		compReq, err := http.NewRequestWithContext(compCtx, "POST", compURL, bytes.NewReader(compPayload))
		if err != nil {
			compCancel()
			return "", fmt.Errorf("构建 FTN ?complete 失败: %w", err)
		}
		compReq.ContentLength = int64(len(compPayload))
		compReq.Header.Set("Content-Type", "application/octet-stream")
		compReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		compReq.Header.Set("Referer", "https://wx.mail.qq.com/")
		compReq.Header.Set("Origin", "https://wx.mail.qq.com")

		compResp, err := w.client.Do(compReq)
		if err != nil {
			compCancel()
			return "", fmt.Errorf("FTN ?complete 请求失败: %w", err)
		}
		compRespBody, _ := io.ReadAll(compResp.Body)
		compResp.Body.Close()
		compCancel()
		if compResp.StatusCode != 200 {
			errCode := compResp.Header.Get("X-Error-Code")
			errMsg := compResp.Header.Get("X-Error-Message")
			return "", fmt.Errorf("FTN ?complete 返回 HTTP %d (code=%s, msg=%s): %s", compResp.StatusCode, errCode, errMsg, string(compRespBody))
		}
	}

	w.LogDebug("HTTP 上传完成: %s", fileName)
	return fileID, nil
}

// SendChunkMail 通过腾讯 Webmail 接口将切片附件自发自收投递入库
func (w *WebmailClient) SendChunkMail(toEmail, subject, fileName, attachFileID, metaBase64 string) error {
	w.mu.RLock()
	sid := w.session.Sid
	w.mu.RUnlock()

	if sid == "" {
		return fmt.Errorf("未登录 Webmail")
	}

	unlockSend := w.lockSendSlot(minWebmailSendInterval)
	defer unlockSend()

	sendURL := "https://wx.mail.qq.com/send/sendmail"
	// 腾讯 Webmail 接口规范：单个普通附件参数为单个 JSON 结构字符串 {"name":"...","fileid":"..."}（安全序列化防引号注入）
	attachJSON := marshalWebmailAttachJSON(fileName, attachFileID)

	// 邮件正文：将元数据作为 HTML 注释静默存放，对用户彻底隐形，避免正文出现长串 Base64 乱码
	content := "<div><br></div>"
	if metaBase64 != "" {
		content = fmt.Sprintf("<div><!-- QMD-META: %s --><br></div>", metaBase64)
	}

	cfgSnap := GetConfigSnapshot()
	fromAddr := formatWebmailAddr(cfgSnap.UserNick, cfgSnap.Email)
	toAddr := formatWebmailAddr(cfgSnap.UserNick, toEmail)

	maxRetries := 5
	var draftMailID string

	// 第一步：func=2 预建草稿
	for attempt := 1; attempt <= maxRetries; attempt++ {
		form1 := url.Values{}
		form1.Set("func", "2")
		form1.Set("time_zone", "28800")
		form1.Set("time_zone_dst", "0")
		form1.Set("manual_save", "false")
		form1.Set("re_mailid", "")
		form1.Set("fw_mailid", "")
		form1.Set("calendar", "")
		form1.Set("subject", subject)
		form1.Set("to", toAddr)
		form1.Set("from", fromAddr)
		form1.Set("content", content)
		form1.Set("is_text", "false")
		form1.Set("is_urgent", "false")
		form1.Set("is_resume", "false")
		form1.Set("save_to_send", "false")
		form1.Set("need_receipt", "false")
		form1.Set("separated_copy", "false")
		form1.Set("attachment", attachJSON)
		form1.Set("language", "zh")
		form1.Set("r", fmt.Sprintf("%d", time.Now().UnixNano()/1e6))
		form1.Set("sid", sid)

		ctx1, cancel1 := context.WithTimeout(context.Background(), webmailControlTimeout)
		req1, err := http.NewRequestWithContext(ctx1, "POST", sendURL, strings.NewReader(form1.Encode()))
		if err != nil {
			cancel1()
			return err
		}
		req1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req1.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		req1.Header.Set("Referer", "https://wx.mail.qq.com/")
		req1.Header.Set("Origin", "https://wx.mail.qq.com")
		applyFallbackSidCookies(req1, w.jar, sid)

		resp1, err := w.client.Do(req1)
		if err != nil {
			cancel1()
			return err
		}
		status1 := resp1.StatusCode
		bodyBytes1, _ := io.ReadAll(resp1.Body)
		resp1.Body.Close()
		cancel1()
		if status1 != http.StatusOK {
			return fmt.Errorf("预建分片草稿 HTTP %d", status1)
		}

		var stage1Resp struct {
			Head struct {
				Ret int    `json:"ret"`
				Msg string `json:"msg"`
			} `json:"head"`
			Body struct {
				MailID string `json:"mailid"`
			} `json:"body"`
		}
		if err := json.Unmarshal(bodyBytes1, &stage1Resp); err != nil {
			return fmt.Errorf("预建分片草稿 JSON 解析失败: %w", err)
		}
		if stage1Resp.Head.Ret == 0 && stage1Resp.Body.MailID != "" {
			draftMailID = stage1Resp.Body.MailID
			break
		}

		if stage1Resp.Head.Ret == -20003 && attempt < maxRetries {
			backoff := getWebmailUploadRetryBackoff(attempt)
			w.LogWarn("HTTP 预建草稿频控 (-20003)，%v 后重试", backoff)
			time.Sleep(backoff)
			continue
		}

		w.handleRetCode(stage1Resp.Head.Ret)
		return fmt.Errorf("预建分片草稿失败: ret=%d, msg=%s", stage1Resp.Head.Ret, stage1Resp.Head.Msg)
	}

	if draftMailID == "" {
		return fmt.Errorf("预建分片草稿超时")
	}

	time.Sleep(60 * time.Millisecond)

	// 第二步：func=1 真实投递
	for attempt := 1; attempt <= maxRetries; attempt++ {
		form2 := url.Values{}
		form2.Set("func", "1")
		form2.Set("mailid", draftMailID)
		form2.Set("time_zone", "28800")
		form2.Set("time_zone_dst", "0")
		form2.Set("re_mailid", "")
		form2.Set("fw_mailid", "")
		form2.Set("calendar", "")
		form2.Set("subject", subject)
		form2.Set("to", toAddr)
		form2.Set("from", fromAddr)
		form2.Set("content", content)
		form2.Set("is_text", "false")
		form2.Set("is_urgent", "false")
		form2.Set("is_resume", "false")
		form2.Set("save_to_send", "false")
		form2.Set("need_receipt", "false")
		form2.Set("separated_copy", "false")
		form2.Set("attachment", attachJSON)
		form2.Set("language", "zh")
		form2.Set("r", fmt.Sprintf("%d", time.Now().UnixNano()/1e6))
		form2.Set("sid", sid)

		ctx2, cancel2 := context.WithTimeout(context.Background(), webmailControlTimeout)
		req2, err := http.NewRequestWithContext(ctx2, "POST", sendURL, strings.NewReader(form2.Encode()))
		if err != nil {
			cancel2()
			return err
		}
		req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req2.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		req2.Header.Set("Referer", "https://wx.mail.qq.com/")
		req2.Header.Set("Origin", "https://wx.mail.qq.com")
		applyFallbackSidCookies(req2, w.jar, sid)

		resp2, err := w.client.Do(req2)
		if err != nil {
			cancel2()
			return err
		}
		status2 := resp2.StatusCode
		bodyBytes2, _ := io.ReadAll(resp2.Body)
		resp2.Body.Close()
		cancel2()
		if status2 != http.StatusOK {
			return fmt.Errorf("分片投递 HTTP %d", status2)
		}

		var stage2Resp struct {
			Head struct {
				Ret int    `json:"ret"`
				Msg string `json:"msg"`
			} `json:"head"`
		}
		if err := json.Unmarshal(bodyBytes2, &stage2Resp); err != nil {
			return fmt.Errorf("分片投递 JSON 解析失败: %w", err)
		}
		if stage2Resp.Head.Ret == 0 {
			return nil
		}

		if stage2Resp.Head.Ret == -20003 && attempt < maxRetries {
			backoff := getWebmailUploadRetryBackoff(attempt)
			w.LogWarn("HTTP 投递频控 (-20003)，%v 后重试", backoff)
			time.Sleep(backoff)
			continue
		}

		w.handleRetCode(stage2Resp.Head.Ret)
		return fmt.Errorf("分片投递失败: ret=%d, msg=%s", stage2Resp.Head.Ret, stage2Resp.Head.Msg)
	}

	return fmt.Errorf("分片投递超出最大重试次数")
}

// UploadChunkViaWebmail 完整执行“二进制附件上传 + 自发自收投递入库”闭环
func (w *WebmailClient) UploadChunkViaWebmail(toEmail, subject, fileName, metaBase64 string, data []byte, progressCb func(int) bool) error {
	fid, err := w.UploadAttachmentBytes(fileName, data, progressCb)
	if err != nil {
		return fmt.Errorf("HTTP 附件直传失败: %w", err)
	}
	if err := w.SendChunkMail(toEmail, subject, fileName, fid, metaBase64); err != nil {
		return fmt.Errorf("HTTP 自发入库失败: %w", err)
	}
	return nil
}
