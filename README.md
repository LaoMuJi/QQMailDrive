# QQMailDrive

基于 QQ 邮箱存储空间的本地加密网盘，纯 Go 标准库实现，零外部依赖，单文件运行。

## 核心特性

- **端到端加密**：文件在本地经 AES-256-GCM 加密后分片上传（默认单分片约 50 MB），云端仅保存密文。
- **双通道并发传输**：默认通过 IMAP 传输；手机 QQ 扫码绑定 Webmail 后，可开启多路 HTTP 并发下载与协同上传（免除 Base64 膨胀开销），通道异常自动回退 IMAP。
- **多账号与多空间隔离**：支持在本地保存多个 QQ 邮箱账号并一键切换；数据存放在带 `QMD_` 前缀的独立邮箱目录，与日常邮件隔离。
- **加密分享**：支持向好友 QQ 邮箱加密发送文件或文件夹，对方客户端自动归档至「收到的文件」。
- **ZIP 文件夹打包**：支持将文件夹打包为只读 ZIP 上传以减少邮件数量，支持在线按需预览内部文件。
- **流媒体预览与转码**：支持图片缩略图本地缓存（`cache/thumbs.db`）、浏览器内 Range 流式播放、本地 PotPlayer 播放；将 `ffmpeg` 放入同级目录或系统 `PATH` 后，支持杜比/AC-3/DTS 等音轨实时转码播放。
- **云端漫游与重构目录**：核心配置与 Webmail 会话加密漫游至云端，下载目录按设备独立记录；「重构目录」仅扫描邮件头即可核对索引、补录孤儿文件及清理残留分片。

## 快速上手

### 1. 获取 QQ 邮箱 IMAP 授权码
1. 登录 [QQ 邮箱网页版](https://mail.qq.com/)，进入 **设置 → 账户**。
2. 开启 **POP3/IMAP/SMTP 服务** 中的 **POP3/IMAP 服务**，生成 16 位授权码（非 QQ 密码）。

### 2. 运行或编译
- **直接运行**：前往 [Releases](https://github.com/LaoMuJi/QQMailDrive/releases) 下载对应压缩包，解压后双击 `QQMailDrive.exe`，程序会自动打开 `http://127.0.0.1:18080`。
- **源码编译**（需要 Go 1.20+）：
  ```bash
  # Windows
  go build -ldflags="-s -w" -o QQMailDrive.exe .

  # macOS (Apple Silicon)
  CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o QQMailDrive_mac_arm64 .

  # Linux (amd64)
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o QQMailDrive_linux_amd64 .
  ```

### 3. 初始化使用
首次打开页面后填入 QQ 邮箱与 16 位 IMAP 授权码，选择已有空间或新建空间即可使用。如需启用 HTTP 并发加速与免流转发，点击顶部 **HTTP 状态** 按钮用手机 QQ 扫码即可。

## 常见问题

- **提示授权码错误**：确认已开启 POP3/IMAP 服务，填写的是 16 位授权码而非 QQ 密码；修改 QQ 密码后需重新生成。
- **部分视频无声音或无法在线播**：放入 `ffmpeg.exe`（或系统已安装 `ffmpeg`）可自动启用音频转码；仍不兼容的封装/编码可点击预览窗右上角 **PotPlayer** 调用本地播放器。
- **换电脑如何恢复**：在新设备填入同一 QQ 邮箱和授权码，程序会自动同步云端索引、配置和 Webmail 会话，下载目录按本机独立保存，互不覆盖。
- **什么时候用「重构目录」**：异常断电、在邮箱网页端误操作或需要清理草稿箱/收件箱残留分片时使用，仅拉取邮件头，不消耗附件流量。

## 免责声明与许可

仅供个人数据备份与技术学习，请遵守 QQ 邮箱服务条款。基于 [MIT License](LICENSE) 开源。
