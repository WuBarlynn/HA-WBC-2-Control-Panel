// Package sshwin 由控制台后端向局域网 Windows 主机发起 SSH。
// 浏览器不得直连主机,也不得传入任何命令;本包只执行写死的测试与关机指令。
package sshwin

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	defaultPort = "22"
	dialTimeout = 8 * time.Second
	runTimeout  = 12 * time.Second

	// 仅允许这两条写死命令。禁止拼接用户输入,禁止从请求体读取命令。
	cmdTest     = "echo wbc-ssh-ok"
	cmdShutdown = "shutdown /s /t 0"
	testMarker  = "wbc-ssh-ok"
)

// Action 是允许的 SSH 操作枚举,不能由外部传入任意命令字符串。
type Action int

const (
	ActionTest Action = iota + 1
	ActionShutdown
)

var (
	userPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
)

// Config 是一次 SSH 连接所需的已校验参数。
type Config struct {
	Host       string
	User       string
	Password   string
	PrivateKey string
	HostKey    string // 上次保存的主机公钥;空表示首次信任并回传
}

// Result 是一次固定命令执行的结果。
type Result struct {
	HostKey string
	Output  string
}

// Configured 判断设备是否已具备安全关机所需的主机、用户名和凭据。
// 密码可选:已配置本机 SSH 公钥,或保存了私钥时,不必再填密码。
func Configured(host, user, password, privateKey string) bool {
	return strings.TrimSpace(host) != "" &&
		strings.TrimSpace(user) != "" &&
		HasAuth(password, privateKey)
}

// HasAuth 判断是否已有可用的 SSH 认证材料。
func HasAuth(password, privateKey string) bool {
	return password != "" || strings.TrimSpace(privateKey) != "" || DefaultPrivateKey() != ""
}

// keyPathProvider 返回默认私钥候选路径。生产环境使用 defaultKeyPaths;
// 测试可替换该函数,避免读取宿主机目录。
var keyPathProvider = defaultKeyPaths

// SetDefaultKeyPathProvider 仅供测试注入默认私钥搜索路径。传入 nil 恢复生产默认。
func SetDefaultKeyPathProvider(fn func() []string) (restore func()) {
	prev := keyPathProvider
	if fn == nil {
		keyPathProvider = defaultKeyPaths
	} else {
		keyPathProvider = fn
	}
	return func() { keyPathProvider = prev }
}

// DefaultPrivateKey 读取运行控制台这台机器上的默认 SSH 私钥。
// 只查找固定路径,不接受浏览器传入的文件路径。
func DefaultPrivateKey() string {
	for _, path := range keyPathProvider() {
		raw, err := os.ReadFile(path)
		if err != nil || len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		if _, err := ssh.ParsePrivateKey(raw); err != nil {
			continue
		}
		return string(raw)
	}
	return ""
}

func defaultKeyPaths() []string {
	var paths []string
	seen := map[string]bool{}
	add := func(path string) {
		path = strings.TrimSpace(path)
		if path == "" || seen[path] {
			return
		}
		seen[path] = true
		paths = append(paths, path)
	}
	if home, err := os.UserHomeDir(); err == nil {
		add(filepath.Join(home, ".ssh", "id_ed25519"))
		add(filepath.Join(home, ".ssh", "id_rsa"))
		add(filepath.Join(home, ".ssh", "id_ecdsa"))
	}
	add("/root/.ssh/id_ed25519")
	add("/root/.ssh/id_rsa")
	add("/root/.ssh/id_ecdsa")
	return paths
}

// ValidateUser 校验可自定义的 Windows SSH 用户名。
func ValidateUser(user string) error {
	user = strings.TrimSpace(user)
	if user == "" {
		return errors.New("SSH 用户名不能为空")
	}
	if !userPattern.MatchString(user) {
		return errors.New("SSH 用户名只能包含字母、数字、点、下划线和短横线")
	}
	return nil
}

// ValidateHost 校验主机地址,仅允许局域网 IP 或主机名,可带端口。
func ValidateHost(host string) error {
	_, _, err := splitHost(host)
	return err
}

func commandFor(action Action) (string, error) {
	switch action {
	case ActionTest:
		return cmdTest, nil
	case ActionShutdown:
		return cmdShutdown, nil
	default:
		return "", errors.New("不允许的 SSH 操作")
	}
}

func splitHost(host string) (string, string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", "", errors.New("主机地址不能为空")
	}
	if strings.ContainsAny(host, " \t\r\n/@\\'\"`;|&$<>(){}[]") {
		return "", "", errors.New("主机地址格式不正确")
	}

	name, port := host, defaultPort
	if h, p, err := net.SplitHostPort(host); err == nil {
		name, port = h, p
	} else if strings.Count(host, ":") == 1 {
		return "", "", errors.New("主机地址端口格式不正确")
	}
	if port == "" {
		port = defaultPort
	}
	if port != defaultPort {
		// 允许自定义端口,但仍须是数字端口。
		if _, err := net.LookupPort("tcp", port); err != nil {
			return "", "", errors.New("主机端口不正确")
		}
	}

	ip := net.ParseIP(name)
	if ip == nil {
		return "", "", errors.New("主机地址必须是局域网 IP")
	}
	if !isLANIP(ip) {
		return "", "", errors.New("主机地址必须是局域网 IP")
	}
	return ip.String(), port, nil
}

func isLANIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

func resolveLAN(name, port string) (string, error) {
	ip := net.ParseIP(name)
	if ip == nil || !isLANIP(ip) {
		return "", errors.New("主机地址必须是局域网 IP")
	}
	return net.JoinHostPort(ip.String(), port), nil
}

func authMethods(cfg Config) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	key := strings.TrimSpace(cfg.PrivateKey)
	if key == "" {
		key = DefaultPrivateKey()
	}
	if key != "" {
		signer, err := ssh.ParsePrivateKey([]byte(key))
		if err != nil {
			return nil, errors.New("SSH 私钥无法解析")
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		methods = append(methods, ssh.Password(cfg.Password))
	}
	if len(methods) == 0 {
		return nil, errors.New("未找到本机 SSH 私钥,请先配置公钥登录或填写密码")
	}
	return methods, nil
}

func hostKeyCallback(expected string, seen *string) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		got := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
		*seen = got
		if expected == "" {
			return nil
		}
		if subtleKeyEqual(expected, got) {
			return nil
		}
		return errors.New("主机 SSH 指纹已变化,已拒绝连接")
	}
}

func subtleKeyEqual(a, b string) bool {
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}

// Run 由控制台后端执行写死的 SSH 操作。action 只能是测试或关机。
func Run(cfg Config, action Action) (Result, error) {
	cmd, err := commandFor(action)
	if err != nil {
		return Result{}, err
	}
	if err := ValidateUser(cfg.User); err != nil {
		return Result{}, err
	}
	name, port, err := splitHost(cfg.Host)
	if err != nil {
		return Result{}, err
	}
	addr, err := resolveLAN(name, port)
	if err != nil {
		return Result{}, err
	}
	methods, err := authMethods(cfg)
	if err != nil {
		return Result{}, err
	}

	var seenHostKey string
	clientCfg := &ssh.ClientConfig{
		User:            strings.TrimSpace(cfg.User),
		Auth:            methods,
		HostKeyCallback: hostKeyCallback(strings.TrimSpace(cfg.HostKey), &seenHostKey),
		Timeout:         dialTimeout,
	}

	conn, err := ssh.Dial("tcp", addr, clientCfg)
	if err != nil {
		return Result{}, wrapDialError(err)
	}
	defer conn.Close()

	session, err := conn.NewSession()
	if err != nil {
		return Result{}, fmt.Errorf("无法建立 SSH 会话: %w", err)
	}
	defer session.Close()

	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr

	done := make(chan error, 1)
	go func() { done <- session.Run(cmd) }()

	var runErr error
	select {
	case runErr = <-done:
	case <-time.After(runTimeout):
		_ = session.Close()
		_ = conn.Close()
		return Result{HostKey: seenHostKey}, errors.New("SSH 命令执行超时")
	}

	out := strings.TrimSpace(stdout.String() + "\n" + stderr.String())
	if action == ActionShutdown && isShutdownDisconnect(runErr) {
		return Result{HostKey: seenHostKey, Output: out}, nil
	}
	if runErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = runErr.Error()
		}
		return Result{HostKey: seenHostKey, Output: out}, fmt.Errorf("SSH 命令失败: %s", msg)
	}
	if action == ActionTest && !strings.Contains(stdout.String(), testMarker) {
		return Result{HostKey: seenHostKey, Output: out}, errors.New("SSH 已连通,但测试命令返回异常")
	}
	return Result{HostKey: seenHostKey, Output: out}, nil
}

func wrapDialError(err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "connection refused"):
		return errors.New("主机拒绝 SSH 连接,请确认 Windows 已安装并启动 OpenSSH Server")
	case strings.Contains(msg, "i/o timeout"), strings.Contains(msg, "timed out"):
		return errors.New("连接主机 SSH 超时,请检查地址、防火墙和主机是否睡眠")
	case strings.Contains(msg, "unable to authenticate"), strings.Contains(msg, "permission denied"):
		return errors.New("SSH 认证失败,请检查用户名、本机公钥或密码")
	case strings.Contains(msg, "主机 SSH 指纹已变化"):
		return err
	default:
		return fmt.Errorf("无法连接主机 SSH: %s", msg)
	}
}

func isShutdownDisconnect(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "eof") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "wsasend")
}
