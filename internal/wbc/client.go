// Package wbc 实现 HA-WBC-2 局域网开机卡的 HTTP API 客户端。
package wbc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Kind 区分设备调用失败的可判定类别。
type Kind int

const (
	KindUnknown Kind = iota
	KindTokenInvalid
	KindBusiness
	KindFormat
	KindNetwork
	KindCanceled
)

// DeviceError 表示设备已应答但返回了错误(如令牌失效、参数错误)。
// 网络不可达等错误不属于 DeviceError。
type DeviceError struct {
	HTTPCode int
	Message  string
	Kind     Kind
}

func (e *DeviceError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("设备返回错误(HTTP %d): %s", e.HTTPCode, e.Message)
	}
	return fmt.Sprintf("设备返回错误(HTTP %d)", e.HTTPCode)
}

// TokenInvalid 仅在有协议证据时为真:HTTP 401 且消息表明令牌失效。
func TokenInvalid(err error) bool {
	var de *DeviceError
	if !errors.As(err, &de) {
		return false
	}
	if de.Kind == KindTokenInvalid {
		return true
	}
	msg := strings.ToLower(de.Message)
	return de.HTTPCode == http.StatusUnauthorized && strings.Contains(msg, "token invalid")
}

// Client HA-WBC-2 设备客户端,可并发使用。
type Client struct {
	hc *http.Client
}

// New 创建客户端,超时较短以适配局域网设备。
func New() *Client {
	return &Client{hc: &http.Client{Timeout: 5 * time.Second}}
}

func (c *Client) do(ctx context.Context, method, addr, path, token string, form url.Values) (map[string]any, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+addr+path, body)
	if err != nil {
		return nil, fmt.Errorf("请求构造失败: %w", err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("设备请求已取消: %w", ctx.Err())
		}
		return nil, fmt.Errorf("无法连接设备 %s: %w", addr, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, &DeviceError{HTTPCode: resp.StatusCode, Message: msg, Kind: KindFormat}
	}
	if st, _ := m["status"].(string); st != "ok" {
		msg, _ := m["msg"].(string)
		if msg == "" {
			msg, _ = m["message"].(string)
		}
		if msg == "" {
			msg = fmt.Sprintf("status=%v", m["status"])
		}
		kind := KindBusiness
		if resp.StatusCode == http.StatusUnauthorized && strings.Contains(strings.ToLower(msg), "token invalid") {
			kind = KindTokenInvalid
		}
		return nil, &DeviceError{HTTPCode: resp.StatusCode, Message: msg, Kind: kind}
	}
	if resp.StatusCode/100 != 2 {
		kind := KindBusiness
		if resp.StatusCode == http.StatusUnauthorized {
			kind = KindTokenInvalid
		}
		return nil, &DeviceError{HTTPCode: resp.StatusCode, Kind: kind}
	}
	return m, nil
}

func boolForm(key string, v bool) url.Values {
	return url.Values{key: {fmt.Sprintf("%t", v)}}
}

func ctxOrBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// Login 用 WiFi 密码登录设备,返回访问令牌 tK。
func (c *Client) Login(ctx context.Context, addr, password string) (string, error) {
	m, err := c.do(ctxOrBackground(ctx), http.MethodPost, addr, "/api/login", "", url.Values{"password": {password}})
	if err != nil {
		var de *DeviceError
		if errors.As(err, &de) {
			return "", fmt.Errorf("设备登录失败,请检查 WiFi 密码: %w", err)
		}
		return "", err
	}
	tk, _ := m["tK"].(string)
	if tk == "" {
		return "", fmt.Errorf("设备未返回令牌")
	}
	return tk, nil
}

// GetConnectStatus 连接状态(无需认证)。
func (c *Client) GetConnectStatus(ctx context.Context, addr string) (map[string]any, error) {
	return c.do(ctxOrBackground(ctx), http.MethodGet, addr, "/api/getConnectStatus", "", nil)
}

// GetUpdateProgress 固件更新进度(无需认证)。
func (c *Client) GetUpdateProgress(ctx context.Context, addr string) (map[string]any, error) {
	return c.do(ctxOrBackground(ctx), http.MethodGet, addr, "/api/getUpdateProgress", "", nil)
}

// GetDeviceInfo 设备详细信息。
func (c *Client) GetDeviceInfo(ctx context.Context, addr, token string) (map[string]any, error) {
	return c.do(ctxOrBackground(ctx), http.MethodGet, addr, "/api/getDeviceInfo", token, nil)
}

// GetDeviceState 获取温度、主机电源、来电自启与童锁状态。
func (c *Client) GetDeviceState(ctx context.Context, addr, token string) (map[string]any, error) {
	return c.do(ctxOrBackground(ctx), http.MethodGet, addr, "/api/getDeviceState?lang=zh", token, nil)
}

// VerifyToken 校验令牌有效性。
func (c *Client) VerifyToken(ctx context.Context, addr, token string) error {
	_, err := c.do(ctxOrBackground(ctx), http.MethodGet, addr, "/api/verifyToken", token, nil)
	return err
}

// SetWiFi 配置设备 WiFi。
func (c *Client) SetWiFi(ctx context.Context, addr, token, ssid, password string) (map[string]any, error) {
	return c.do(ctxOrBackground(ctx), http.MethodPost, addr, "/api/setWiFi", token, url.Values{"ssid": {ssid}, "password": {password}})
}

// GetWifiList 扫描附近 WiFi。
func (c *Client) GetWifiList(ctx context.Context, addr, token string) (map[string]any, error) {
	return c.do(ctxOrBackground(ctx), http.MethodGet, addr, "/api/getWifiList", token, nil)
}

// Restart 重启开机卡。
func (c *Client) Restart(ctx context.Context, addr, token string) (map[string]any, error) {
	return c.do(ctxOrBackground(ctx), http.MethodPost, addr, "/api/restart", token, nil)
}

// SetPowerState 控制主机开机/关机。
func (c *Client) SetPowerState(ctx context.Context, addr, token string, on bool) (map[string]any, error) {
	return c.do(ctxOrBackground(ctx), http.MethodPost, addr, "/api/setPowerState", token, boolForm("state", on))
}

// SetAutoStartState 设置来电自启动。
func (c *Client) SetAutoStartState(ctx context.Context, addr, token string, on bool) (map[string]any, error) {
	return c.do(ctxOrBackground(ctx), http.MethodPost, addr, "/api/setAutoStartState", token, boolForm("state", on))
}

// SetChildLockState 设置童锁。
func (c *Client) SetChildLockState(ctx context.Context, addr, token string, on bool) (map[string]any, error) {
	return c.do(ctxOrBackground(ctx), http.MethodPost, addr, "/api/setChildLockState", token, boolForm("state", on))
}

// SetForceShutdown 强制关机(长按电源效果)。
func (c *Client) SetForceShutdown(ctx context.Context, addr, token string) (map[string]any, error) {
	return c.do(ctxOrBackground(ctx), http.MethodPost, addr, "/api/setForceShutdown", token, nil)
}

// FactoryReset 恢复出厂设置。
func (c *Client) FactoryReset(ctx context.Context, addr, token string) (map[string]any, error) {
	return c.do(ctxOrBackground(ctx), http.MethodPost, addr, "/api/factoryReset", token, nil)
}

// CheckUpdate 检查固件更新。设备以 fail 返回“已经是最新版本”时按正常结果处理。
func (c *Client) CheckUpdate(ctx context.Context, addr, token, fsVersion string) (map[string]any, error) {
	path := "/api/checkUpdate?fs_version=" + url.QueryEscape(fsVersion) + "&lang=zh"
	res, err := c.do(ctxOrBackground(ctx), http.MethodGet, addr, path, token, nil)
	if err != nil {
		var de *DeviceError
		if errors.As(err, &de) && strings.Contains(de.Message, "已经是最新版本") {
			return map[string]any{"status": "ok", "latest": true, "message": de.Message}, nil
		}
		return nil, err
	}
	return res, nil
}

// FirmwareUpdate 执行固件更新。
func (c *Client) FirmwareUpdate(ctx context.Context, addr, token string) (map[string]any, error) {
	return c.do(ctxOrBackground(ctx), http.MethodPost, addr, "/api/firmwareUpdate", token, nil)
}

// IsNetworkError 判断是否为连接失败或超时。
func IsNetworkError(err error) bool {
	if err == nil {
		return false
	}
	var de *DeviceError
	if errors.As(err, &de) {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) || strings.Contains(err.Error(), "无法连接设备")
}
