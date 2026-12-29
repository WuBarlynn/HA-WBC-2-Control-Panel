// Package device 统一 Web 与 HomeKit 的设备会话、状态读取和控制动作。
package device

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"ha-wbc-console/internal/sshwin"
	"ha-wbc-console/internal/store"
	"ha-wbc-console/internal/wbc"
)

// Store 是设备服务需要的持久化接口。
type Store interface {
	Device(id string) (store.Device, bool)
	Devices() []store.Device
	SetDeviceToken(id, token string) error
	SetDeviceFlag(id, flag string, v bool) error
	SetDeviceSSHHostKey(id, hostKey string) error
}

// Client 是开机卡协议接口。
type Client interface {
	Login(ctx context.Context, addr, password string) (string, error)
	GetConnectStatus(ctx context.Context, addr string) (map[string]any, error)
	GetDeviceInfo(ctx context.Context, addr, token string) (map[string]any, error)
	GetDeviceState(ctx context.Context, addr, token string) (map[string]any, error)
	GetUpdateProgress(ctx context.Context, addr string) (map[string]any, error)
	GetWifiList(ctx context.Context, addr, token string) (map[string]any, error)
	CheckUpdate(ctx context.Context, addr, token, fsVersion string) (map[string]any, error)
	SetPowerState(ctx context.Context, addr, token string, on bool) (map[string]any, error)
	SetAutoStartState(ctx context.Context, addr, token string, on bool) (map[string]any, error)
	SetChildLockState(ctx context.Context, addr, token string, on bool) (map[string]any, error)
	SetForceShutdown(ctx context.Context, addr, token string) (map[string]any, error)
	SetWiFi(ctx context.Context, addr, token, ssid, password string) (map[string]any, error)
	Restart(ctx context.Context, addr, token string) (map[string]any, error)
	FirmwareUpdate(ctx context.Context, addr, token string) (map[string]any, error)
	FactoryReset(ctx context.Context, addr, token string) (map[string]any, error)
}

// SSHRunner 执行固定 SSH 动作。
type SSHRunner interface {
	Run(cfg sshwin.Config, action sshwin.Action) (sshwin.Result, error)
}

type defaultSSH struct{}

func (defaultSSH) Run(cfg sshwin.Config, action sshwin.Action) (sshwin.Result, error) {
	return sshwin.Run(cfg, action)
}

// UnknownResultError 表示命令已发出但结果未知,禁止自动重发。
type UnknownResultError struct {
	Op  string
	Err error
}

func (e *UnknownResultError) Error() string {
	if e.Err != nil {
		return "命令结果未知,请核对设备实际状态: " + e.Err.Error()
	}
	return "命令结果未知,请核对设备实际状态"
}

func (e *UnknownResultError) Unwrap() error { return e.Err }

// HostKeySaveError 表示 SSH 已执行但主机指纹未保存。
type HostKeySaveError struct {
	Err error
}

func (e *HostKeySaveError) Error() string {
	if e.Err != nil {
		return "SSH 已执行,但主机指纹未保存: " + e.Err.Error()
	}
	return "SSH 已执行,但主机指纹未保存"
}

func (e *HostKeySaveError) Unwrap() error { return e.Err }

// Service 按设备协调登录、读取和互斥写操作。
type Service struct {
	store Store
	wbc   Client
	ssh   SSHRunner

	mu       sync.Mutex
	versions map[string]uint64
	logins   map[string]*loginCall
	locks    map[string]*sync.Mutex
	lockRefs map[string]int

	now          func() time.Time
	limit        chan struct{}
	cache        map[string]cacheEntry
	inflight     map[string]*inflightRead
	unprobed     map[string]bool
	inFlightN    int
	peakInFlight int
	overviewWait time.Duration
	readGen      map[string]uint64
}

type loginCall struct {
	done  chan struct{}
	token string
	err   error
}

// New 创建设备服务。ssh 为空时使用真实 sshwin.Run。
func New(st Store, client Client, ssh SSHRunner) *Service {
	if client == nil {
		client = wbc.New()
	}
	if ssh == nil {
		ssh = defaultSSH{}
	}
	return &Service{
		store:        st,
		wbc:          client,
		ssh:          ssh,
		versions:     make(map[string]uint64),
		logins:       make(map[string]*loginCall),
		locks:        make(map[string]*sync.Mutex),
		lockRefs:     make(map[string]int),
		now:          time.Now,
		limit:        make(chan struct{}, defaultConcurrency),
		cache:        make(map[string]cacheEntry),
		inflight:     make(map[string]*inflightRead),
		unprobed:     make(map[string]bool),
		overviewWait: overviewBudget,
		readGen:      make(map[string]uint64),
	}
}

// SetClock 仅供测试注入时钟。
func (s *Service) SetClock(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
}

// Invalidate 在改地址、改认证或删除设备后使旧结果失效。
func (s *Service) Invalidate(id string) {
	s.mu.Lock()
	s.versions[id]++
	delete(s.logins, loginKey(id, s.versions[id]-1))
	s.mu.Unlock()
	s.dropCache(id)
}

// Forget 删除设备后回收版本、登录合并和空闲锁。
func (s *Service) Forget(id string) {
	s.mu.Lock()
	s.versions[id]++
	if s.lockRefs[id] == 0 {
		delete(s.locks, id)
		delete(s.lockRefs, id)
	}
	delete(s.unprobed, id)
	s.mu.Unlock()
	s.dropCache(id)
}

func (s *Service) versionOf(id string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.versions[id]
}

func loginKey(id string, ver uint64) string {
	return id + "@" + itoa(ver)
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func (s *Service) load(id string) (store.Device, uint64, error) {
	dev, ok := s.store.Device(id)
	if !ok {
		return store.Device{}, 0, store.ErrNotFound
	}
	return dev, s.versionOf(id), nil
}

func (s *Service) saveToken(id string, ver uint64, snap store.Device, token string) {
	if s.versionOf(id) != ver {
		return
	}
	cur, ok := s.store.Device(id)
	if !ok || cur.Addr != snap.Addr || cur.Password != snap.Password {
		return
	}
	if err := s.store.SetDeviceToken(id, token); err != nil {
		log.Printf("[device] 登录成功但令牌未保存 device=%s", id)
	}
}

func (s *Service) saveHostKey(id string, ver uint64, snap store.Device, hostKey string) error {
	if s.versionOf(id) != ver {
		return nil
	}
	cur, ok := s.store.Device(id)
	if !ok || cur.HostAddr != snap.HostAddr || cur.SSHUser != snap.SSHUser {
		return nil
	}
	if err := s.store.SetDeviceSSHHostKey(id, hostKey); err != nil {
		log.Printf("[device] 主机指纹未保存 device=%s", id)
		return &HostKeySaveError{Err: err}
	}
	return nil
}

func sshConfig(d store.Device) sshwin.Config {
	return sshwin.Config{
		Host:       d.HostAddr,
		User:       d.SSHUser,
		Password:   d.SSHPassword,
		PrivateKey: d.SSHPrivateKey,
		HostKey:    d.SSHHostKey,
	}
}

func sshReady(d store.Device) bool {
	return sshwin.Configured(d.HostAddr, d.SSHUser, d.SSHPassword, d.SSHPrivateKey)
}

func IsUnknownResult(err error) bool {
	var u *UnknownResultError
	return errors.As(err, &u)
}
