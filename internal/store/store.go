// Package store 提供基于 JSON 文件的持久化:管理员密码哈希与开机卡设备列表。
package store

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const pbkdf2Iterations = 120000

var (
	ErrNotFound         = errors.New("设备不存在")
	ErrDuplicateAddr    = errors.New("设备地址已存在")
	ErrPersist          = errors.New("保存配置失败")
	ErrBadPassword      = errors.New("密码错误")
	ErrAlreadySetup     = errors.New("系统已初始化")
	ErrNotInitialized   = errors.New("系统尚未初始化")
	ErrAPITokenNotFound = errors.New("API Token 不存在")
	ErrPasskeyNotFound  = errors.New("通行密钥不存在")
)

type persistError struct {
	err error
}

func (e persistError) Error() string { return ErrPersist.Error() }
func (e persistError) Unwrap() error { return e.err }

func (e persistError) Is(target error) bool { return target == ErrPersist }

// Device 一张开机卡的配置与缓存状态。
type Device struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Addr     string `json:"addr"`     // 设备 IP(可带端口)
	Password string `json:"password"` // 设备 WiFi 密码,用于登录设备
	Token    string `json:"token,omitempty"`
	// 设备 API 不提供读取接口,记录最近一次设置的值
	AutoStart *bool `json:"autoStart,omitempty"`
	ChildLock *bool `json:"childLock,omitempty"`
	// Windows 安全关机:由控制台后端经 SSH 执行写死命令,浏览器不直连主机。
	HostAddr      string    `json:"hostAddr,omitempty"`
	SSHUser       string    `json:"sshUser,omitempty"`
	SSHPassword   string    `json:"sshPassword,omitempty"`
	SSHPrivateKey string    `json:"sshPrivateKey,omitempty"`
	SSHHostKey    string    `json:"sshHostKey,omitempty"`
	CreatedAt     time.Time `json:"createdAt"`
}

// DeviceSSH 是一台主机的 SSH 关机配置。Password / PrivateKey 为空表示保持原值。
type DeviceSSH struct {
	HostAddr      string
	User          string
	Password      string
	PrivateKey    string
	ClearPassword bool
}

// Passkey 一条已注册的通行密钥(WebAuthn 凭证)。
type Passkey struct {
	ID         string    `json:"id"` // 凭证 ID(base64url)
	Name       string    `json:"name"`
	RPID       string    `json:"rpId"` // 注册时绑定的域名
	Alg        int64     `json:"alg"`
	PublicKey  []byte    `json:"publicKey"` // COSE 公钥原始字节
	SignCount  uint32    `json:"signCount"`
	CreatedAt  time.Time `json:"createdAt"`
	LastUsedAt time.Time `json:"lastUsedAt,omitzero"`
}

// APIToken 一条持久化的应用层 API 令牌(仅存哈希,明文只在创建时返回一次)。
type APIToken struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Hash       string    `json:"hash"`   // sha256 hex of plaintext token
	Prefix     string    `json:"prefix"` // plaintext 前缀,便于识别
	Scopes     []string  `json:"scopes"`
	CreatedAt  time.Time `json:"createdAt"`
	LastUsedAt time.Time `json:"lastUsedAt,omitzero"`
}

// HomeKitConfig 是 Apple 家庭桥接服务的持久化配置。
type HomeKitConfig struct {
	Enabled bool   `json:"enabled"`
	Name    string `json:"name"`
	Pin     string `json:"pin"`     // 8 位纯数字,展示时再加入连字符
	Port    int    `json:"port"`    // HAP TCP 监听端口
	SetupID string `json:"setupId"` // HomeKit 二维码使用的稳定 4 位标识
}

type persisted struct {
	AdminHash   string            `json:"adminHash"`
	UserHandle  []byte            `json:"userHandle,omitempty"` // WebAuthn 用户句柄
	Devices     []*Device         `json:"devices"`
	Passkeys    []*Passkey        `json:"passkeys,omitempty"`
	APITokens   []*APIToken       `json:"apiTokens,omitempty"`
	HomeKit     HomeKitConfig     `json:"homeKit,omitempty"`
	HomeKitData map[string][]byte `json:"homeKitData,omitempty"` // HAP 桥身份、密钥与控制器配对记录
}

// Store 线程安全的 JSON 文件存储。
type Store struct {
	mu           sync.RWMutex
	path         string
	data         persisted
	persistCount int
	writeHook    func(path string, payload []byte) error
	pendingUsage map[string]time.Time
	usageEvery   time.Duration
	stopUsage    chan struct{}
	usageOnce    sync.Once
}

// PersistCount 返回成功提交到磁盘的次数。
func (s *Store) PersistCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.persistCount
}

// SetWriteHook 仅供测试替换原子写盘。返回 restore 以恢复默认实现。
func (s *Store) SetWriteHook(fn func(path string, payload []byte) error) func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.writeHook
	s.writeHook = fn
	return func() {
		s.mu.Lock()
		s.writeHook = prev
		s.mu.Unlock()
	}
}

// Open 读取(或准备创建)指定路径的数据文件。
func Open(path string) (*Store, error) {
	s := &Store{path: path}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("读取数据文件失败: %w", err)
	}
	if err := json.Unmarshal(b, &s.data); err != nil {
		return nil, fmt.Errorf("数据文件格式错误: %w", err)
	}
	return s, nil
}

// save 将当前内存状态原子写入磁盘,调用方需持有写锁。
func (s *Store) save() error {
	return s.savePersisted(s.data)
}

func (s *Store) savePersisted(data persisted) error {
	b, err := json.MarshalIndent(&data, "", "  ")
	if err != nil {
		return persistError{err: err}
	}
	if s.writeHook != nil {
		if err := s.writeHook(s.path, b); err != nil {
			return persistError{err: err}
		}
		s.persistCount++
		return nil
	}
	if err := writeAtomic(s.path, b); err != nil {
		return persistError{err: err}
	}
	s.persistCount++
	return nil
}

func writeAtomic(path string, b []byte) error {
	dir := filepath.Dir(path)
	if dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// 尽力同步目录项；部分平台/文件系统不支持目录 Sync，数据文件本身已同步。
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func cloneBytes(in []byte) []byte {
	if in == nil {
		return nil
	}
	return append([]byte(nil), in...)
}

func cloneBool(v *bool) *bool {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func cloneDevice(d *Device) *Device {
	if d == nil {
		return nil
	}
	cp := *d
	cp.AutoStart = cloneBool(d.AutoStart)
	cp.ChildLock = cloneBool(d.ChildLock)
	return &cp
}

func clonePasskey(p *Passkey) *Passkey {
	if p == nil {
		return nil
	}
	cp := *p
	cp.PublicKey = cloneBytes(p.PublicKey)
	return &cp
}

func cloneAPIToken(t *APIToken) *APIToken {
	if t == nil {
		return nil
	}
	cp := *t
	if t.Scopes != nil {
		cp.Scopes = append([]string(nil), t.Scopes...)
	}
	return &cp
}

func clonePersisted(src persisted) persisted {
	dst := persisted{
		AdminHash: src.AdminHash,
		HomeKit:   src.HomeKit,
	}
	dst.UserHandle = cloneBytes(src.UserHandle)
	if src.Devices != nil {
		dst.Devices = make([]*Device, len(src.Devices))
		for i, d := range src.Devices {
			dst.Devices[i] = cloneDevice(d)
		}
	}
	if src.Passkeys != nil {
		dst.Passkeys = make([]*Passkey, len(src.Passkeys))
		for i, p := range src.Passkeys {
			dst.Passkeys[i] = clonePasskey(p)
		}
	}
	if src.APITokens != nil {
		dst.APITokens = make([]*APIToken, len(src.APITokens))
		for i, tok := range src.APITokens {
			dst.APITokens[i] = cloneAPIToken(tok)
		}
	}
	if src.HomeKitData != nil {
		dst.HomeKitData = make(map[string][]byte, len(src.HomeKitData))
		for k, v := range src.HomeKitData {
			dst.HomeKitData[k] = cloneBytes(v)
		}
	}
	return dst
}

// commitLocked 在候选副本上修改,写盘成功后再替换内存。调用方需持有写锁。
func (s *Store) commitLocked(mutate func(next *persisted) error) error {
	next := clonePersisted(s.data)
	if err := mutate(&next); err != nil {
		return err
	}
	if err := s.savePersisted(next); err != nil {
		return err
	}
	s.data = next
	return nil
}

func findDevice(data *persisted, id string) *Device {
	for _, d := range data.Devices {
		if d.ID == id {
			return d
		}
	}
	return nil
}

func duplicateAddr(data *persisted, addr, skipID string) *Device {
	for _, d := range data.Devices {
		if d.ID != skipID && d.Addr == addr {
			return d
		}
	}
	return nil
}

// ---- 管理员密码 ----

// Initialized 是否已设置管理员密码。
func (s *Store) Initialized() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.AdminHash != ""
}

// SetupAdmin 首次设置管理员密码。
func (s *Store) SetupAdmin(password string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.AdminHash != "" {
		return ErrAlreadySetup
	}
	hash := hashPassword(password)
	return s.commitLocked(func(next *persisted) error {
		next.AdminHash = hash
		return nil
	})
}

// CheckAdmin 校验管理员密码。
func (s *Store) CheckAdmin(password string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.data.AdminHash == "" {
		return false
	}
	return verifyPassword(s.data.AdminHash, password)
}

// ChangeAdmin 修改管理员密码。
func (s *Store) ChangeAdmin(oldPassword, newPassword string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.AdminHash == "" {
		return ErrNotInitialized
	}
	if !verifyPassword(s.data.AdminHash, oldPassword) {
		return ErrBadPassword
	}
	hash := hashPassword(newPassword)
	return s.commitLocked(func(next *persisted) error {
		next.AdminHash = hash
		return nil
	})
}

// ---- 设备管理 ----

// Devices 返回全部设备的副本。
func (s *Store) Devices() []Device {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Device, 0, len(s.data.Devices))
	for _, d := range s.data.Devices {
		out = append(out, *d)
	}
	return out
}

// Device 按 ID 查找设备。
func (s *Store) Device(id string) (Device, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, d := range s.data.Devices {
		if d.ID == id {
			return *d, true
		}
	}
	return Device{}, false
}

func applySSH(d *Device, cfg DeviceSSH) {
	host := strings.TrimSpace(cfg.HostAddr)
	user := strings.TrimSpace(cfg.User)
	if d.HostAddr != host || d.SSHUser != user {
		d.SSHHostKey = ""
	}
	d.HostAddr = host
	d.SSHUser = user
	if cfg.ClearPassword {
		d.SSHPassword = ""
	} else if cfg.Password != "" {
		d.SSHPassword = cfg.Password
	}
	if cfg.PrivateKey != "" {
		d.SSHPrivateKey = cfg.PrivateKey
	}
	if host == "" && user == "" {
		d.SSHPassword = ""
		d.SSHPrivateKey = ""
		d.SSHHostKey = ""
	}
}

// AddDevice 添加设备。
func (s *Store) AddDevice(name, addr, password string) (Device, error) {
	return s.AddDeviceWithSSH(name, addr, password, nil)
}

// AddDeviceWithSSH 一次提交设备基本字段和可选 SSH 配置。
func (s *Store) AddDeviceWithSSH(name, addr, password string, ssh *DeviceSSH) (Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if other := duplicateAddr(&s.data, addr, ""); other != nil {
		return Device{}, fmt.Errorf("%w: %s (%s)", ErrDuplicateAddr, addr, other.Name)
	}
	dev := &Device{
		ID:        randomID(),
		Name:      name,
		Addr:      addr,
		Password:  password,
		CreatedAt: time.Now(),
	}
	if ssh != nil {
		applySSH(dev, *ssh)
	}
	if err := s.commitLocked(func(next *persisted) error {
		if other := duplicateAddr(next, addr, ""); other != nil {
			return fmt.Errorf("%w: %s (%s)", ErrDuplicateAddr, addr, other.Name)
		}
		next.Devices = append(next.Devices, cloneDevice(dev))
		return nil
	}); err != nil {
		return Device{}, err
	}
	return *cloneDevice(dev), nil
}

// UpdateDevice 更新设备信息;password 为空表示保持不变。
func (s *Store) UpdateDevice(id, name, addr, password string) (Device, error) {
	return s.UpdateDeviceWithSSH(id, name, addr, password, nil)
}

// UpdateDeviceWithSSH 一次提交设备基本字段和 SSH 配置。ssh 为 nil 时不改 SSH。
func (s *Store) UpdateDeviceWithSSH(id, name, addr, password string, ssh *DeviceSSH) (Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out Device
	err := s.commitLocked(func(next *persisted) error {
		d := findDevice(next, id)
		if d == nil {
			return ErrNotFound
		}
		if other := duplicateAddr(next, addr, id); other != nil {
			return fmt.Errorf("%w: %s (%s)", ErrDuplicateAddr, addr, other.Name)
		}
		if d.Addr != addr {
			d.Token = ""
		}
		d.Name = name
		d.Addr = addr
		if password != "" {
			d.Password = password
			d.Token = ""
		}
		if ssh != nil {
			applySSH(d, *ssh)
		}
		out = *cloneDevice(d)
		return nil
	})
	if err != nil {
		return Device{}, err
	}
	return out, nil
}

// UpdateDeviceSSH 保存主机 SSH 关机配置。主机或用户名变化时清除已记录的主机指纹。
func (s *Store) UpdateDeviceSSH(id string, cfg DeviceSSH) (Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out Device
	err := s.commitLocked(func(next *persisted) error {
		d := findDevice(next, id)
		if d == nil {
			return ErrNotFound
		}
		applySSH(d, cfg)
		out = *cloneDevice(d)
		return nil
	})
	if err != nil {
		return Device{}, err
	}
	return out, nil
}

// SetDeviceSSHHostKey 记录首次成功连接时的主机公钥。
func (s *Store) SetDeviceSSHHostKey(id, hostKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitLocked(func(next *persisted) error {
		d := findDevice(next, id)
		if d == nil {
			return ErrNotFound
		}
		d.SSHHostKey = strings.TrimSpace(hostKey)
		return nil
	})
}

// DeleteDevice 删除设备。
func (s *Store) DeleteDevice(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitLocked(func(next *persisted) error {
		for i, d := range next.Devices {
			if d.ID == id {
				next.Devices = append(next.Devices[:i], next.Devices[i+1:]...)
				return nil
			}
		}
		return ErrNotFound
	})
}

// SetDeviceToken 缓存设备登录令牌。令牌未变化时跳过保存。
func (s *Store) SetDeviceToken(id, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := findDevice(&s.data, id)
	if d == nil {
		return ErrNotFound
	}
	if d.Token == token {
		return nil
	}
	return s.commitLocked(func(next *persisted) error {
		cur := findDevice(next, id)
		if cur == nil {
			return ErrNotFound
		}
		cur.Token = token
		return nil
	})
}

// SetDeviceFlag 记录最近一次设置的开关值,flag 取 "autoStart" 或 "childLock"。
func (s *Store) SetDeviceFlag(id, flag string, v bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitLocked(func(next *persisted) error {
		d := findDevice(next, id)
		if d == nil {
			return ErrNotFound
		}
		val := v
		switch flag {
		case "autoStart":
			d.AutoStart = &val
		case "childLock":
			d.ChildLock = &val
		}
		return nil
	})
}

// ---- HomeKit 配置与协议存储 ----

// HomeKitConfig 返回当前桥接配置的副本。
func (s *Store) HomeKitConfig() HomeKitConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.HomeKit
}

// SetHomeKitConfig 保存桥接配置。
func (s *Store) SetHomeKitConfig(cfg HomeKitConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitLocked(func(next *persisted) error {
		next.HomeKit = cfg
		return nil
	})
}

// HomeKitStore 将现有原子 JSON 存储适配为 HAP 所需的键值存储。
type HomeKitStore struct {
	s *Store
}

func (s *Store) HomeKitStore() *HomeKitStore {
	return &HomeKitStore{s: s}
}

func (h *HomeKitStore) Set(key string, value []byte) error {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	cp := cloneBytes(value)
	return h.s.commitLocked(func(next *persisted) error {
		if next.HomeKitData == nil {
			next.HomeKitData = make(map[string][]byte)
		}
		next.HomeKitData[key] = cp
		return nil
	})
}

func (h *HomeKitStore) Get(key string) ([]byte, error) {
	h.s.mu.RLock()
	defer h.s.mu.RUnlock()
	value, ok := h.s.data.HomeKitData[key]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), value...), nil
}

func (h *HomeKitStore) Delete(key string) error {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	if _, ok := h.s.data.HomeKitData[key]; !ok {
		return os.ErrNotExist
	}
	return h.s.commitLocked(func(next *persisted) error {
		if _, ok := next.HomeKitData[key]; !ok {
			return os.ErrNotExist
		}
		delete(next.HomeKitData, key)
		return nil
	})
}

func (h *HomeKitStore) KeysWithSuffix(suffix string) ([]string, error) {
	h.s.mu.RLock()
	defer h.s.mu.RUnlock()
	keys := make([]string, 0)
	for key := range h.s.data.HomeKitData {
		if strings.HasSuffix(key, suffix) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

// ClearHomeKitPairings 清除 Apple 控制器授权,保留桥的身份和密钥。
func (s *Store) ClearHomeKitPairings() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitLocked(func(next *persisted) error {
		kept := make(map[string][]byte, len(next.HomeKitData))
		for key, value := range next.HomeKitData {
			if !strings.HasSuffix(key, ".pairing") {
				kept[key] = value
			}
		}
		next.HomeKitData = kept
		return nil
	})
}

// HomeKitPairingCount 返回已授权 Apple 控制器数量。
func (s *Store) HomeKitPairingCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for key := range s.data.HomeKitData {
		if strings.HasSuffix(key, ".pairing") {
			n++
		}
	}
	return n
}

// ---- 通行密钥 ----

// EnsureUserHandle 返回 WebAuthn 用户句柄,首次调用时生成并持久化。
func (s *Store) EnsureUserHandle() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.data.UserHandle) > 0 {
		out := make([]byte, len(s.data.UserHandle))
		copy(out, s.data.UserHandle)
		return out, nil
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	if err := s.commitLocked(func(next *persisted) error {
		next.UserHandle = cloneBytes(b)
		return nil
	}); err != nil {
		return nil, err
	}
	return cloneBytes(b), nil
}

// Passkeys 返回全部通行密钥的副本。
func (s *Store) Passkeys() []Passkey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Passkey, 0, len(s.data.Passkeys))
	for _, p := range s.data.Passkeys {
		out = append(out, *p)
	}
	return out
}

// PasskeysForRP 返回绑定到指定 rpID 的通行密钥。
func (s *Store) PasskeysForRP(rpID string) []Passkey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Passkey, 0)
	for _, p := range s.data.Passkeys {
		if p.RPID == rpID {
			out = append(out, *p)
		}
	}
	return out
}

// PasskeyByID 按凭证 ID 查找。
func (s *Store) PasskeyByID(id string) (Passkey, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.data.Passkeys {
		if p.ID == id {
			return *p, true
		}
	}
	return Passkey{}, false
}

// AddPasskey 保存新的通行密钥。
func (s *Store) AddPasskey(pk Passkey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.data.Passkeys {
		if p.ID == pk.ID {
			return errors.New("该通行密钥已注册")
		}
	}
	return s.commitLocked(func(next *persisted) error {
		for _, p := range next.Passkeys {
			if p.ID == pk.ID {
				return errors.New("该通行密钥已注册")
			}
		}
		next.Passkeys = append(next.Passkeys, clonePasskey(&pk))
		return nil
	})
}

// DeletePasskey 删除通行密钥。
func (s *Store) DeletePasskey(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitLocked(func(next *persisted) error {
		for i, p := range next.Passkeys {
			if p.ID == id {
				next.Passkeys = append(next.Passkeys[:i], next.Passkeys[i+1:]...)
				return nil
			}
		}
		return ErrPasskeyNotFound
	})
}

// UpdatePasskeyUsage 更新签名计数与最近使用时间。
func (s *Store) UpdatePasskeyUsage(id string, signCount uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for _, p := range s.data.Passkeys {
		if p.ID == id {
			found = true
			break
		}
	}
	if !found {
		return
	}
	_ = s.commitLocked(func(next *persisted) error {
		for _, p := range next.Passkeys {
			if p.ID == id {
				p.SignCount = signCount
				p.LastUsedAt = time.Now()
				return nil
			}
		}
		return nil
	})
}

// ---- API Token ----

// DefaultAPITokenScopes 助手自动化默认权限:可读总览/设备状态 + 电源控制。
var DefaultAPITokenScopes = []string{"read", "power"}

// KnownAPITokenScopes 合法 scope 列表。
var KnownAPITokenScopes = []string{"read", "power"}

// APITokens 返回全部 API Token 的副本(含哈希,调用方勿对外暴露 Hash)。
func (s *Store) APITokens() []APIToken {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]APIToken, 0, len(s.data.APITokens))
	for _, t := range s.data.APITokens {
		out = append(out, *t)
	}
	return out
}

// APITokenByID 按 ID 查找。
func (s *Store) APITokenByID(id string) (APIToken, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.data.APITokens {
		if t.ID == id {
			return *t, true
		}
	}
	return APIToken{}, false
}

// FindAPITokenByPlain 用明文令牌做常量时间哈希比对;命中则返回副本。
func (s *Store) FindAPITokenByPlain(plain string) (APIToken, bool) {
	if plain == "" {
		return APIToken{}, false
	}
	want := hashAPIToken(plain)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.data.APITokens {
		if subtle.ConstantTimeCompare([]byte(t.Hash), []byte(want)) == 1 {
			return *t, true
		}
	}
	return APIToken{}, false
}

// CreateAPIToken 生成明文令牌并持久化其哈希。返回 (记录不含明文, 明文, error)。
// scopes 为空时使用 DefaultAPITokenScopes。
func (s *Store) CreateAPIToken(name string, scopes []string) (APIToken, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "api-token"
	}
	scopes = normalizeScopes(scopes)
	plain, err := generateAPITokenPlain()
	if err != nil {
		return APIToken{}, "", err
	}
	rec := APIToken{
		ID:        randomID(),
		Name:      name,
		Hash:      hashAPIToken(plain),
		Prefix:    tokenPrefix(plain),
		Scopes:    scopes,
		CreatedAt: time.Now(),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.commitLocked(func(next *persisted) error {
		next.APITokens = append(next.APITokens, cloneAPIToken(&rec))
		return nil
	}); err != nil {
		return APIToken{}, "", err
	}
	return rec, plain, nil
}

// DeleteAPIToken 吊销并删除。
func (s *Store) DeleteAPIToken(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.commitLocked(func(next *persisted) error {
		for i, t := range next.APITokens {
			if t.ID == id {
				next.APITokens = append(next.APITokens[:i], next.APITokens[i+1:]...)
				return nil
			}
		}
		return ErrAPITokenNotFound
	})
	if err == nil {
		delete(s.pendingUsage, id)
	}
	return err
}

// TouchAPITokenUsage 更新最近使用时间(尽力写入)。
func (s *Store) TouchAPITokenUsage(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for _, t := range s.data.APITokens {
		if t.ID == id {
			found = true
			if t.LastUsedAt.Before(time.Now()) {
				t.LastUsedAt = time.Now()
			}
			break
		}
	}
	if !found {
		return
	}
	if s.pendingUsage == nil {
		s.pendingUsage = make(map[string]time.Time)
	}
	s.pendingUsage[id] = time.Now()
	s.usageOnce.Do(func() {
		s.stopUsage = make(chan struct{})
		every := s.usageEvery
		if every <= 0 {
			every = 5 * time.Minute
		}
		stop := s.stopUsage
		go s.usageLoop(every, stop)
	})
}

func (s *Store) usageLoop(every time.Duration, stop <-chan struct{}) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			_ = s.FlushAPITokenUsage()
		case <-stop:
			return
		}
	}
}

// SetUsageFlushInterval 仅供测试缩短统计落盘周期。
func (s *Store) SetUsageFlushInterval(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.usageEvery = d
}

// FlushAPITokenUsage 把待写的 Token 使用时间提交到磁盘。
func (s *Store) FlushAPITokenUsage() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pendingUsage) == 0 {
		return nil
	}
	pending := s.pendingUsage
	s.pendingUsage = make(map[string]time.Time)
	err := s.commitLocked(func(next *persisted) error {
		for id, used := range pending {
			for _, t := range next.APITokens {
				if t.ID == id && t.LastUsedAt.Before(used) {
					t.LastUsedAt = used
				}
			}
		}
		return nil
	})
	if err != nil {
		for id, used := range pending {
			if old, ok := s.pendingUsage[id]; !ok || old.Before(used) {
				s.pendingUsage[id] = used
			}
		}
		return err
	}
	return nil
}

// Close 停止统计循环并尽力刷新待写使用时间。
func (s *Store) Close() error {
	s.mu.Lock()
	stop := s.stopUsage
	s.stopUsage = nil
	s.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	return s.FlushAPITokenUsage()
}

func hashAPIToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

func generateAPITokenPlain() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "wbc_" + hex.EncodeToString(b), nil
}

func tokenPrefix(plain string) string {
	if len(plain) <= 12 {
		return plain
	}
	return plain[:12]
}

func normalizeScopes(scopes []string) []string {
	if len(scopes) == 0 {
		out := make([]string, len(DefaultAPITokenScopes))
		copy(out, DefaultAPITokenScopes)
		return out
	}
	known := make(map[string]struct{}, len(KnownAPITokenScopes))
	for _, k := range KnownAPITokenScopes {
		known[k] = struct{}{}
	}
	seen := make(map[string]struct{})
	var out []string
	for _, sc := range scopes {
		sc = strings.TrimSpace(strings.ToLower(sc))
		if sc == "" {
			continue
		}
		if _, ok := known[sc]; !ok {
			continue
		}
		if _, dup := seen[sc]; dup {
			continue
		}
		seen[sc] = struct{}{}
		out = append(out, sc)
	}
	if len(out) == 0 {
		out = make([]string, len(DefaultAPITokenScopes))
		copy(out, DefaultAPITokenScopes)
	}
	sort.Strings(out)
	return out
}

func HasScope(scopes []string, want string) bool {
	for _, s := range scopes {
		if s == want {
			return true
		}
	}
	return false
}

// ---- 密码哈希(PBKDF2-HMAC-SHA256, 标准库实现) ----

func hashPassword(password string) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(err)
	}
	key := pbkdf2Key([]byte(password), salt, pbkdf2Iterations, 32)
	return fmt.Sprintf("pbkdf2:%d:%s:%s", pbkdf2Iterations, hex.EncodeToString(salt), hex.EncodeToString(key))
}

func verifyPassword(stored, password string) bool {
	parts := strings.Split(stored, ":")
	if len(parts) != 4 || parts[0] != "pbkdf2" {
		return false
	}
	var iter int
	if _, err := fmt.Sscanf(parts[1], "%d", &iter); err != nil || iter <= 0 {
		return false
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(parts[3])
	if err != nil {
		return false
	}
	got := pbkdf2Key([]byte(password), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// pbkdf2Key RFC 2898 密钥派生。
func pbkdf2Key(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	var blockBuf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(blockBuf[:], uint32(block))
		prf.Write(blockBuf[:])
		t := prf.Sum(nil)
		copy(u, t)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for i := range t {
				t[i] ^= u[i]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func randomID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
