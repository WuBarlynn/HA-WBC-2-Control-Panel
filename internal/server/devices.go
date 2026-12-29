package server

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"ha-wbc-console/internal/device"
	"ha-wbc-console/internal/sshwin"
	"ha-wbc-console/internal/store"
	"ha-wbc-console/internal/wbc"
)

// publicDevice 返回给前端的设备信息(不含密码、设备令牌与 SSH 凭据)。
type publicDevice struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Addr      string    `json:"addr"`
	AutoStart *bool     `json:"autoStart"`
	ChildLock *bool     `json:"childLock"`
	HostAddr  string    `json:"hostAddr,omitempty"`
	SSHUser   string    `json:"sshUser,omitempty"`
	SSHReady  bool      `json:"sshReady"`
	CreatedAt time.Time `json:"createdAt"`
}

func toPublic(d store.Device) publicDevice {
	return publicDevice{
		ID:        d.ID,
		Name:      d.Name,
		Addr:      d.Addr,
		AutoStart: d.AutoStart,
		ChildLock: d.ChildLock,
		HostAddr:  d.HostAddr,
		SSHUser:   d.SSHUser,
		SSHReady:  sshwin.Configured(d.HostAddr, d.SSHUser, d.SSHPassword, d.SSHPrivateKey),
		CreatedAt: d.CreatedAt,
	}
}

type deviceInput struct {
	Name        string `json:"name"`
	Addr        string `json:"addr"`
	Password    string `json:"password"`
	HostAddr    string `json:"hostAddr"`
	SSHUser     string `json:"sshUser"`
	SSHPassword string `json:"sshPassword"`
}

func validateSSHInput(host, user, password string, requireSecret bool) error {
	host = strings.TrimSpace(host)
	user = strings.TrimSpace(user)
	if host == "" && user == "" && password == "" {
		return nil
	}
	if host == "" || user == "" {
		return errors.New("启用安全关机时需要同时填写主机地址和 SSH 用户名")
	}
	if err := sshwin.ValidateHost(host); err != nil {
		return err
	}
	if err := sshwin.ValidateUser(user); err != nil {
		return err
	}
	if requireSecret && password == "" && !sshwin.HasAuth("", "") {
		return errors.New("未找到本机 SSH 私钥,请先配置公钥登录或填写密码")
	}
	return nil
}

func (s *Server) runDeviceSSH(ctx context.Context, dev store.Device, action sshwin.Action) error {
	if action == sshwin.ActionTest {
		return s.devices.SSHTest(ctx, dev.ID)
	}
	return s.devices.SafeShutdown(ctx, dev.ID)
}

// rejectSSHCommandPayload 拒绝浏览器或其他客户端传入任何 SSH 命令或连接参数。
func rejectSSHCommandPayload(r *http.Request) error {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return errors.New("请求体格式错误")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	return errors.New("SSH 操作不接受请求参数,命令由控制台后端写死执行")
}

var addrPattern = regexp.MustCompile(`^[0-9a-zA-Z.\-]+(:\d{1,5})?$`)

func validateDeviceInput(name, addr string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("设备名称不能为空")
	}
	if !addrPattern.MatchString(addr) {
		return errors.New("设备地址格式不正确,应为 IP 或 IP:端口")
	}
	return nil
}

// ---- 设备 CRUD ----

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	devs := s.store.Devices()
	out := make([]publicDevice, 0, len(devs))
	for _, d := range devs {
		out = append(out, toPublic(d))
	}
	ok(w, out)
}

func (s *Server) handleAddDevice(w http.ResponseWriter, r *http.Request) {
	var body deviceInput
	if err := readBody(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	body.Addr = strings.TrimSpace(body.Addr)
	if err := validateDeviceInput(body.Name, body.Addr); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	requireSecret := strings.TrimSpace(body.HostAddr) != "" || strings.TrimSpace(body.SSHUser) != ""
	if err := validateSSHInput(body.HostAddr, body.SSHUser, body.SSHPassword, requireSecret); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	var ssh *store.DeviceSSH
	if strings.TrimSpace(body.HostAddr) != "" || strings.TrimSpace(body.SSHUser) != "" || strings.TrimSpace(body.SSHPassword) != "" {
		ssh = &store.DeviceSSH{
			HostAddr: body.HostAddr,
			User:     body.SSHUser,
			Password: body.SSHPassword,
		}
	}
	dev, err := s.store.AddDeviceWithSSH(strings.TrimSpace(body.Name), body.Addr, body.Password, ssh)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	s.devices.Invalidate(dev.ID)
	s.syncHomeKit()
	ok(w, toPublic(dev))
}

func (s *Server) handleUpdateDevice(w http.ResponseWriter, r *http.Request) {
	var body deviceInput
	if err := readBody(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	body.Addr = strings.TrimSpace(body.Addr)
	if err := validateDeviceInput(body.Name, body.Addr); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	existing, found := s.store.Device(r.PathValue("id"))
	if !found {
		fail(w, http.StatusNotFound, "设备不存在")
		return
	}
	requireSecret := strings.TrimSpace(body.HostAddr) != "" && existing.SSHPassword == "" && existing.SSHPrivateKey == ""
	if err := validateSSHInput(body.HostAddr, body.SSHUser, body.SSHPassword, requireSecret); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	ssh := store.DeviceSSH{
		HostAddr: body.HostAddr,
		User:     body.SSHUser,
		Password: body.SSHPassword,
	}
	dev, err := s.store.UpdateDeviceWithSSH(r.PathValue("id"), strings.TrimSpace(body.Name), body.Addr, body.Password, &ssh)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	s.devices.Invalidate(dev.ID)
	s.syncHomeKit()
	ok(w, toPublic(dev))
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteDevice(id); err != nil {
		writeStoreError(w, err)
		return
	}
	s.devices.Forget(id)
	s.syncHomeKit()
	ok(w, nil)
}

func (s *Server) syncHomeKit() {
	if s.homekit == nil {
		return
	}
	if err := s.homekit.SyncDevices(); err != nil {
		// 设备数据已经成功保存；桥接异常通过 HomeKit 状态接口展示，
		// 不应让前端误以为设备 CRUD 失败。
		log.Printf("[homekit] 同步设备列表失败: %v", err)
	}
}

// handleTestDevice 测试设备连通性与密码正确性。
func (s *Server) handleTestDevice(w http.ResponseWriter, r *http.Request) {
	dev, found := s.store.Device(r.PathValue("id"))
	if !found {
		fail(w, http.StatusNotFound, "设备不存在")
		return
	}
	status, err := s.devices.TestLogin(r.Context(), dev.ID)
	if err != nil {
		fail(w, http.StatusBadGateway, "设备无法连接: "+err.Error())
		return
	}
	ok(w, map[string]any{"status": status, "loginOk": true})
}

// ---- 设备操作代理 ----

// deviceHandler 将 {id} 解析为设备后调用 op。
func (s *Server) deviceHandler(op func(w http.ResponseWriter, r *http.Request, dev store.Device)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		dev, found := s.store.Device(r.PathValue("id"))
		if !found {
			fail(w, http.StatusNotFound, "设备不存在")
			return
		}
		op(w, r, dev)
	}
}

// proxyErr 将设备调用错误翻译为 HTTP 响应。
func proxyErr(w http.ResponseWriter, err error) {
	var unknown *device.UnknownResultError
	if errors.As(err, &unknown) {
		fail(w, http.StatusGatewayTimeout, err.Error())
		return
	}
	var de *wbc.DeviceError
	if errors.As(err, &de) {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	fail(w, http.StatusGatewayTimeout, err.Error())
}

func (s *Server) opStatus(w http.ResponseWriter, r *http.Request, dev store.Device) {
	res, err := s.devices.ConnectStatus(r.Context(), dev.ID)
	if err != nil {
		proxyErr(w, err)
		return
	}
	ok(w, res)
}

func (s *Server) opInfo(w http.ResponseWriter, r *http.Request, dev store.Device) {
	res, err := s.devices.Info(r.Context(), dev.ID)
	if err != nil {
		proxyErr(w, err)
		return
	}
	ok(w, res)
}

func (s *Server) opDeviceState(w http.ResponseWriter, r *http.Request, dev store.Device) {
	res, err := s.devices.DeviceState(r.Context(), dev.ID)
	if err != nil {
		proxyErr(w, err)
		return
	}
	ok(w, res)
}

// readState 读取 {"state": bool} 请求体。
func readState(r *http.Request) (bool, error) {
	var body struct {
		State *bool `json:"state"`
	}
	if err := readBody(r, &body); err != nil {
		return false, err
	}
	if body.State == nil {
		return false, errors.New("缺少 state 参数")
	}
	return *body.State, nil
}

func (s *Server) opPower(w http.ResponseWriter, r *http.Request, dev store.Device) {
	state, err := readState(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if state {
		if err := s.devices.PowerOn(r.Context(), dev.ID); err != nil {
			proxyErr(w, err)
			return
		}
		ok(w, map[string]any{"message": "已发送开机指令"})
		return
	}
	msg, err := s.devices.PowerOff(r.Context(), dev.ID)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	ok(w, map[string]any{"message": msg})
}

func (s *Server) opSleep(w http.ResponseWriter, r *http.Request, dev store.Device) {
	if err := s.devices.Sleep(r.Context(), dev.ID); err != nil {
		proxyErr(w, err)
		return
	}
	ok(w, map[string]any{"message": "已发送睡眠指令(短按电源键)"})
}

func (s *Server) opSafeShutdown(w http.ResponseWriter, r *http.Request, dev store.Device) {
	if err := rejectSSHCommandPayload(r); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.runDeviceSSH(r.Context(), dev, sshwin.ActionShutdown); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	ok(w, map[string]any{"message": "已通过路由器向主机发送正常关机指令"})
}

func (s *Server) opSSHTest(w http.ResponseWriter, r *http.Request, dev store.Device) {
	if err := rejectSSHCommandPayload(r); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.runDeviceSSH(r.Context(), dev, sshwin.ActionTest); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	ok(w, map[string]any{"message": "SSH 连接正常,测试命令已由路由器执行"})
}

func (s *Server) opRestart(w http.ResponseWriter, r *http.Request, dev store.Device) {
	if err := s.devices.Restart(r.Context(), dev.ID); err != nil {
		proxyErr(w, err)
		return
	}
	ok(w, map[string]any{"message": "开机卡正在重启"})
}

func (s *Server) opAutoStart(w http.ResponseWriter, r *http.Request, dev store.Device) {
	state, err := readState(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.devices.SetAutoStart(r.Context(), dev.ID, state); err != nil {
		if errors.Is(err, store.ErrPersist) {
			log.Printf("[device] 命令已执行但本地缓存未保存 device=%s flag=autoStart", dev.ID)
			ok(w, nil)
			return
		}
		proxyErr(w, err)
		return
	}
	ok(w, nil)
}

func (s *Server) opChildLock(w http.ResponseWriter, r *http.Request, dev store.Device) {
	state, err := readState(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.devices.SetChildLock(r.Context(), dev.ID, state); err != nil {
		if errors.Is(err, store.ErrPersist) {
			log.Printf("[device] 命令已执行但本地缓存未保存 device=%s flag=childLock", dev.ID)
			ok(w, nil)
			return
		}
		proxyErr(w, err)
		return
	}
	ok(w, nil)
}

func (s *Server) opForceShutdown(w http.ResponseWriter, r *http.Request, dev store.Device) {
	if err := s.devices.ForceShutdown(r.Context(), dev.ID); err != nil {
		proxyErr(w, err)
		return
	}
	ok(w, map[string]any{"message": "已发送强制关机指令"})
}

func (s *Server) opSetWiFi(w http.ResponseWriter, r *http.Request, dev store.Device) {
	var body struct {
		SSID     string `json:"ssid"`
		Password string `json:"password"`
	}
	if err := readBody(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(body.SSID) == "" {
		fail(w, http.StatusBadRequest, "WiFi 名称不能为空")
		return
	}
	if err := s.devices.SetWiFi(r.Context(), dev.ID, body.SSID, body.Password); err != nil {
		proxyErr(w, err)
		return
	}
	ok(w, map[string]any{"message": "WiFi 配置已下发,设备可能会重新联网"})
}

func (s *Server) opWifiList(w http.ResponseWriter, r *http.Request, dev store.Device) {
	res, err := s.devices.WifiList(r.Context(), dev.ID)
	if err != nil {
		proxyErr(w, err)
		return
	}
	ok(w, res)
}

func (s *Server) opCheckUpdate(w http.ResponseWriter, r *http.Request, dev store.Device) {
	res, err := s.devices.CheckUpdate(r.Context(), dev.ID, r.URL.Query().Get("fs_version"))
	if err != nil {
		proxyErr(w, err)
		return
	}
	ok(w, res)
}

func (s *Server) opUpdateProgress(w http.ResponseWriter, r *http.Request, dev store.Device) {
	res, err := s.devices.UpdateProgress(r.Context(), dev.ID)
	if err != nil {
		proxyErr(w, err)
		return
	}
	ok(w, res)
}

func (s *Server) opFirmwareUpdate(w http.ResponseWriter, r *http.Request, dev store.Device) {
	if err := s.devices.FirmwareUpdate(r.Context(), dev.ID); err != nil {
		proxyErr(w, err)
		return
	}
	ok(w, map[string]any{"message": "固件更新已开始"})
}

func (s *Server) opFactoryReset(w http.ResponseWriter, r *http.Request, dev store.Device) {
	if err := s.devices.FactoryReset(r.Context(), dev.ID); err != nil {
		proxyErr(w, err)
		return
	}
	ok(w, map[string]any{"message": "设备已恢复出厂设置"})
}

// ---- 仪表盘聚合 ----

type overviewItem struct {
	Device       publicDevice   `json:"device"`
	Online       bool           `json:"online"`
	Status       map[string]any `json:"status,omitempty"`
	Info         map[string]any `json:"info,omitempty"`
	DeviceState  map[string]any `json:"deviceState,omitempty"`
	Error        string         `json:"error,omitempty"`
	Stale        bool           `json:"stale,omitempty"`
	ObservedAt   time.Time      `json:"observedAt,omitzero"`
	Reachability string         `json:"reachability,omitempty"`
}

// handleOverview 并发抓取全部设备的连接状态与详细信息。
func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("refresh") == "1"
	raw := s.devices.OverviewForce(r.Context(), force)
	items := make([]overviewItem, 0, len(raw))
	for _, it := range raw {
		items = append(items, overviewItem{
			Device:       toPublic(it.Device),
			Online:       it.Online,
			Status:       it.Status,
			Info:         it.Info,
			DeviceState:  it.DeviceState,
			Error:        it.Error,
			Stale:        it.Stale,
			ObservedAt:   it.ObservedAt,
			Reachability: it.Reachability,
		})
	}
	ok(w, items)
}
