package device

import (
	"context"
	"sort"
	"sync"
	"time"

	"ha-wbc-console/internal/store"
)

// PowerState 是带有效性判断的主机电源状态。
type PowerState struct {
	On    bool
	Known bool
}

// ParsedState 将设备状态字段转成带有效性的结果。缺字段保持未知。
type ParsedState struct {
	Raw       map[string]any
	Power     PowerState
	AutoStart *bool
	ChildLock *bool
	Temp      *float64
}

// ParseState 缺字段时保留未知,不能把缺失的电源值解释为关机。
func ParseState(raw map[string]any) ParsedState {
	out := ParsedState{Raw: raw}
	if raw == nil {
		return out
	}
	if v, ok := raw["pW"].(bool); ok {
		out.Power = PowerState{On: v, Known: true}
	}
	if v, ok := raw["aS"].(bool); ok {
		out.AutoStart = &v
	}
	if v, ok := raw["cL"].(bool); ok {
		out.ChildLock = &v
	}
	switch v := raw["tP"].(type) {
	case float64:
		out.Temp = &v
	case int:
		f := float64(v)
		out.Temp = &f
	}
	return out
}

// OverviewItem 是总览中的一台设备。字段名保持原 HTTP 契约。
type OverviewItem struct {
	Device       store.Device
	Online       bool
	Status       map[string]any
	Info         map[string]any
	DeviceState  map[string]any
	Error        string
	Stale        bool
	ObservedAt   time.Time
	Reachability string
}

func (s *Service) cachedConnect(ctx context.Context, id string, force bool) (map[string]any, error) {
	dev, _, err := s.load(id)
	if err != nil {
		return nil, err
	}
	val, err, _ := s.mergedRead(ctx, id, "status", connectTTL, force, func(ctx context.Context) (map[string]any, error) {
		return s.wbc.GetConnectStatus(ctx, dev.Addr)
	})
	return val, err
}

func (s *Service) cachedInfo(ctx context.Context, id string, force bool) (map[string]any, error) {
	val, err, _ := s.mergedRead(ctx, id, "info", infoTTL, force, func(ctx context.Context) (map[string]any, error) {
		return s.callRead(ctx, id, func(dev store.Device, token string) (map[string]any, error) {
			return s.wbc.GetDeviceInfo(ctx, dev.Addr, token)
		})
	})
	return val, err
}

func (s *Service) cachedState(ctx context.Context, id string, force bool) (map[string]any, error) {
	val, err, _ := s.mergedRead(ctx, id, "state", stateTTL, force, func(ctx context.Context) (map[string]any, error) {
		return s.callRead(ctx, id, func(dev store.Device, token string) (map[string]any, error) {
			return s.wbc.GetDeviceState(ctx, dev.Addr, token)
		})
	})
	return val, err
}

// ConnectStatus 读取连接状态。
func (s *Service) ConnectStatus(ctx context.Context, id string) (map[string]any, error) {
	return s.cachedConnect(ctx, id, true)
}

// Info 读取设备资料。
func (s *Service) Info(ctx context.Context, id string) (map[string]any, error) {
	return s.cachedInfo(ctx, id, true)
}

// DeviceState 读取主机状态。
func (s *Service) DeviceState(ctx context.Context, id string) (map[string]any, error) {
	return s.cachedState(ctx, id, true)
}

// CachedState 供总览与 HomeKit 共享的状态读取。
func (s *Service) CachedState(ctx context.Context, id string) (map[string]any, error) {
	return s.cachedState(ctx, id, false)
}

// ParsedDeviceState 读取并解析状态。
func (s *Service) ParsedDeviceState(ctx context.Context, id string) (ParsedState, error) {
	raw, err := s.DeviceState(ctx, id)
	if err != nil {
		return ParsedState{}, err
	}
	return ParseState(raw), nil
}

// TestLogin 测试连通性并登录,走同一登录协调。
func (s *Service) TestLogin(ctx context.Context, id string) (map[string]any, error) {
	status, err := s.ConnectStatus(ctx, id)
	if err != nil {
		return nil, err
	}
	if _, err := s.EnsureToken(ctx, id); err != nil {
		return nil, err
	}
	return status, nil
}

// Overview 在预算内读取全部设备。未探测设备标记未知,下轮优先。
func (s *Service) Overview(ctx context.Context) []OverviewItem {
	return s.OverviewForce(ctx, false)
}

// OverviewForce 读取总览。force 为真时绕过缓存。
func (s *Service) OverviewForce(ctx context.Context, force bool) []OverviewItem {
	devs := s.store.Devices()
	sort.SliceStable(devs, func(a, b int) bool {
		return devs[a].CreatedAt.Before(devs[b].CreatedAt)
	})
	order := s.prioritize(devs)
	items := make([]OverviewItem, len(devs))
	index := map[string]int{}
	for i, dev := range devs {
		index[dev.ID] = i
		items[i] = OverviewItem{Device: dev, Reachability: "unknown", Error: "尚未探测"}
	}

	budget := s.overviewWait
	if budget <= 0 {
		budget = overviewBudget
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	var wg sync.WaitGroup
	for _, dev := range order {
		wg.Add(1)
		go func(dev store.Device) {
			defer wg.Done()
			item := s.overviewOne(ctx, dev, force)
			items[index[dev.ID]] = item
		}(dev)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		<-done
	}
	return items
}

func (s *Service) prioritize(devs []store.Device) []store.Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initRuntime()
	var first, rest []store.Device
	for _, d := range devs {
		if s.unprobed[d.ID] {
			first = append(first, d)
		} else {
			rest = append(rest, d)
		}
	}
	return append(first, rest...)
}

func (s *Service) overviewOne(ctx context.Context, dev store.Device, force bool) OverviewItem {
	item := OverviewItem{Device: dev}
	if ctx.Err() != nil {
		s.markUnprobed(dev.ID, true)
		item.Reachability = "unknown"
		item.Error = "总览超时,尚未探测"
		return item
	}
	status, err := s.cachedConnect(ctx, dev.ID, force)
	if err != nil {
		if ctx.Err() != nil {
			s.markUnprobed(dev.ID, true)
			item.Reachability = "unknown"
			item.Error = "总览超时,尚未探测"
			return item
		}
		s.markUnprobed(dev.ID, false)
		item.Online = false
		item.Reachability = "offline"
		item.Error = "设备离线或无法连接"
		return item
	}
	s.markUnprobed(dev.ID, false)
	item.Online = true
	item.Reachability = "online"
	item.Status = status
	item.ObservedAt = s.clock()
	info, err := s.cachedInfo(ctx, dev.ID, force)
	if err != nil {
		item.Error = err.Error()
	} else {
		item.Info = info
	}
	state, err := s.cachedState(ctx, dev.ID, force)
	if err != nil {
		if item.Error == "" {
			item.Error = err.Error()
		}
	} else {
		item.DeviceState = state
	}
	return item
}

func (s *Service) markUnprobed(id string, v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initRuntime()
	if v {
		s.unprobed[id] = true
	} else {
		delete(s.unprobed, id)
	}
}

// UpdateProgress 读取固件进度。
func (s *Service) UpdateProgress(ctx context.Context, id string) (map[string]any, error) {
	dev, _, err := s.load(id)
	if err != nil {
		return nil, err
	}
	return s.wbc.GetUpdateProgress(ctx, dev.Addr)
}

// WifiList 扫描附近 WiFi。
func (s *Service) WifiList(ctx context.Context, id string) (map[string]any, error) {
	return s.callRead(ctx, id, func(dev store.Device, token string) (map[string]any, error) {
		return s.wbc.GetWifiList(ctx, dev.Addr, token)
	})
}

// CheckUpdate 检查固件更新。
func (s *Service) CheckUpdate(ctx context.Context, id, fsVersion string) (map[string]any, error) {
	if fsVersion == "" {
		fsVersion = "1.0.3"
	}
	return s.callRead(ctx, id, func(dev store.Device, token string) (map[string]any, error) {
		return s.wbc.CheckUpdate(ctx, dev.Addr, token, fsVersion)
	})
}
