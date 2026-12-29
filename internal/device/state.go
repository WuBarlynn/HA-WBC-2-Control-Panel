package device

import (
	"context"
	"sort"
	"sync"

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
	Device      store.Device
	Online      bool
	Status      map[string]any
	Info        map[string]any
	DeviceState map[string]any
	Error       string
}

// ConnectStatus 读取连接状态。
func (s *Service) ConnectStatus(ctx context.Context, id string) (map[string]any, error) {
	dev, _, err := s.load(id)
	if err != nil {
		return nil, err
	}
	return s.wbc.GetConnectStatus(ctx, dev.Addr)
}

// Info 读取设备资料。
func (s *Service) Info(ctx context.Context, id string) (map[string]any, error) {
	return s.callRead(ctx, id, func(dev store.Device, token string) (map[string]any, error) {
		return s.wbc.GetDeviceInfo(ctx, dev.Addr, token)
	})
}

// DeviceState 读取主机状态。
func (s *Service) DeviceState(ctx context.Context, id string) (map[string]any, error) {
	return s.callRead(ctx, id, func(dev store.Device, token string) (map[string]any, error) {
		return s.wbc.GetDeviceState(ctx, dev.Addr, token)
	})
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

// Overview 并发读取全部设备。C 阶段保持原并发模型,D 再加缓存与预算。
func (s *Service) Overview(ctx context.Context) []OverviewItem {
	devs := s.store.Devices()
	items := make([]OverviewItem, len(devs))
	var wg sync.WaitGroup
	for i, dev := range devs {
		wg.Add(1)
		go func(i int, dev store.Device) {
			defer wg.Done()
			items[i] = s.overviewOne(ctx, dev)
		}(i, dev)
	}
	wg.Wait()
	sort.SliceStable(items, func(a, b int) bool {
		return items[a].Device.CreatedAt.Before(items[b].Device.CreatedAt)
	})
	return items
}

func (s *Service) overviewOne(ctx context.Context, dev store.Device) OverviewItem {
	item := OverviewItem{Device: dev}
	status, err := s.wbc.GetConnectStatus(ctx, dev.Addr)
	if err != nil {
		item.Error = "设备离线或无法连接"
		return item
	}
	item.Online = true
	item.Status = status
	info, err := s.Info(ctx, dev.ID)
	if err != nil {
		item.Error = err.Error()
	} else {
		item.Info = info
	}
	state, err := s.DeviceState(ctx, dev.ID)
	if err != nil {
		if item.Error == "" {
			item.Error = err.Error()
		}
	} else {
		item.DeviceState = state
	}
	return item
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
