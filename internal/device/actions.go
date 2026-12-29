package device

import (
	"context"
	"errors"
	"sync"

	"ha-wbc-console/internal/sshwin"
	"ha-wbc-console/internal/store"
)

func (s *Service) lockDevice(id string) func() {
	s.mu.Lock()
	mu := s.locks[id]
	if mu == nil {
		mu = &sync.Mutex{}
		s.locks[id] = mu
	}
	s.lockRefs[id]++
	s.mu.Unlock()
	mu.Lock()
	return func() {
		mu.Unlock()
		s.mu.Lock()
		s.lockRefs[id]--
		if s.lockRefs[id] <= 0 {
			if _, still := s.store.Device(id); !still {
				delete(s.locks, id)
				delete(s.lockRefs, id)
			} else {
				s.lockRefs[id] = 0
			}
		}
		s.mu.Unlock()
	}
}

func (s *Service) withDeviceLock(id string, fn func() error) error {
	unlock := s.lockDevice(id)
	defer unlock()
	return fn()
}

// PowerOn 经开机卡开机。
func (s *Service) PowerOn(ctx context.Context, id string) error {
	return s.withDeviceLock(id, func() error {
		_, err := s.callWrite(ctx, id, "power-on", func(dev store.Device, token string) (map[string]any, error) {
			return s.wbc.SetPowerState(ctx, dev.Addr, token, true)
		})
		if err == nil {
			s.InvalidateReads(id)
		}
		return err
	})
}

// PowerOff 普通关机:SSH 就绪时走固定关机,失败直接报告;否则走开机卡。
func (s *Service) PowerOff(ctx context.Context, id string) (string, error) {
	var msg string
	err := s.withDeviceLock(id, func() error {
		dev, ver, err := s.load(id)
		if err != nil {
			return err
		}
		if sshReady(dev) {
			msg = "已通过路由器向主机发送正常关机指令"
			return s.runSSH(dev, ver, sshwin.ActionShutdown)
		}
		msg = "已发送关机指令"
		_, err = s.callWrite(ctx, id, "power-off", func(dev store.Device, token string) (map[string]any, error) {
			return s.wbc.SetPowerState(ctx, dev.Addr, token, false)
		})
		return err
	})
	return msg, err
}

// Sleep 始终走开机卡短按,不因已配置 SSH 改走 Windows 关机。
func (s *Service) Sleep(ctx context.Context, id string) error {
	return s.withDeviceLock(id, func() error {
		_, err := s.callWrite(ctx, id, "sleep", func(dev store.Device, token string) (map[string]any, error) {
			return s.wbc.SetPowerState(ctx, dev.Addr, token, false)
		})
		return err
	})
}

// SafeShutdown 仅允许 SSH。缺少配置或执行失败时不回退到开机卡。
func (s *Service) SafeShutdown(ctx context.Context, id string) error {
	return s.withDeviceLock(id, func() error {
		dev, ver, err := s.load(id)
		if err != nil {
			return err
		}
		if !sshReady(dev) {
			return errors.New("尚未配置主机 SSH,请先在编辑设备中填写主机地址和用户名")
		}
		return s.runSSH(dev, ver, sshwin.ActionShutdown)
	})
}

// ForceShutdown 仅显式调用原有强制关机接口。
func (s *Service) ForceShutdown(ctx context.Context, id string) error {
	return s.withDeviceLock(id, func() error {
		_, err := s.callWrite(ctx, id, "force-shutdown", func(dev store.Device, token string) (map[string]any, error) {
			return s.wbc.SetForceShutdown(ctx, dev.Addr, token)
		})
		return err
	})
}

// SetAutoStart 设置来电自启。
func (s *Service) SetAutoStart(ctx context.Context, id string, on bool) error {
	return s.withDeviceLock(id, func() error {
		_, err := s.callWrite(ctx, id, "autostart", func(dev store.Device, token string) (map[string]any, error) {
			return s.wbc.SetAutoStartState(ctx, dev.Addr, token, on)
		})
		if err != nil {
			return err
		}
		if saveErr := s.store.SetDeviceFlag(id, "autoStart", on); saveErr != nil {
			return saveErr
		}
		return nil
	})
}

// SetChildLock 设置童锁。
func (s *Service) SetChildLock(ctx context.Context, id string, on bool) error {
	return s.withDeviceLock(id, func() error {
		_, err := s.callWrite(ctx, id, "childlock", func(dev store.Device, token string) (map[string]any, error) {
			return s.wbc.SetChildLockState(ctx, dev.Addr, token, on)
		})
		if err != nil {
			return err
		}
		s.InvalidateReads(id)
		if saveErr := s.store.SetDeviceFlag(id, "childLock", on); saveErr != nil {
			return saveErr
		}
		return nil
	})
}

// Restart 重启开机卡。结果未知时不自动重发。
func (s *Service) Restart(ctx context.Context, id string) error {
	return s.withDeviceLock(id, func() error {
		_, err := s.callWrite(ctx, id, "restart", func(dev store.Device, token string) (map[string]any, error) {
			return s.wbc.Restart(ctx, dev.Addr, token)
		})
		return err
	})
}

// FirmwareUpdate 开始固件更新。
func (s *Service) FirmwareUpdate(ctx context.Context, id string) error {
	return s.withDeviceLock(id, func() error {
		_, err := s.callWrite(ctx, id, "firmware-update", func(dev store.Device, token string) (map[string]any, error) {
			return s.wbc.FirmwareUpdate(ctx, dev.Addr, token)
		})
		return err
	})
}

// FactoryReset 恢复出厂设置。
func (s *Service) FactoryReset(ctx context.Context, id string) error {
	return s.withDeviceLock(id, func() error {
		dev, ver, err := s.load(id)
		if err != nil {
			return err
		}
		_, err = s.callWrite(ctx, id, "factory-reset", func(dev store.Device, token string) (map[string]any, error) {
			return s.wbc.FactoryReset(ctx, dev.Addr, token)
		})
		if err != nil {
			return err
		}
		s.saveToken(id, ver, dev, "")
		return nil
	})
}

// SetWiFi 下发配网。
func (s *Service) SetWiFi(ctx context.Context, id, ssid, password string) error {
	return s.withDeviceLock(id, func() error {
		_, err := s.callWrite(ctx, id, "wifi", func(dev store.Device, token string) (map[string]any, error) {
			return s.wbc.SetWiFi(ctx, dev.Addr, token, ssid, password)
		})
		return err
	})
}

// SSHTest 执行固定测试命令。
func (s *Service) SSHTest(ctx context.Context, id string) error {
	return s.withDeviceLock(id, func() error {
		dev, ver, err := s.load(id)
		if err != nil {
			return err
		}
		if !sshReady(dev) {
			return errors.New("尚未配置主机 SSH,请先在编辑设备中填写主机地址和用户名")
		}
		return s.runSSH(dev, ver, sshwin.ActionTest)
	})
}

func (s *Service) runSSH(dev store.Device, ver uint64, action sshwin.Action) error {
	res, err := s.ssh.Run(sshConfig(dev), action)
	if res.HostKey != "" && res.HostKey != dev.SSHHostKey {
		if saveErr := s.saveHostKey(dev.ID, ver, dev, res.HostKey); saveErr != nil {
			if err == nil {
				return saveErr
			}
			return errors.Join(err, saveErr)
		}
	}
	return err
}

// HomeKitPower 供 HomeKit 电源特征调用,语义与普通开关机一致。
func (s *Service) HomeKitPower(ctx context.Context, id string, on bool) error {
	if on {
		return s.PowerOn(ctx, id)
	}
	_, err := s.PowerOff(ctx, id)
	return err
}
