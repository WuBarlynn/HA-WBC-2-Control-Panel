package server

import (
	"errors"
	"net"
	"sync"
	"testing"

	"ha-wbc-console/internal/homekit"
	"ha-wbc-console/internal/store"
)

type countingHomeKit struct {
	mu    sync.Mutex
	syncs int
}

func (c *countingHomeKit) SyncDevices() error {
	c.mu.Lock()
	c.syncs++
	c.mu.Unlock()
	return nil
}
func (c *countingHomeKit) Status() homekit.Status { return homekit.Status{} }
func (c *countingHomeKit) Configure(store.HomeKitConfig, net.IP) error {
	return nil
}
func (c *countingHomeKit) ResetPairings(net.IP) error { return nil }
func (c *countingHomeKit) SyncCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.syncs
}

func TestDeviceSaveOnceAndHomeKitNotifyAfterCommit(t *testing.T) {
	srv, st := newTestServer(t)
	hk := &countingHomeKit{}
	srv.homekit = hk
	_, out := doJSON(t, srv, "POST", "/api/login", "", map[string]string{"password": "secret1"})
	session := out["data"].(map[string]any)["token"].(string)

	before := st.PersistCount()
	code, out := doJSON(t, srv, "POST", "/api/devices", session, map[string]any{
		"name": "客厅电脑", "addr": "10.10.0.139", "password": "wifi-pass",
		"hostAddr": "192.168.123.2", "sshUser": "winuser", "sshPassword": "win-pass",
	})
	if code != 200 {
		t.Fatalf("add: %d %v", code, out)
	}
	if st.PersistCount() != before+1 {
		t.Fatalf("add saved %d times", st.PersistCount()-before)
	}
	if hk.SyncCount() != 1 {
		t.Fatalf("add notify=%d", hk.SyncCount())
	}
	id := out["data"].(map[string]any)["id"].(string)
	if err := st.SetDeviceToken(id, "cached-token"); err != nil {
		t.Fatal(err)
	}

	before = st.PersistCount()
	code, out = doJSON(t, srv, "PUT", "/api/devices/"+id, session, map[string]any{
		"name": "卧室电脑", "addr": "10.10.0.140", "password": "",
		"hostAddr": "192.168.123.3", "sshUser": "admin", "sshPassword": "",
	})
	if code != 200 {
		t.Fatalf("update: %d %v", code, out)
	}
	if st.PersistCount() != before+1 {
		t.Fatalf("update saved %d times", st.PersistCount()-before)
	}
	if hk.SyncCount() != 2 {
		t.Fatalf("update notify=%d", hk.SyncCount())
	}
	dev, _ := st.Device(id)
	if dev.Name != "卧室电脑" || dev.Addr != "10.10.0.140" || dev.SSHUser != "admin" {
		t.Fatalf("updated device: %+v", dev)
	}
	if dev.SSHPassword != "win-pass" {
		t.Fatalf("empty ssh password should keep previous")
	}
	if dev.Token != "" {
		t.Fatal("address change should clear token")
	}
}

func TestDeviceCRUDPersistFailureHTTPAndNoNotify(t *testing.T) {
	srv, st := newTestServer(t)
	hk := &countingHomeKit{}
	srv.homekit = hk
	_, out := doJSON(t, srv, "POST", "/api/login", "", map[string]string{"password": "secret1"})
	session := out["data"].(map[string]any)["token"].(string)

	restore := st.SetWriteHook(func(path string, payload []byte) error {
		return errors.New("injected write failure")
	})
	code, out := doJSON(t, srv, "POST", "/api/devices", session, map[string]any{
		"name": "客厅电脑", "addr": "10.10.0.139", "password": "wifi-pass",
	})
	restore()
	if code != 500 {
		t.Fatalf("add persist want 500 got %d %v", code, out)
	}
	if errMsg, _ := out["error"].(string); errMsg != "保存配置失败" {
		t.Fatalf("persist error leaked details: %v", out)
	}
	if len(st.Devices()) != 0 || hk.SyncCount() != 0 {
		t.Fatalf("failed add published devices=%d notify=%d", len(st.Devices()), hk.SyncCount())
	}

	code, out = doJSON(t, srv, "POST", "/api/devices", session, map[string]any{
		"name": "客厅电脑", "addr": "10.10.0.139", "password": "wifi-pass",
	})
	if code != 200 {
		t.Fatalf("add: %d %v", code, out)
	}
	id := out["data"].(map[string]any)["id"].(string)
	notify := hk.SyncCount()

	restore = st.SetWriteHook(func(path string, payload []byte) error {
		return errors.New("injected write failure")
	})
	code, out = doJSON(t, srv, "PUT", "/api/devices/"+id, session, map[string]any{
		"name": "新名字", "addr": "10.10.0.139",
	})
	if code != 500 {
		t.Fatalf("update persist want 500 got %d %v", code, out)
	}
	code, out = doJSON(t, srv, "DELETE", "/api/devices/"+id, session, nil)
	restore()
	if code != 500 {
		t.Fatalf("delete persist want 500 got %d %v", code, out)
	}
	dev, ok := st.Device(id)
	if !ok || dev.Name != "客厅电脑" {
		t.Fatalf("memory changed after failed writes: %+v ok=%v", dev, ok)
	}
	if hk.SyncCount() != notify {
		t.Fatalf("failed writes notified homekit: %d -> %d", notify, hk.SyncCount())
	}

	code, out = doJSON(t, srv, "PUT", "/api/devices/missing", session, map[string]any{
		"name": "x", "addr": "10.10.0.1",
	})
	if code != 404 {
		t.Fatalf("missing update want 404 got %d %v", code, out)
	}
	code, out = doJSON(t, srv, "POST", "/api/devices", session, map[string]any{
		"name": "dup", "addr": "10.10.0.139", "password": "wifi-pass",
	})
	if code != 409 {
		t.Fatalf("duplicate want 409 got %d %v", code, out)
	}
}

func TestCredentialPersistFailureDoesNotCreateSession(t *testing.T) {
	srv, st := newTestServer(t)
	_, login := doJSON(t, srv, "POST", "/api/login", "", map[string]string{"password": "secret1"})
	session := login["data"].(map[string]any)["token"].(string)

	restore := st.SetWriteHook(func(path string, payload []byte) error {
		return errors.New("injected write failure")
	})
	code, out := doJSON(t, srv, "POST", "/api/password", session, map[string]string{"old": "secret1", "new": "secret2"})
	restore()
	if code != 500 {
		t.Fatalf("change password persist want 500 got %d %v", code, out)
	}
	if !st.CheckAdmin("secret1") || st.CheckAdmin("secret2") {
		t.Fatal("password changed after persist failure")
	}
	code, _ = doJSON(t, srv, "POST", "/api/login", "", map[string]string{"password": "secret2"})
	if code == 200 {
		t.Fatal("new password worked after failed persist")
	}
}

func TestConcurrentHTTPDuplicateAddress(t *testing.T) {
	srv, _ := newTestServer(t)
	_, out := doJSON(t, srv, "POST", "/api/login", "", map[string]string{"password": "secret1"})
	session := out["data"].(map[string]any)["token"].(string)

	start := make(chan struct{})
	codes := make(chan int, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			code, _ := doJSON(t, srv, "POST", "/api/devices", session, map[string]any{
				"name": "pc", "addr": "10.10.0.50", "password": "wifi-pass",
			})
			codes <- code
		}()
	}
	close(start)
	wg.Wait()
	close(codes)
	var okN, conflictN int
	for code := range codes {
		switch code {
		case 200:
			okN++
		case 409:
			conflictN++
		default:
			t.Fatalf("unexpected status %d", code)
		}
	}
	if okN != 1 || conflictN != 1 {
		t.Fatalf("ok=%d conflict=%d", okN, conflictN)
	}
}
