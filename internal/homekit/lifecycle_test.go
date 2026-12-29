package homekit

import (
	"path/filepath"
	"testing"
	"time"

	"ha-wbc-console/internal/store"
)

func TestE3StructureFingerprintIgnoresSSHAndPassword(t *testing.T) {
	a := []store.Device{{ID: "1", Name: "pc", Addr: "10.0.0.1", Password: "a", SSHUser: "u"}}
	b := []store.Device{{ID: "1", Name: "pc", Addr: "10.0.0.1", Password: "b", SSHUser: "v"}}
	if deviceStructure(a) != deviceStructure(b) {
		t.Fatal("ssh/password should not change structure")
	}
	c := []store.Device{{ID: "1", Name: "pc2", Addr: "10.0.0.1"}}
	if deviceStructure(a) == deviceStructure(c) {
		t.Fatal("name change should change structure")
	}
}

func TestE3SyncSkipsRebuildWhenOnlySecretsChange(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	dev, err := st.AddDevice("pc", "10.0.0.8", "pw")
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(st, "test")
	if err != nil {
		t.Fatal(err)
	}
	m.cfg.Enabled = true
	m.running = true
	m.structure = deviceStructure(st.Devices())
	before := m.RebuildCount()
	if _, err := st.UpdateDevice(dev.ID, dev.Name, dev.Addr, "new-pass"); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncDevices(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if m.RebuildCount() != before {
		t.Fatalf("password change rebuilt bridge: %d -> %d", before, m.RebuildCount())
	}
	if _, err := st.UpdateDeviceSSH(dev.ID, store.DeviceSSH{HostAddr: "192.168.1.8", User: "winuser", Password: "ssh"}); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncDevices(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if m.RebuildCount() != before {
		t.Fatal("ssh change rebuilt bridge")
	}
	if _, err := st.UpdateDevice(dev.ID, "renamed", dev.Addr, ""); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncDevices(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	if m.RebuildCount() == before {
		t.Fatal("name change should rebuild")
	}
	m.Close()
}

func TestE4DisableDoesNotRestart(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(st, "test")
	if err != nil {
		t.Fatal(err)
	}
	m.cfg.Enabled = false
	m.StartSupervisor()
	time.Sleep(50 * time.Millisecond)
	if m.Status().Running {
		t.Fatal("disabled bridge started")
	}
	m.Close()
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if m.Status().Running {
		t.Fatal("closed manager restarted")
	}
}

func TestE5CapacityLimit(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 150; i++ {
		if _, err := st.AddDevice("pc", "10.0.0."+itoaTest(i+1), "pw"); err != nil {
			t.Fatal(err)
		}
	}
	m, err := New(st, "test")
	if err != nil {
		t.Fatal(err)
	}
	m.cfg.Enabled = true
	m.cfg.Port = 51826
	err = m.Start()
	if err == nil {
		m.Close()
		t.Fatal("expected capacity error")
	}
	if m.Status().Error == "" {
		t.Fatal("capacity error should be visible on status")
	}
}

func itoaTest(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
