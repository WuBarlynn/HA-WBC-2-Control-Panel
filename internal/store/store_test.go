package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "data.json")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetupAdmin("secret1"); err != nil {
		t.Fatal(err)
	}
	return st, path
}

func failWrites(t *testing.T, st *Store) func() {
	t.Helper()
	return st.SetWriteHook(func(path string, payload []byte) error {
		return errors.New("injected write failure")
	})
}

func reopen(t *testing.T, path string) *Store {
	t.Helper()
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestUpdateDeviceWriteFailureKeepsMemoryAndFile(t *testing.T) {
	st, path := openTestStore(t)
	dev, err := st.AddDevice("before", "10.0.0.1", "pw")
	if err != nil {
		t.Fatal(err)
	}
	restore := failWrites(t, st)
	_, err = st.UpdateDevice(dev.ID, "after", "10.0.0.1", "")
	restore()
	if !errors.Is(err, ErrPersist) {
		t.Fatalf("want persist error, got %v", err)
	}
	mem, _ := st.Device(dev.ID)
	if mem.Name != "before" {
		t.Fatalf("memory name=%q want before", mem.Name)
	}
	disk := reopen(t, path)
	got, _ := disk.Device(dev.ID)
	if got.Name != "before" {
		t.Fatalf("file name=%q want before", got.Name)
	}
	if _, err := st.AddDevice("other", "10.0.0.2", "pw"); err != nil {
		t.Fatal(err)
	}
	again := reopen(t, path)
	kept, _ := again.Device(dev.ID)
	if kept.Name != "before" {
		t.Fatalf("later save leaked failed rename: %q", kept.Name)
	}
}

func TestAddUpdateDeleteWriteFailureNoPartialCommit(t *testing.T) {
	st, path := openTestStore(t)
	restore := failWrites(t, st)
	if _, err := st.AddDeviceWithSSH("pc", "10.0.0.8", "pw", &DeviceSSH{HostAddr: "192.168.1.8", User: "winuser", Password: "ssh"}); !errors.Is(err, ErrPersist) {
		t.Fatalf("add persist: %v", err)
	}
	restore()
	if n := len(st.Devices()); n != 0 {
		t.Fatalf("failed add published %d devices", n)
	}

	dev, err := st.AddDevice("pc", "10.0.0.8", "pw")
	if err != nil {
		t.Fatal(err)
	}
	restore = failWrites(t, st)
	if _, err := st.UpdateDeviceWithSSH(dev.ID, "new", "10.0.0.9", "", &DeviceSSH{HostAddr: "192.168.1.9", User: "other"}); !errors.Is(err, ErrPersist) {
		t.Fatalf("update persist: %v", err)
	}
	if err := st.DeleteDevice(dev.ID); !errors.Is(err, ErrPersist) {
		t.Fatalf("delete persist: %v", err)
	}
	restore()

	mem, ok := st.Device(dev.ID)
	if !ok || mem.Name != "pc" || mem.Addr != "10.0.0.8" {
		t.Fatalf("memory after failed update/delete: %+v ok=%v", mem, ok)
	}
	disk := reopen(t, path)
	got, ok := disk.Device(dev.ID)
	if !ok || got.Name != "pc" || got.Addr != "10.0.0.8" {
		t.Fatalf("file after failed update/delete: %+v ok=%v", got, ok)
	}

	if _, err := st.AddDevice("keep", "10.0.0.10", "pw"); err != nil {
		t.Fatal(err)
	}
	again := reopen(t, path)
	if _, ok := again.Device(dev.ID); !ok {
		t.Fatal("later save dropped original device")
	}
	kept, _ := again.Device(dev.ID)
	if kept.Name != "pc" {
		t.Fatalf("later save applied failed update: %q", kept.Name)
	}
}

func TestCredentialWritesRollbackOnPersistFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.json")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	restore := failWrites(t, st)
	if err := st.SetupAdmin("secret1"); !errors.Is(err, ErrPersist) {
		t.Fatalf("setup persist: %v", err)
	}
	restore()
	if st.Initialized() {
		t.Fatal("setup published uncommitted admin hash")
	}

	if err := st.SetupAdmin("secret1"); err != nil {
		t.Fatal(err)
	}
	restore = failWrites(t, st)
	if err := st.ChangeAdmin("secret1", "secret2"); !errors.Is(err, ErrPersist) {
		t.Fatalf("change persist: %v", err)
	}
	restore()
	if !st.CheckAdmin("secret1") || st.CheckAdmin("secret2") {
		t.Fatal("password change published after persist failure")
	}

	pk := Passkey{ID: "pk1", Name: "k", RPID: "localhost", PublicKey: []byte{1, 2, 3}}
	if err := st.AddPasskey(pk); err != nil {
		t.Fatal(err)
	}
	restore = failWrites(t, st)
	if err := st.DeletePasskey("pk1"); !errors.Is(err, ErrPersist) {
		t.Fatalf("delete passkey persist: %v", err)
	}
	restore()
	if _, ok := st.PasskeyByID("pk1"); !ok {
		t.Fatal("passkey deleted in memory after persist failure")
	}

	rec, _, err := st.CreateAPIToken("bot", []string{"read"})
	if err != nil {
		t.Fatal(err)
	}
	restore = failWrites(t, st)
	if err := st.DeleteAPIToken(rec.ID); !errors.Is(err, ErrPersist) {
		t.Fatalf("revoke persist: %v", err)
	}
	restore()
	if _, ok := st.APITokenByID(rec.ID); !ok {
		t.Fatal("token revoked in memory after persist failure")
	}

	hap := st.HomeKitStore()
	restore = failWrites(t, st)
	if err := hap.Set("uuid", []byte("bridge")); !errors.Is(err, ErrPersist) {
		t.Fatalf("hap persist: %v", err)
	}
	restore()
	if _, err := hap.Get("uuid"); !os.IsNotExist(err) {
		t.Fatalf("hap value published after persist failure: %v", err)
	}

	if err := st.ChangeAdmin("secret1", "secret2"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeletePasskey("pk1"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteAPIToken(rec.ID); err != nil {
		t.Fatal(err)
	}
	if err := hap.Set("uuid", []byte("bridge")); err != nil {
		t.Fatal(err)
	}
}

func TestSSHUserChangeAndRemovalRoundTrip(t *testing.T) {
	st, path := openTestStore(t)
	dev, err := st.AddDeviceWithSSH("pc", "10.0.0.3", "pw", &DeviceSSH{
		HostAddr: "192.168.1.3", User: "winuser", Password: "ssh-pass",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetDeviceSSHHostKey(dev.ID, "ssh-ed25519 AAAAHOSTKEY"); err != nil {
		t.Fatal(err)
	}
	other, err := st.AddDevice("other", "10.0.0.4", "pw")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.HomeKitStore().Set("uuid", []byte("bridge-id")); err != nil {
		t.Fatal(err)
	}
	if err := st.HomeKitStore().Set("ctrl.pairing", []byte("pair")); err != nil {
		t.Fatal(err)
	}

	updated, err := st.UpdateDeviceSSH(dev.ID, DeviceSSH{HostAddr: "192.168.1.3", User: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if updated.SSHUser != "admin" || updated.SSHHostKey != "" || updated.SSHPassword != "ssh-pass" {
		t.Fatalf("user change: %+v", updated)
	}

	cleared, err := st.UpdateDeviceSSH(dev.ID, DeviceSSH{})
	if err != nil {
		t.Fatal(err)
	}
	if cleared.HostAddr != "" || cleared.SSHUser != "" || cleared.SSHPassword != "" || cleared.SSHPrivateKey != "" || cleared.SSHHostKey != "" {
		t.Fatalf("ssh not cleared: %+v", cleared)
	}

	disk := reopen(t, path)
	got, _ := disk.Device(dev.ID)
	if got.HostAddr != "" || got.SSHUser != "" {
		t.Fatalf("reopened ssh remains: %+v", got)
	}
	kept, ok := disk.Device(other.ID)
	if !ok || kept.Name != "other" {
		t.Fatal("other device changed")
	}
	if v, err := disk.HomeKitStore().Get("uuid"); err != nil || string(v) != "bridge-id" {
		t.Fatalf("bridge identity lost: %q %v", v, err)
	}
	if disk.HomeKitPairingCount() != 1 {
		t.Fatalf("pairing count=%d", disk.HomeKitPairingCount())
	}
}

func TestConcurrentDuplicateAddrAndIndependentUpdates(t *testing.T) {
	st, _ := openTestStore(t)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := st.AddDevice("pc", "10.0.0.20", "pw")
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	var okN, dupN int
	for err := range errs {
		if err == nil {
			okN++
			continue
		}
		if errors.Is(err, ErrDuplicateAddr) {
			dupN++
			continue
		}
		t.Fatalf("unexpected add error: %v", err)
	}
	if okN != 1 || dupN != 1 {
		t.Fatalf("duplicate adds ok=%d dup=%d", okN, dupN)
	}
	if n := len(st.Devices()); n != 1 {
		t.Fatalf("device count=%d", n)
	}

	a, err := st.AddDevice("a", "10.0.0.21", "pw")
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.AddDevice("b", "10.0.0.22", "pw")
	if err != nil {
		t.Fatal(err)
	}
	start = make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		if _, err := st.UpdateDevice(a.ID, "a2", a.Addr, ""); err != nil {
			t.Errorf("update a: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		if _, err := st.UpdateDevice(b.ID, "b2", b.Addr, ""); err != nil {
			t.Errorf("update b: %v", err)
		}
	}()
	close(start)
	wg.Wait()
	gotA, _ := st.Device(a.ID)
	gotB, _ := st.Device(b.ID)
	if gotA.Name != "a2" || gotB.Name != "b2" {
		t.Fatalf("independent updates lost: a=%q b=%q", gotA.Name, gotB.Name)
	}
}

func TestSynthetic140JSONRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.json")
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	raw := map[string]any{
		"adminHash":  "pbkdf2:120000:00:00",
		"userHandle": []byte("handle-bytes-16!"),
		"devices": []map[string]any{{
			"id": "abc123", "name": "客厅", "addr": "10.0.0.9", "password": "wifi",
			"token": "dev-token", "hostAddr": "192.168.1.9", "sshUser": "winuser",
			"sshPassword": "ssh", "sshHostKey": "host-key", "createdAt": created,
		}},
		"passkeys": []map[string]any{{
			"id": "pk", "name": "laptop", "rpId": "localhost", "alg": -7,
			"publicKey": []byte("cose-key"), "signCount": 3, "createdAt": created,
		}},
		"apiTokens": []map[string]any{{
			"id": "tok1", "name": "bot", "hash": "abc", "prefix": "wbc_xxx",
			"scopes": []string{"read", "power"}, "createdAt": created,
		}},
		"homeKit": map[string]any{
			"enabled": true, "name": "bridge", "pin": "28467193", "port": 51826, "setupId": "ABCD",
		},
		"homeKitData": map[string][]byte{
			"uuid": []byte("bridge-id"), "ctrl.pairing": []byte("pair"),
		},
	}
	b, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	dev, ok := st.Device("abc123")
	if !ok || !dev.CreatedAt.Equal(created) || dev.Password != "wifi" || dev.Token != "dev-token" {
		t.Fatalf("loaded device: %+v ok=%v", dev, ok)
	}
	if _, err := st.UpdateDeviceSSH(dev.ID, DeviceSSH{HostAddr: "192.168.1.9", User: "admin"}); err != nil {
		t.Fatal(err)
	}
	re := reopen(t, path)
	got, _ := re.Device("abc123")
	if got.ID != "abc123" || !got.CreatedAt.Equal(created) || got.Password != "wifi" || got.Token != "dev-token" {
		t.Fatalf("round trip device: %+v", got)
	}
	pk, ok := re.PasskeyByID("pk")
	if !ok || string(pk.PublicKey) != "cose-key" || pk.SignCount != 3 {
		t.Fatalf("passkey: %+v ok=%v", pk, ok)
	}
	tok, ok := re.APITokenByID("tok1")
	if !ok || tok.Hash != "abc" || len(tok.Scopes) != 2 {
		t.Fatalf("token: %+v ok=%v", tok, ok)
	}
	if v, err := re.HomeKitStore().Get("uuid"); err != nil || string(v) != "bridge-id" {
		t.Fatalf("hap: %q %v", v, err)
	}
	if re.HomeKitPairingCount() != 1 {
		t.Fatal("pairing lost")
	}
}

func TestAddDeviceWithSSHSavesOnce(t *testing.T) {
	st, _ := openTestStore(t)
	before := st.PersistCount()
	dev, err := st.AddDeviceWithSSH("pc", "10.0.0.30", "pw", &DeviceSSH{
		HostAddr: "192.168.1.30", User: "winuser", Password: "ssh",
	})
	if err != nil {
		t.Fatal(err)
	}
	if st.PersistCount() != before+1 {
		t.Fatalf("add saved %d times", st.PersistCount()-before)
	}
	if err := st.SetDeviceToken(dev.ID, "tok-1"); err != nil {
		t.Fatal(err)
	}
	before = st.PersistCount()
	updated, err := st.UpdateDeviceWithSSH(dev.ID, "pc2", "10.0.0.31", "", &DeviceSSH{
		HostAddr: "192.168.1.30", User: "winuser",
	})
	if err != nil {
		t.Fatal(err)
	}
	if st.PersistCount() != before+1 {
		t.Fatalf("update saved %d times", st.PersistCount()-before)
	}
	if updated.Token != "" {
		t.Fatal("address change should clear device token")
	}
	if updated.SSHPassword != "ssh" {
		t.Fatalf("empty ssh password should keep previous, got %q", updated.SSHPassword)
	}
}
