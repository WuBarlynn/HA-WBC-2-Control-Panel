package device

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ha-wbc-console/internal/sshwin"
	"ha-wbc-console/internal/store"
	"ha-wbc-console/internal/wbc"
)

type countingSSH struct {
	mu      sync.Mutex
	calls   int
	fail    bool
	hostKey string
	lastAct sshwin.Action
}

func (c *countingSSH) Run(cfg sshwin.Config, action sshwin.Action) (sshwin.Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	c.lastAct = action
	res := sshwin.Result{HostKey: c.hostKey, Output: "ok"}
	if c.fail {
		return res, errors.New("ssh failed")
	}
	return res, nil
}

func (c *countingSSH) Calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

type mockCard struct {
	mu           sync.Mutex
	token        string
	loginN       atomic.Int32
	totalN       atomic.Int32
	powerN       atomic.Int32
	sleepN       atomic.Int32
	forceN       atomic.Int32
	restartN     atomic.Int32
	fwN          atomic.Int32
	resetN       atomic.Int32
	childN       atomic.Int32
	infoN        atomic.Int32
	stateN       atomic.Int32
	statusN      atomic.Int32
	expireToken  bool
	rejectBiz    bool
	nonJSON      bool
	hang         time.Duration
	dropAfterCmd bool
	rejectNew    bool
	missingPW    bool
	blockLogin   chan struct{}
	releaseLogin chan struct{}
	powerDelay   time.Duration
	inPower      atomic.Int32
	maxPower     atomic.Int32
	childValue   bool
}

func (m *mockCard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.totalN.Add(1)
	if m.hang > 0 {
		time.Sleep(m.hang)
	}
	switch r.URL.Path {
	case "/api/login":
		if m.blockLogin != nil {
			m.blockLogin <- struct{}{}
			<-m.releaseLogin
		}
		m.loginN.Add(1)
		m.mu.Lock()
		m.token = "tok-" + itoa(uint64(m.loginN.Load()))
		tok := m.token
		if !m.rejectNew {
			m.expireToken = false
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "tK": tok})
	case "/api/getConnectStatus":
		m.statusN.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "oL": true, "fV": "1.0.1"})
	case "/api/getDeviceInfo":
		if !m.auth(w, r) {
			return
		}
		m.infoN.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "wN": "wifi"})
	case "/api/getDeviceState":
		if !m.auth(w, r) {
			return
		}
		m.stateN.Add(1)
		body := map[string]any{"status": "ok", "tP": 29.0, "aS": false, "cL": m.childValue}
		if !m.missingPW {
			body["pW"] = true
		}
		_ = json.NewEncoder(w).Encode(body)
	case "/api/setPowerState":
		if !m.auth(w, r) {
			return
		}
		_ = r.ParseForm()
		cur := m.inPower.Add(1)
		for {
			old := m.maxPower.Load()
			if cur <= old || m.maxPower.CompareAndSwap(old, cur) {
				break
			}
		}
		if m.powerDelay > 0 {
			time.Sleep(m.powerDelay)
		}
		if r.FormValue("state") == "false" {
			m.sleepN.Add(1)
		}
		m.powerN.Add(1)
		m.inPower.Add(-1)
		if m.dropAfterCmd {
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, _ := hj.Hijack()
				_ = conn.Close()
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
	case "/api/setForceShutdown":
		if !m.auth(w, r) {
			return
		}
		m.forceN.Add(1)
		if m.dropAfterCmd {
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, _ := hj.Hijack()
				_ = conn.Close()
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
	case "/api/restart":
		if !m.auth(w, r) {
			return
		}
		m.restartN.Add(1)
		if m.dropAfterCmd {
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, _ := hj.Hijack()
				_ = conn.Close()
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
	case "/api/firmwareUpdate":
		if !m.auth(w, r) {
			return
		}
		m.fwN.Add(1)
		if m.dropAfterCmd {
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, _ := hj.Hijack()
				_ = conn.Close()
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
	case "/api/factoryReset":
		if !m.auth(w, r) {
			return
		}
		m.resetN.Add(1)
		if m.dropAfterCmd {
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, _ := hj.Hijack()
				_ = conn.Close()
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
	case "/api/setChildLockState":
		if !m.auth(w, r) {
			return
		}
		_ = r.ParseForm()
		m.childN.Add(1)
		m.mu.Lock()
		m.childValue = r.FormValue("state") == "true"
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
	default:
		if m.nonJSON {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("not-json"))
			return
		}
		if m.rejectBiz {
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "fail", "msg": "bad param"})
			return
		}
		w.WriteHeader(404)
	}
}

func (m *mockCard) auth(w http.ResponseWriter, r *http.Request) bool {
	got := r.Header.Get("Authorization")
	m.mu.Lock()
	want := m.token
	expired := m.expireToken
	reject := m.rejectBiz
	nonJSON := m.nonJSON
	m.mu.Unlock()
	if nonJSON {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("not-json"))
		return false
	}
	if reject {
		w.WriteHeader(400)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "fail", "msg": "bad param"})
		return false
	}
	if expired || want == "" || got != "Bearer "+want {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "error", "msg": "token invalid"})
		return false
	}
	return true
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetupAdmin("secret1"); err != nil {
		t.Fatal(err)
	}
	return st
}

func startCard(t *testing.T, m *mockCard) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	return srv
}

func addDev(t *testing.T, st *store.Store, addr string) store.Device {
	t.Helper()
	dev, err := st.AddDevice("pc", addr, "wifi")
	if err != nil {
		t.Fatal(err)
	}
	return dev
}

func TestC1OverviewSingleLogin(t *testing.T) {
	card := &mockCard{}
	srv := startCard(t, card)
	st := openStore(t)
	dev := addDev(t, st, srv.Listener.Addr().String())
	svc := New(st, wbc.New(), nil)

	items := svc.Overview(context.Background())
	if len(items) != 1 || items[0].Info == nil || items[0].DeviceState == nil {
		t.Fatalf("first overview incomplete: %+v", items)
	}
	if card.loginN.Load() != 1 {
		t.Fatalf("first login=%d", card.loginN.Load())
	}
	if card.totalN.Load() > 4 {
		t.Fatalf("first requests=%d", card.totalN.Load())
	}

	card.totalN.Store(0)
	card.loginN.Store(0)
	items = svc.Overview(context.Background())
	if len(items) != 1 || items[0].Info == nil || items[0].DeviceState == nil {
		t.Fatalf("second overview incomplete: %+v", items)
	}
	if card.loginN.Load() != 0 {
		t.Fatalf("second login=%d", card.loginN.Load())
	}
	if card.totalN.Load() > 3 {
		t.Fatalf("second requests=%d", card.totalN.Load())
	}
	_ = dev
}

func TestC2ConcurrentExpiredTokenSingleLogin(t *testing.T) {
	card := &mockCard{token: "stale", expireToken: true}
	srv := startCard(t, card)
	st := openStore(t)
	dev := addDev(t, st, srv.Listener.Addr().String())
	if err := st.SetDeviceToken(dev.ID, "stale"); err != nil {
		t.Fatal(err)
	}
	svc := New(st, wbc.New(), nil)

	var wg sync.WaitGroup
	errCh := make(chan error, 20)
	start := make(chan struct{})
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := svc.DeviceState(context.Background(), dev.ID)
			errCh <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("read failed: %v", err)
		}
	}
	if card.loginN.Load() != 1 {
		t.Fatalf("login=%d want 1", card.loginN.Load())
	}

	card.mu.Lock()
	card.expireToken = true
	card.rejectNew = true
	card.mu.Unlock()
	if err := st.SetDeviceToken(dev.ID, "stale-again"); err != nil {
		t.Fatal(err)
	}
	card.loginN.Store(0)
	_, err := svc.DeviceState(context.Background(), dev.ID)
	if err == nil {
		t.Fatal("expected failure when refreshed token is also rejected")
	}
	if card.loginN.Load() != 1 {
		t.Fatalf("login loop: %d", card.loginN.Load())
	}
}

func TestC3RetryOnlyOnTokenInvalid(t *testing.T) {
	cases := []struct {
		name      string
		setup     func(*mockCard)
		wantLogin int32
	}{
		{"business", func(m *mockCard) { m.rejectBiz = true; m.token = "tok" }, 0},
		{"nonjson", func(m *mockCard) { m.nonJSON = true; m.token = "tok" }, 0},
		{"timeout", func(m *mockCard) { m.hang = 6 * time.Second; m.token = "tok" }, 0},
		{"token", func(m *mockCard) { m.expireToken = true; m.token = "stale" }, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			card := &mockCard{}
			tc.setup(card)
			srv := startCard(t, card)
			st := openStore(t)
			dev := addDev(t, st, srv.Listener.Addr().String())
			if err := st.SetDeviceToken(dev.ID, card.token); err != nil {
				t.Fatal(err)
			}
			svc := New(st, wbc.New(), nil)
			_, err := svc.Info(context.Background(), dev.ID)
			if tc.name != "token" && err == nil {
				t.Fatal("expected error")
			}
			if tc.name == "token" && err != nil {
				t.Fatalf("token refresh should succeed: %v", err)
			}
			if card.loginN.Load() != tc.wantLogin {
				t.Fatalf("login=%d want %d err=%v", card.loginN.Load(), tc.wantLogin, err)
			}
		})
	}
}

func TestC4UnknownWriteNotRetried(t *testing.T) {
	ops := []struct {
		name  string
		run   func(*Service, string) error
		count func(*mockCard) int32
	}{
		{"restart", func(s *Service, id string) error { return s.Restart(context.Background(), id) }, func(m *mockCard) int32 { return m.restartN.Load() }},
		{"force", func(s *Service, id string) error { return s.ForceShutdown(context.Background(), id) }, func(m *mockCard) int32 { return m.forceN.Load() }},
		{"fw", func(s *Service, id string) error { return s.FirmwareUpdate(context.Background(), id) }, func(m *mockCard) int32 { return m.fwN.Load() }},
		{"reset", func(s *Service, id string) error { return s.FactoryReset(context.Background(), id) }, func(m *mockCard) int32 { return m.resetN.Load() }},
	}
	for _, op := range ops {
		t.Run(op.name, func(t *testing.T) {
			card := &mockCard{token: "tok", dropAfterCmd: true}
			srv := startCard(t, card)
			st := openStore(t)
			dev := addDev(t, st, srv.Listener.Addr().String())
			if err := st.SetDeviceToken(dev.ID, "tok"); err != nil {
				t.Fatal(err)
			}
			svc := New(st, wbc.New(), nil)
			err := op.run(svc, dev.ID)
			if err == nil {
				t.Fatal("expected unknown/fail result")
			}
			if op.count(card) != 1 {
				t.Fatalf("%s count=%d", op.name, op.count(card))
			}
		})
	}
}

func TestC5PowerChannelSelection(t *testing.T) {
	card := &mockCard{token: "tok"}
	srv := startCard(t, card)
	st := openStore(t)
	dev, err := st.AddDeviceWithSSH("pc", srv.Listener.Addr().String(), "wifi", &store.DeviceSSH{
		HostAddr: "192.168.1.8", User: "winuser", Password: "ssh",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetDeviceToken(dev.ID, "tok"); err != nil {
		t.Fatal(err)
	}
	ssh := &countingSSH{}
	svc := New(st, wbc.New(), ssh)

	if err := svc.PowerOn(context.Background(), dev.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PowerOff(context.Background(), dev.ID); err != nil {
		t.Fatal(err)
	}
	if ssh.Calls() != 1 {
		t.Fatalf("ssh calls=%d", ssh.Calls())
	}
	if card.powerN.Load() != 1 {
		t.Fatalf("card power=%d want only power-on", card.powerN.Load())
	}

	ssh.fail = true
	before := card.powerN.Load()
	if _, err := svc.PowerOff(context.Background(), dev.ID); err == nil {
		t.Fatal("expected ssh failure")
	}
	if card.powerN.Load() != before {
		t.Fatal("ssh failure fell back to card power off")
	}
}

func TestC6SleepSafeForceAndHostKeySave(t *testing.T) {
	card := &mockCard{token: "tok"}
	srv := startCard(t, card)
	st := openStore(t)
	dev, err := st.AddDeviceWithSSH("pc", srv.Listener.Addr().String(), "wifi", &store.DeviceSSH{
		HostAddr: "192.168.1.8", User: "winuser", Password: "ssh",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetDeviceToken(dev.ID, "tok"); err != nil {
		t.Fatal(err)
	}
	ssh := &countingSSH{hostKey: "ssh-ed25519 NEWKEY"}
	svc := New(st, wbc.New(), ssh)

	if err := svc.Sleep(context.Background(), dev.ID); err != nil {
		t.Fatal(err)
	}
	if ssh.Calls() != 0 {
		t.Fatal("sleep used ssh")
	}
	if card.sleepN.Load() != 1 {
		t.Fatalf("sleep card calls=%d", card.sleepN.Load())
	}

	restore := st.SetWriteHook(func(path string, payload []byte) error {
		return errors.New("disk")
	})
	err = svc.SafeShutdown(context.Background(), dev.ID)
	restore()
	if err == nil {
		t.Fatal("expected host key save failure")
	}
	if ssh.Calls() != 1 {
		t.Fatalf("safe shutdown ssh=%d", ssh.Calls())
	}

	if err := svc.ForceShutdown(context.Background(), dev.ID); err != nil {
		t.Fatal(err)
	}
	if card.forceN.Load() != 1 {
		t.Fatalf("force=%d", card.forceN.Load())
	}
}

func TestC7StaleResultDoesNotOverwriteNewConfig(t *testing.T) {
	card := &mockCard{blockLogin: make(chan struct{}, 1), releaseLogin: make(chan struct{})}
	srv := startCard(t, card)
	st := openStore(t)
	dev := addDev(t, st, srv.Listener.Addr().String())
	svc := New(st, wbc.New(), nil)

	done := make(chan error, 1)
	go func() {
		_, err := svc.EnsureToken(context.Background(), dev.ID)
		done <- err
	}()
	<-card.blockLogin
	if _, err := st.UpdateDevice(dev.ID, "pc", "10.0.0.9", "wifi"); err != nil {
		t.Fatal(err)
	}
	svc.Invalidate(dev.ID)
	close(card.releaseLogin)
	<-done
	got, _ := st.Device(dev.ID)
	if got.Token != "" {
		t.Fatalf("stale token written: %q", got.Token)
	}

	if err := st.DeleteDevice(dev.ID); err != nil {
		t.Fatal(err)
	}
	svc.Forget(dev.ID)
	if _, ok := st.Device(dev.ID); ok {
		t.Fatal("deleted device revived")
	}
}

func TestC8SerialWritesAndUnknownPower(t *testing.T) {
	card := &mockCard{token: "tok", powerDelay: 80 * time.Millisecond}
	srv := startCard(t, card)
	st := openStore(t)
	a := addDev(t, st, srv.Listener.Addr().String())
	if err := st.SetDeviceToken(a.ID, "tok"); err != nil {
		t.Fatal(err)
	}

	card2 := &mockCard{token: "tok"}
	srv2 := startCard(t, card2)
	b := addDev(t, st, srv2.Listener.Addr().String())
	if err := st.SetDeviceToken(b.ID, "tok"); err != nil {
		t.Fatal(err)
	}
	svc := New(st, wbc.New(), nil)

	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); _ = svc.PowerOn(context.Background(), a.ID) }()
	time.Sleep(10 * time.Millisecond)
	go func() { defer wg.Done(); _, _ = svc.PowerOff(context.Background(), a.ID) }()
	go func() {
		defer wg.Done()
		if _, err := svc.DeviceState(context.Background(), b.ID); err != nil {
			t.Errorf("other device blocked: %v", err)
		}
	}()
	wg.Wait()
	if card.maxPower.Load() > 1 {
		t.Fatalf("overlapping writes on same device: %d", card.maxPower.Load())
	}

	card.missingPW = true
	raw, err := svc.DeviceState(context.Background(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	parsed := ParseState(raw)
	if parsed.Power.Known {
		t.Fatal("missing pW should stay unknown")
	}
}
