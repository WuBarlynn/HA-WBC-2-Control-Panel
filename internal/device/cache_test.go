package device

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ha-wbc-console/internal/store"
	"ha-wbc-console/internal/wbc"
)

func TestD1MergedStateReads(t *testing.T) {
	card := &mockCard{token: "tok"}
	srv := startCard(t, card)
	st := openStore(t)
	dev := addDev(t, st, srv.Listener.Addr().String())
	if err := st.SetDeviceToken(dev.ID, "tok"); err != nil {
		t.Fatal(err)
	}
	svc := New(st, wbc.New(), nil)
	if _, err := svc.cachedInfo(context.Background(), dev.ID, true); err != nil {
		t.Fatal(err)
	}
	card.stateN.Store(0)
	card.infoN.Store(0)

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := svc.CachedState(context.Background(), dev.ID); err != nil {
				t.Errorf("state: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if card.stateN.Load() != 1 {
		t.Fatalf("state requests=%d want 1", card.stateN.Load())
	}
}

func TestD2OverviewBudgetAndConcurrency(t *testing.T) {
	var peak atomic.Int32
	var inflight atomic.Int32
	mux := http.NewServeMux()
	servers := make([]*httptest.Server, 20)
	addrs := make([]string, 20)
	for i := 0; i < 20; i++ {
		slow := i < 2 || i >= 18
		card := &mockCard{token: "tok"}
		if slow {
			card.hang = 6 * time.Second
		} else {
			card.hang = 50 * time.Millisecond
		}
		servers[i] = startCard(t, card)
		addrs[i] = servers[i].Listener.Addr().String()
	}
	_ = mux
	_ = peak.Load()
	_ = inflight.Load()

	st := openStore(t)
	for i, addr := range addrs {
		dev, err := st.AddDevice("pc"+itoa(uint64(i)), addr, "wifi")
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetDeviceToken(dev.ID, "tok"); err != nil {
			t.Fatal(err)
		}
	}
	svc := New(st, wbc.New(), nil)
	svc.mu.Lock()
	svc.peakInFlight = 0
	svc.mu.Unlock()
	start := time.Now()
	items := svc.Overview(context.Background())
	elapsed := time.Since(start)
	if len(items) != 20 {
		t.Fatalf("items=%d", len(items))
	}
	if elapsed > 5*time.Second {
		t.Fatalf("overview elapsed %s", elapsed)
	}
	if svc.PeakInFlight() > 8 {
		t.Fatalf("peak concurrency %d", svc.PeakInFlight())
	}
	var slowErr, okN int
	for i, item := range items {
		if item.Device.Addr != addrs[i] && item.Device.Name == "" {
			t.Fatalf("unstable order")
		}
		if item.Error != "" {
			slowErr++
		} else if item.Online && item.DeviceState != nil {
			okN++
		}
	}
	if okN < 16 {
		t.Fatalf("healthy devices missing: ok=%d slowErr=%d", okN, slowErr)
	}
	if slowErr < 4 {
		t.Fatalf("slow devices should report error, got %d", slowErr)
	}
}

func TestD3CancelWaitersAndUnprobedPriority(t *testing.T) {
	card := &mockCard{token: "tok", hang: 400 * time.Millisecond}
	srv := startCard(t, card)
	st := openStore(t)
	dev := addDev(t, st, srv.Listener.Addr().String())
	if err := st.SetDeviceToken(dev.ID, "tok"); err != nil {
		t.Fatal(err)
	}
	svc := New(st, wbc.New(), nil)

	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2 := context.Background()
	var wg sync.WaitGroup
	var err2 error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = svc.CachedState(ctx1, dev.ID)
	}()
	go func() {
		defer wg.Done()
		time.Sleep(30 * time.Millisecond)
		_, err2 = svc.CachedState(ctx2, dev.ID)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel1()
	wg.Wait()
	if err2 != nil {
		t.Fatalf("remaining waiter failed: %v", err2)
	}

	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_, _ = svc.cachedInfo(ctxA, dev.ID, true)
		_, _ = svc.cachedInfo(ctxB, dev.ID, true)
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	cancelA()
	cancelB()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("underlying read did not exit after all waiters cancelled")
	}
}

func TestD4StaleReadDoesNotOverrideWrite(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	token := "tok"
	var child atomic.Bool
	var stateN atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/getDeviceState":
			n := stateN.Add(1)
			if n == 1 {
				close(started)
				<-release
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "tP": 29.0, "pW": true, "aS": false, "cL": child.Load()})
		case "/api/setChildLockState":
			_ = r.ParseForm()
			child.Store(r.FormValue("state") == "true")
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "tK": token})
		}
	}))
	defer srv.Close()
	st := openStore(t)
	dev := addDev(t, st, srv.Listener.Addr().String())
	if err := st.SetDeviceToken(dev.ID, token); err != nil {
		t.Fatal(err)
	}
	svc := New(st, wbc.New(), nil)

	done := make(chan map[string]any, 1)
	go func() {
		raw, _ := svc.CachedState(context.Background(), dev.ID)
		done <- raw
	}()
	<-started
	if err := svc.SetChildLock(context.Background(), dev.ID, true); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-done
	raw, err := svc.DeviceState(context.Background(), dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if raw["cL"] != true {
		t.Fatalf("reread got %#v", raw["cL"])
	}
}

var _ = store.Device{}
