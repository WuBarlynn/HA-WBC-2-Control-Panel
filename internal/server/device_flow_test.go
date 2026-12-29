package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestC1HTTPOverviewSingleLogin(t *testing.T) {
	var logins, total atomic.Int32
	token := "tok-1"
	dev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		total.Add(1)
		switch r.URL.Path {
		case "/api/getConnectStatus":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "oL": true})
		case "/api/login":
			logins.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "tK": token})
		case "/api/getDeviceInfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "wN": "wifi"})
		case "/api/getDeviceState":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "tP": 29.0, "pW": true, "aS": false, "cL": false})
		default:
			w.WriteHeader(404)
		}
	}))
	defer dev.Close()

	srv, _ := newTestServer(t)
	_, out := doJSON(t, srv, "POST", "/api/login", "", map[string]string{"password": "secret1"})
	session := out["data"].(map[string]any)["token"].(string)
	code, out := doJSON(t, srv, "POST", "/api/devices", session, map[string]any{
		"name": "pc", "addr": dev.Listener.Addr().String(), "password": "wifi",
	})
	if code != 200 {
		t.Fatalf("add: %d %v", code, out)
	}
	code, out = doJSON(t, srv, "GET", "/api/overview", session, nil)
	if code != 200 {
		t.Fatalf("overview: %d %v", code, out)
	}
	if logins.Load() != 1 || total.Load() > 4 {
		t.Fatalf("first overview requests=%d logins=%d", total.Load(), logins.Load())
	}
	items := out["data"].([]any)
	item := items[0].(map[string]any)
	if item["info"] == nil || item["deviceState"] == nil {
		t.Fatalf("incomplete overview: %v", item)
	}

	total.Store(0)
	logins.Store(0)
	code, out = doJSON(t, srv, "GET", "/api/overview", session, nil)
	if code != 200 {
		t.Fatalf("second overview: %d %v", code, out)
	}
	if logins.Load() != 0 || total.Load() > 3 {
		t.Fatalf("second overview requests=%d logins=%d", total.Load(), logins.Load())
	}
}

func TestC5HTTPAndTokenSharePowerChannel(t *testing.T) {
	var cardPower atomic.Int32
	token := "tok-1"
	dev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "tK": token})
		case "/api/setPowerState":
			cardPower.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		}
	}))
	defer dev.Close()

	mock := startTestSSH(t, "winuser", "win-pass")
	defer mock.Close()

	srv, _ := newTestServer(t)
	_, out := doJSON(t, srv, "POST", "/api/login", "", map[string]string{"password": "secret1"})
	session := out["data"].(map[string]any)["token"].(string)
	code, out := doJSON(t, srv, "POST", "/api/devices", session, map[string]any{
		"name": "pc", "addr": dev.Listener.Addr().String(), "password": "wifi",
		"hostAddr": mock.Addr(), "sshUser": "winuser", "sshPassword": "win-pass",
	})
	if code != 200 {
		t.Fatalf("add: %d %v", code, out)
	}
	id := out["data"].(map[string]any)["id"].(string)

	code, out = doJSON(t, srv, "POST", "/api/tokens", session, map[string]any{"name": "bot", "scopes": []string{"power"}})
	if code != 200 {
		t.Fatalf("token: %d %v", code, out)
	}
	apiTok := out["data"].(map[string]any)["token"].(string)

	code, out = doJSON(t, srv, "POST", "/api/devices/"+id+"/power", session, map[string]any{"state": false})
	if code != 200 {
		t.Fatalf("session power off: %d %v", code, out)
	}
	code, out = doJSON(t, srv, "POST", "/api/devices/"+id+"/power", apiTok, map[string]any{"state": false})
	if code != 200 {
		t.Fatalf("token power off: %d %v", code, out)
	}
	if cardPower.Load() != 0 {
		t.Fatalf("ssh-ready power off used card: %d", cardPower.Load())
	}
	if n := len(mock.Commands()); n != 2 {
		t.Fatalf("ssh commands=%d", n)
	}
}
