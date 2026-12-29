package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"ha-wbc-console/internal/store"
)

func TestF1PermissionMatrix(t *testing.T) {
	srv, st := newTestServer(t)
	_, login := doJSON(t, srv, "POST", "/api/login", "", map[string]string{"password": "secret1"})
	session := login["data"].(map[string]any)["token"].(string)

	_, created := doJSON(t, srv, "POST", "/api/tokens", session, map[string]any{"name": "reader", "scopes": []string{"read"}})
	readTok := created["data"].(map[string]any)["token"].(string)
	_, created = doJSON(t, srv, "POST", "/api/tokens", session, map[string]any{"name": "power", "scopes": []string{"power"}})
	powerTok := created["data"].(map[string]any)["token"].(string)
	_, created = doJSON(t, srv, "POST", "/api/tokens", session, map[string]any{"name": "both", "scopes": []string{"read", "power"}})
	bothTok := created["data"].(map[string]any)["token"].(string)

	card := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "tK": "tok", "oL": true, "pW": true, "aS": false, "cL": false, "tP": 29.0})
	}))
	defer card.Close()
	dev, err := st.AddDevice("pc", card.Listener.Addr().String(), "wifi")
	if err != nil {
		t.Fatal(err)
	}
	id := dev.ID

	type route struct {
		method, path string
		body         any
		kind         string // read, power, session
	}
	routes := []route{
		{"GET", "/api/devices", nil, "read"},
		{"GET", "/api/overview", nil, "read"},
		{"GET", "/api/devices/" + id + "/status", nil, "read"},
		{"GET", "/api/devices/" + id + "/info", nil, "read"},
		{"GET", "/api/devices/" + id + "/device-state", nil, "read"},
		{"GET", "/api/devices/" + id + "/wifi-list", nil, "read"},
		{"GET", "/api/devices/" + id + "/check-update", nil, "read"},
		{"GET", "/api/devices/" + id + "/update-progress", nil, "read"},
		{"POST", "/api/devices/" + id + "/power", map[string]any{"state": true}, "power"},
		{"POST", "/api/devices/" + id + "/restart", nil, "power"},
		{"POST", "/api/devices/" + id + "/autostart", map[string]any{"state": true}, "power"},
		{"POST", "/api/devices/" + id + "/childlock", map[string]any{"state": true}, "power"},
		{"POST", "/api/devices/" + id + "/force-shutdown", nil, "power"},
		{"POST", "/api/devices/" + id + "/sleep", nil, "power"},
		{"POST", "/api/devices/" + id + "/safe-shutdown", nil, "power"},
		{"POST", "/api/devices/" + id + "/ssh-test", nil, "session"},
		{"POST", "/api/devices", map[string]any{"name": "x", "addr": "10.0.0.9", "password": "p"}, "session"},
		{"PUT", "/api/devices/" + id, map[string]any{"name": "x", "addr": card.Listener.Addr().String()}, "session"},
		{"DELETE", "/api/devices/" + id, nil, "session"},
		{"POST", "/api/devices/" + id + "/test", nil, "session"},
		{"POST", "/api/devices/" + id + "/wifi", map[string]any{"ssid": "a", "password": "b"}, "session"},
		{"POST", "/api/devices/" + id + "/firmware-update", nil, "session"},
		{"POST", "/api/devices/" + id + "/factory-reset", nil, "session"},
		{"POST", "/api/password", map[string]any{"old": "secret1", "new": "secret2"}, "session"},
		{"GET", "/api/tokens", nil, "session"},
		{"GET", "/api/homekit", nil, "session"},
		{"GET", "/api/passkey/list", nil, "session"},
	}

	idents := []struct {
		name, bearer string
		read, power  bool
		session      bool
	}{
		{"anon", "", false, false, false},
		{"session", session, true, true, true},
		{"read", readTok, true, false, false},
		{"power", powerTok, false, true, false},
		{"both", bothTok, true, true, false},
	}

	for _, rt := range routes {
		for _, idn := range idents {
			code, _ := doJSON(t, srv, rt.method, rt.path, idn.bearer, rt.body)
			switch {
			case idn.bearer == "":
				if code != 401 {
					t.Errorf("%s %s anon want 401 got %d", rt.method, rt.path, code)
				}
			case rt.kind == "session" && !idn.session:
				if code != 403 {
					t.Errorf("%s %s %s want 403 got %d", rt.method, rt.path, idn.name, code)
				}
			case rt.kind == "read" && !idn.read && !idn.session:
				if code != 403 {
					t.Errorf("%s %s %s want 403 got %d", rt.method, rt.path, idn.name, code)
				}
			case rt.kind == "power" && !idn.power && !idn.session:
				if code != 403 {
					t.Errorf("%s %s %s want 403 got %d", rt.method, rt.path, idn.name, code)
				}
			default:
				if code == 401 || code == 403 {
					t.Errorf("%s %s %s unexpectedly denied: %d", rt.method, rt.path, idn.name, code)
				}
			}
		}
	}
}

func TestF2LegacyResponseShape(t *testing.T) {
	srv, st := newTestServer(t)
	_, login := doJSON(t, srv, "POST", "/api/login", "", map[string]string{"password": "secret1"})
	session := login["data"].(map[string]any)["token"].(string)

	code, out := doJSON(t, srv, "GET", "/api/devices", session, nil)
	if code != 200 || out["ok"] != true {
		t.Fatalf("empty list: %d %v", code, out)
	}
	if _, ok := out["data"].([]any); !ok {
		t.Fatalf("empty devices want [] got %#v", out["data"])
	}

	code, out = doJSON(t, srv, "GET", "/api/overview", session, nil)
	if code != 200 || out["ok"] != true {
		t.Fatalf("empty overview: %d %v", code, out)
	}
	if _, ok := out["data"].([]any); !ok {
		t.Fatalf("empty overview want [] got %#v", out["data"])
	}

	card := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "tK": "tok"})
		case "/api/getConnectStatus":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "oL": true})
		case "/api/getDeviceInfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "wN": "wifi"})
		case "/api/getDeviceState":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "tP": 29.0, "aS": false})
		default:
			w.WriteHeader(404)
		}
	}))
	defer card.Close()

	code, out = doJSON(t, srv, "POST", "/api/devices", session, map[string]any{
		"name": "pc", "addr": card.Listener.Addr().String(), "password": "wifi-secret",
		"hostAddr": "192.168.1.8", "sshUser": "winuser", "sshPassword": "ssh-secret",
	})
	if code != 200 {
		t.Fatalf("add: %d %v", code, out)
	}
	id := out["data"].(map[string]any)["id"].(string)

	code, out = doJSON(t, srv, "GET", "/api/overview", session, nil)
	if code != 200 {
		t.Fatalf("overview: %d %v", code, out)
	}
	raw, _ := json.Marshal(out)
	for _, leak := range []string{"wifi-secret", "ssh-secret", "password", "sshPassword", "sshPrivateKey"} {
		if strings.Contains(string(raw), leak) && leak != "password" {
			t.Fatalf("overview leaked %s: %s", leak, raw)
		}
	}
	item := out["data"].([]any)[0].(map[string]any)
	for _, key := range []string{"device", "online"} {
		if _, ok := item[key]; !ok {
			t.Fatalf("overview missing %s: %v", key, item)
		}
	}

	code, out = doJSON(t, srv, "GET", "/api/devices/"+id+"/device-state", session, nil)
	if code != 200 || out["ok"] != true {
		t.Fatalf("device-state: %d %v", code, out)
	}

	offline, _ := st.AddDevice("off", "127.0.0.1:1", "wifi")
	code, out = doJSON(t, srv, "GET", "/api/devices/"+offline.ID+"/status", session, nil)
	if code == 200 {
		t.Fatalf("offline status should fail, got %v", out)
	}
	if out["ok"] != false || out["error"] == nil {
		t.Fatalf("error envelope: %v", out)
	}

	_, tokOut := doJSON(t, srv, "POST", "/api/tokens", session, map[string]any{"name": "bot"})
	plain := tokOut["data"].(map[string]any)["token"].(string)
	code, list := doJSON(t, srv, "GET", "/api/tokens", session, nil)
	listed, _ := json.Marshal(list)
	if strings.Contains(string(listed), plain) || strings.Contains(string(listed), "hash") {
		t.Fatalf("token list leaked secret: %s", listed)
	}
}

func TestF3AuthLifecycleSurvivesReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.json")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetupAdmin("secret1"); err != nil {
		t.Fatal(err)
	}
	webFS := fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("ok")}}
	srv := New(st, webFS, nil)
	_, login := doJSON(t, srv, "POST", "/api/login", "", map[string]string{"password": "secret1"})
	session := login["data"].(map[string]any)["token"].(string)
	_, created := doJSON(t, srv, "POST", "/api/tokens", session, map[string]any{"name": "bot"})
	plain := created["data"].(map[string]any)["token"].(string)
	id := created["data"].(map[string]any)["record"].(map[string]any)["id"].(string)

	reopened, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	srv2 := New(reopened, webFS, nil)
	code, _ := doJSON(t, srv2, "GET", "/api/overview", session, nil)
	if code != 401 {
		t.Fatalf("memory session should die after restart, got %d", code)
	}
	code, out := doJSON(t, srv2, "GET", "/api/overview", plain, nil)
	if code != 200 {
		t.Fatalf("persisted token after reload: %d %v", code, out)
	}
	_, login = doJSON(t, srv2, "POST", "/api/login", "", map[string]string{"password": "secret1"})
	session = login["data"].(map[string]any)["token"].(string)
	code, _ = doJSON(t, srv2, "DELETE", "/api/tokens/"+id, session, nil)
	if code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	code, _ = doJSON(t, srv2, "GET", "/api/overview", plain, nil)
	if code != 401 {
		t.Fatalf("revoked token want 401 got %d", code)
	}
}
