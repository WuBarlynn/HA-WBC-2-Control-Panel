package server

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"ha-wbc-console/internal/sshwin"
)

func TestSSHConfigValidationAndSecretHiding(t *testing.T) {
	srv, _ := newTestServer(t)
	code, out := doJSON(t, srv, "POST", "/api/login", "", map[string]string{"password": "secret1"})
	if code != 200 {
		t.Fatalf("login: %d %v", code, out)
	}
	session := out["data"].(map[string]any)["token"].(string)

	code, out = doJSON(t, srv, "POST", "/api/devices", session, map[string]any{
		"name": "客厅电脑", "addr": "10.10.0.139", "password": "wifi-pass",
		"hostAddr": "8.8.8.8", "sshUser": "winuser", "sshPassword": "win-pass",
	})
	if code != 400 {
		t.Fatalf("public host should be rejected: %d %v", code, out)
	}

	code, out = doJSON(t, srv, "POST", "/api/devices", session, map[string]any{
		"name": "客厅电脑", "addr": "10.10.0.139", "password": "wifi-pass",
		"hostAddr": "192.168.123.2", "sshUser": "winuser;calc", "sshPassword": "win-pass",
	})
	if code != 400 {
		t.Fatalf("injected username should be rejected: %d %v", code, out)
	}

	code, out = doJSON(t, srv, "POST", "/api/devices", session, map[string]any{
		"name": "客厅电脑", "addr": "10.10.0.139", "password": "wifi-pass",
		"hostAddr": "192.168.123.2", "sshUser": "winuser", "sshPassword": "win-pass",
	})
	if code != 200 {
		t.Fatalf("add device: %d %v", code, out)
	}
	dev := out["data"].(map[string]any)
	id := dev["id"].(string)
	if dev["sshReady"] != true || dev["sshUser"] != "winuser" || dev["hostAddr"] != "192.168.123.2" {
		t.Fatalf("public ssh fields: %v", dev)
	}
	if _, ok := dev["sshPassword"]; ok {
		t.Fatal("ssh password leaked")
	}

	code, out = doJSON(t, srv, "GET", "/api/devices", session, nil)
	if code != 200 {
		t.Fatalf("list: %d %v", code, out)
	}
	raw := stringify(out)
	if strings.Contains(raw, "win-pass") || strings.Contains(raw, "wifi-pass") {
		t.Fatalf("secret leaked in device list: %s", raw)
	}

	code, out = doJSON(t, srv, "POST", "/api/devices/"+id+"/ssh-test", session, map[string]any{
		"command": "shutdown /s /t 0 & calc",
	})
	if code != 400 {
		t.Fatalf("command payload should be rejected: %d %v", code, out)
	}

	code, out = doJSON(t, srv, "POST", "/api/devices/"+id+"/safe-shutdown", session, map[string]any{
		"cmd": "whoami",
	})
	if code != 400 {
		t.Fatalf("shutdown command payload should be rejected: %d %v", code, out)
	}

	code, out = doJSON(t, srv, "POST", "/api/tokens", session, map[string]any{"name": "bot"})
	if code != 200 {
		t.Fatalf("create token: %d %v", code, out)
	}
	plain := out["data"].(map[string]any)["token"].(string)
	code, out = doJSON(t, srv, "POST", "/api/devices/"+id+"/ssh-test", plain, nil)
	if code != 403 {
		t.Fatalf("api token should not run ssh-test: %d %v", code, out)
	}
}

func isolateHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	got, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if got != home {
		t.Fatalf("os.UserHomeDir() = %q, want temp dir %q", got, home)
	}
	return home
}

func TestAddDeviceWithoutPasswordWhenDefaultKeyExists(t *testing.T) {
	home := isolateHome(t)
	writeHomePrivateKey(t, home)

	srv, _ := newTestServer(t)
	code, out := doJSON(t, srv, "POST", "/api/login", "", map[string]string{"password": "secret1"})
	if code != 200 {
		t.Fatalf("login: %d %v", code, out)
	}
	session := out["data"].(map[string]any)["token"].(string)

	code, out = doJSON(t, srv, "POST", "/api/devices", session, map[string]any{
		"name": "客厅电脑", "addr": "10.10.0.139", "password": "wifi-pass",
		"hostAddr": "192.168.123.2", "sshUser": "winuser",
	})
	if code != 200 {
		t.Fatalf("add without ssh password: %d %v", code, out)
	}
	dev := out["data"].(map[string]any)
	if dev["sshReady"] != true {
		t.Fatalf("expected sshReady with default key: %v", dev)
	}
}

func TestAddDeviceWithoutPasswordWhenNoKeysAvailable(t *testing.T) {
	isolateHome(t)
	restore := sshwin.SetDefaultKeyPathProvider(func() []string { return nil })
	t.Cleanup(restore)

	srv, st := newTestServer(t)
	code, out := doJSON(t, srv, "POST", "/api/login", "", map[string]string{"password": "secret1"})
	if code != 200 {
		t.Fatalf("login: %d %v", code, out)
	}
	session := out["data"].(map[string]any)["token"].(string)

	code, out = doJSON(t, srv, "POST", "/api/devices", session, map[string]any{
		"name": "客厅电脑", "addr": "10.10.0.139", "password": "wifi-pass",
		"hostAddr": "192.168.123.2", "sshUser": "winuser",
	})
	if code != 400 {
		t.Fatalf("add without keys want 400, got %d %v", code, out)
	}
	errMsg, _ := out["error"].(string)
	if !strings.Contains(errMsg, "未找到本机 SSH 私钥") {
		t.Fatalf("expected identifiable config error, got %q", errMsg)
	}
	if n := len(st.Devices()); n != 0 {
		t.Fatalf("device should not be added, got %d", n)
	}
}

func TestSSHTestAndSafeShutdownUseBackendFixedCommands(t *testing.T) {
	mock := startTestSSH(t, "custom-user", "win-pass")
	defer mock.Close()

	srv, st := newTestServer(t)
	code, out := doJSON(t, srv, "POST", "/api/login", "", map[string]string{"password": "secret1"})
	if code != 200 {
		t.Fatalf("login: %d %v", code, out)
	}
	session := out["data"].(map[string]any)["token"].(string)

	code, out = doJSON(t, srv, "POST", "/api/devices", session, map[string]any{
		"name": "客厅电脑", "addr": "10.10.0.139", "password": "wifi-pass",
		"hostAddr": mock.Addr(), "sshUser": "custom-user", "sshPassword": "win-pass",
	})
	if code != 200 {
		t.Fatalf("add device: %d %v", code, out)
	}
	id := out["data"].(map[string]any)["id"].(string)

	code, out = doJSON(t, srv, "POST", "/api/devices/"+id+"/ssh-test", session, nil)
	if code != 200 {
		t.Fatalf("ssh-test: %d %v", code, out)
	}

	code, out = doJSON(t, srv, "POST", "/api/devices/"+id+"/safe-shutdown", session, nil)
	if code != 200 {
		t.Fatalf("safe-shutdown: %d %v", code, out)
	}

	got := mock.Commands()
	if len(got) != 2 || got[0] != "echo wbc-ssh-ok" || got[1] != "shutdown /s /t 0" {
		t.Fatalf("unexpected commands: %#v", got)
	}

	dev, ok := st.Device(id)
	if !ok || dev.SSHHostKey == "" {
		t.Fatal("expected stored host key after successful ssh")
	}
	if !sshwin.Configured(dev.HostAddr, dev.SSHUser, dev.SSHPassword, dev.SSHPrivateKey) {
		t.Fatal("expected ssh configured")
	}
}

func writeHomePrivateKey(t *testing.T, home string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "id_rsa"), pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
}

func stringify(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

type testSSH struct {
	ln   net.Listener
	mu   sync.Mutex
	cmds []string
	wg   sync.WaitGroup
}

func startTestSSH(t *testing.T, user, password string) *testSSH {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &testSSH{ln: ln}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if conn.User() == user && string(pass) == password {
				return nil, nil
			}
			return nil, io.EOF
		},
	}
	cfg.AddHostKey(signer)
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			m.wg.Add(1)
			go func() {
				defer m.wg.Done()
				handleTestSSH(m, c, cfg)
			}()
		}
	}()
	return m
}

func (m *testSSH) Addr() string { return m.ln.Addr().String() }
func (m *testSSH) Close() {
	_ = m.ln.Close()
	m.wg.Wait()
}
func (m *testSSH) Commands() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.cmds))
	copy(out, m.cmds)
	return out
}

func handleTestSSH(m *testSSH, c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	sconn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "unknown")
			continue
		}
		ch, reqs, err := newCh.Accept()
		if err != nil {
			return
		}
		go func() {
			defer ch.Close()
			for req := range reqs {
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				cmd := parseTestExec(req.Payload)
				m.mu.Lock()
				m.cmds = append(m.cmds, cmd)
				m.mu.Unlock()
				_ = req.Reply(true, nil)
				if cmd == "echo wbc-ssh-ok" {
					_, _ = ch.Write([]byte("wbc-ssh-ok\n"))
				}
				var b [4]byte
				_, _ = ch.SendRequest("exit-status", false, b[:])
				return
			}
		}()
	}
}

func parseTestExec(payload []byte) string {
	if len(payload) < 4 {
		return ""
	}
	n := binary.BigEndian.Uint32(payload[:4])
	if int(n)+4 > len(payload) {
		return ""
	}
	return string(payload[4 : 4+n])
}
