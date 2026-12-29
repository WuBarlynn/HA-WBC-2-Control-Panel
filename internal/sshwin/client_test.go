package sshwin

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestValidateUserAndHostRejectInjection(t *testing.T) {
	badUsers := []string{"", "winuser;id", "winuser && calc", "user name", "root$(reboot)", "a/b", "a\\b"}
	for _, u := range badUsers {
		if err := ValidateUser(u); err == nil {
			t.Fatalf("expected reject user %q", u)
		}
	}
	if err := ValidateUser("winuser"); err != nil {
		t.Fatal(err)
	}

	badHosts := []string{"", "192.168.123.2;id", "192.168.123.2 && dir", "8.8.8.8", "example.com", "user@192.168.123.2", "192.168.123.2/22", "localhost"}
	for _, h := range badHosts {
		if err := ValidateHost(h); err == nil {
			t.Fatalf("expected reject host %q", h)
		}
	}
	if err := ValidateHost("192.168.123.2"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateHost("127.0.0.1:22"); err != nil {
		t.Fatal(err)
	}
}

func TestCommandForOnlyAllowsFixedActions(t *testing.T) {
	cmd, err := commandFor(ActionTest)
	if err != nil || cmd != cmdTest {
		t.Fatalf("test command: %q %v", cmd, err)
	}
	cmd, err = commandFor(ActionShutdown)
	if err != nil || cmd != cmdShutdown {
		t.Fatalf("shutdown command: %q %v", cmd, err)
	}
	if _, err := commandFor(Action(99)); err == nil {
		t.Fatal("expected reject unknown action")
	}
}

func TestRunUsesHardcodedCommands(t *testing.T) {
	srv := startMockSSH(t, "winuser", "secret")
	defer srv.Close()

	cfg := Config{Host: srv.Addr(), User: "winuser", Password: "secret"}
	res, err := Run(cfg, ActionTest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Output, testMarker) {
		t.Fatalf("unexpected test output %q", res.Output)
	}
	if res.HostKey == "" {
		t.Fatal("expected host key")
	}

	cfg.HostKey = res.HostKey
	if _, err := Run(cfg, ActionShutdown); err != nil {
		t.Fatal(err)
	}

	got := srv.Commands()
	if len(got) != 2 || got[0] != cmdTest || got[1] != cmdShutdown {
		t.Fatalf("server received unexpected commands: %#v", got)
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

func TestRunUsesDefaultPrivateKeyWithoutPassword(t *testing.T) {
	home := isolateHome(t)
	pub := writeHomePrivateKey(t, home)

	srv := startMockSSHWithKey(t, "winuser", pub)
	defer srv.Close()

	if !Configured("127.0.0.1", "winuser", "", "") {
		t.Fatal("expected configured via default private key")
	}
	cfg := Config{Host: srv.Addr(), User: "winuser"}
	if _, err := Run(cfg, ActionTest); err != nil {
		t.Fatal(err)
	}
	got := srv.Commands()
	if len(got) != 1 || got[0] != cmdTest {
		t.Fatalf("unexpected commands: %#v", got)
	}
}

func TestHasAuthWithoutKeysUsesInjectedEmptyPaths(t *testing.T) {
	isolateHome(t)
	restore := SetDefaultKeyPathProvider(func() []string { return nil })
	t.Cleanup(restore)
	if HasAuth("", "") {
		t.Fatal("expected no auth when injected key paths are empty")
	}
	if DefaultPrivateKey() != "" {
		t.Fatal("expected empty default private key")
	}
}

func TestDefaultKeyPathsIncludeHomeAndRoot(t *testing.T) {
	home := isolateHome(t)
	paths := defaultKeyPaths()
	wantHome := []string{
		filepath.Join(home, ".ssh", "id_ed25519"),
		filepath.Join(home, ".ssh", "id_rsa"),
		filepath.Join(home, ".ssh", "id_ecdsa"),
	}
	for _, want := range wantHome {
		found := false
		for _, got := range paths {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("defaultKeyPaths missing %q in %#v", want, paths)
		}
	}
	for _, want := range []string{"/root/.ssh/id_ed25519", "/root/.ssh/id_rsa", "/root/.ssh/id_ecdsa"} {
		found := false
		for _, got := range paths {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("production defaultKeyPaths missing %q", want)
		}
	}
}

func TestRunRejectsChangedHostKey(t *testing.T) {
	srv := startMockSSH(t, "winuser", "secret")
	defer srv.Close()

	cfg := Config{
		Host:     srv.Addr(),
		User:     "winuser",
		Password: "secret",
		HostKey:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForMismatchTestAAAAAAAAAAA=",
	}
	if _, err := Run(cfg, ActionTest); err == nil {
		t.Fatal("expected host key mismatch")
	}
}

type mockSSH struct {
	ln       net.Listener
	password string
	user     string
	mu       sync.Mutex
	cmds     []string
	wg       sync.WaitGroup
}

func writeHomePrivateKey(t *testing.T, home string) ssh.PublicKey {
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
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer.PublicKey()
}

func startMockSSH(t *testing.T, user, password string) *mockSSH {
	return startMockSSHAuth(t, user, password, nil)
}

func startMockSSHWithKey(t *testing.T, user string, allowed ssh.PublicKey) *mockSSH {
	return startMockSSHAuth(t, user, "", allowed)
}

func startMockSSHAuth(t *testing.T, user, password string, allowed ssh.PublicKey) *mockSSH {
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
	m := &mockSSH{ln: ln, user: user, password: password}
	cfg := &ssh.ServerConfig{}
	if password != "" {
		cfg.PasswordCallback = func(conn ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if conn.User() == user && string(pass) == password {
				return nil, nil
			}
			return nil, io.EOF
		}
	}
	if allowed != nil {
		cfg.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() == user && string(key.Marshal()) == string(allowed.Marshal()) {
				return nil, nil
			}
			return nil, io.EOF
		}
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
				m.handle(c, cfg)
			}()
		}
	}()
	return m
}

func (m *mockSSH) Addr() string { return m.ln.Addr().String() }

func (m *mockSSH) Close() {
	_ = m.ln.Close()
	m.wg.Wait()
}

func (m *mockSSH) Commands() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.cmds))
	copy(out, m.cmds)
	return out
}

func (m *mockSSH) handle(c net.Conn, cfg *ssh.ServerConfig) {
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
		go m.handleSession(ch, reqs)
	}
}

func (m *mockSSH) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" {
			_ = req.Reply(false, nil)
			continue
		}
		cmd := parseExecPayload(req.Payload)
		m.mu.Lock()
		m.cmds = append(m.cmds, cmd)
		m.mu.Unlock()
		_ = req.Reply(true, nil)
		switch cmd {
		case cmdTest:
			_, _ = ch.Write([]byte(testMarker + "\n"))
			sendExit(ch, 0)
		case cmdShutdown:
			_, _ = ch.Write([]byte("shutdown\n"))
			sendExit(ch, 0)
		default:
			_, _ = ch.Stderr().Write([]byte("rejected\n"))
			sendExit(ch, 1)
		}
		return
	}
}

func parseExecPayload(payload []byte) string {
	if len(payload) < 4 {
		return ""
	}
	n := binary.BigEndian.Uint32(payload[:4])
	if int(n)+4 > len(payload) {
		return ""
	}
	return string(payload[4 : 4+n])
}

func sendExit(ch ssh.Channel, status uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], status)
	_, _ = ch.SendRequest("exit-status", false, b[:])
}
