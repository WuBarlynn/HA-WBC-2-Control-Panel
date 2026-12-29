package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestE1APITokenUsageFlushOncePerWindow(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetupAdmin("secret1"); err != nil {
		t.Fatal(err)
	}
	rec, _, err := st.CreateAPIToken("bot", []string{"read"})
	if err != nil {
		t.Fatal(err)
	}
	before := st.PersistCount()
	for i := 0; i < 60; i++ {
		st.TouchAPITokenUsage(rec.ID)
	}
	if st.PersistCount() != before {
		t.Fatalf("usage touches persisted immediately: %d", st.PersistCount()-before)
	}
	if err := st.FlushAPITokenUsage(); err != nil {
		t.Fatal(err)
	}
	if st.PersistCount() != before+1 {
		t.Fatalf("flush saved %d times", st.PersistCount()-before)
	}
	got, _ := st.APITokenByID(rec.ID)
	if got.LastUsedAt.IsZero() {
		t.Fatal("last used not recorded")
	}
}

func TestE2RevokedTokenDoesNotReviveAfterFlush(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.json")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetupAdmin("secret1"); err != nil {
		t.Fatal(err)
	}
	rec, plain, err := st.CreateAPIToken("bot", []string{"read"})
	if err != nil {
		t.Fatal(err)
	}
	st.TouchAPITokenUsage(rec.ID)
	if err := st.DeleteAPIToken(rec.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.FlushAPITokenUsage(); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.FindAPITokenByPlain(plain); ok {
		t.Fatal("revoked token revived")
	}
	re, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := re.FindAPITokenByPlain(plain); ok {
		t.Fatal("revoked token revived after reopen")
	}

	rec2, _, err := st.CreateAPIToken("bot2", []string{"read"})
	if err != nil {
		t.Fatal(err)
	}
	st.TouchAPITokenUsage(rec2.ID)
	restore := st.SetWriteHook(func(path string, payload []byte) error {
		return errors.New("disk")
	})
	if err := st.FlushAPITokenUsage(); err == nil {
		t.Fatal("expected flush failure")
	}
	restore()
	if err := st.FlushAPITokenUsage(); err != nil {
		t.Fatal(err)
	}
	got, _ := st.APITokenByID(rec2.ID)
	if got.LastUsedAt.IsZero() {
		t.Fatal("retry flush lost usage")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	_ = time.Second
}
