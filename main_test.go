package main

import (
	"encoding/base64"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testEndpoint(t *testing.T, suffix string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return fmt.Sprintf(`\\.\pipe\sops-age-agent-test-%s-%d`, suffix, time.Now().UnixNano())
	}
	return filepath.Join(t.TempDir(), "agent.sock")
}

func TestDaemonSetGetStatusLock(t *testing.T) {
	ep := testEndpoint(t, "basic")
	errCh := make(chan error, 1)
	go func() {
		errCh <- runDaemon(ep, 5*time.Second)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if resp, err := sendCommand(ep, "STATUS"); err == nil && resp == "LOCKED" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for test daemon")
		}
		time.Sleep(25 * time.Millisecond)
	}

	multiLineKey := "# created: 2026-01-01T00:00:00Z\n# public key: age1example\nAGE-SECRET-KEY-TEST123"
	b64Key := base64.StdEncoding.EncodeToString([]byte(multiLineKey))

	if resp, err := sendCommand(ep, "SET 5 "+b64Key); err != nil || resp != "OK" {
		t.Fatalf("SET failed: resp=%q err=%v", resp, err)
	}
	resp, err := sendCommand(ep, "GET")
	if err != nil || !strings.HasPrefix(resp, "OK ") {
		t.Fatalf("GET failed: resp=%q err=%v", resp, err)
	}
	gotBytes, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(resp, "OK "))
	if err != nil || string(gotBytes) != multiLineKey {
		t.Fatalf("multi-line key mismatch: got=%q err=%v", string(gotBytes), err)
	}
	if resp, err := sendCommand(ep, "STATUS"); err != nil || !strings.HasPrefix(resp, "UNLOCKED ") {
		t.Fatalf("STATUS failed: resp=%q err=%v", resp, err)
	}

	if resp, err := sendCommand(ep, "LOCK"); err != nil || resp != "OK" {
		t.Fatalf("LOCK failed: resp=%q err=%v", resp, err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("daemon exited with error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("daemon did not exit after LOCK")
	}
}

func TestDaemonAutoExpiry(t *testing.T) {
	ep := testEndpoint(t, "exp")
	errCh := make(chan error, 1)
	go func() {
		errCh <- runDaemon(ep, 1*time.Second)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := sendCommand(ep, "STATUS"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for expiry test daemon")
		}
		time.Sleep(25 * time.Millisecond)
	}

	b64Exp := base64.StdEncoding.EncodeToString([]byte("AGE-SECRET-KEY-EXPIRE"))
	if resp, err := sendCommand(ep, "SET 1 "+b64Exp); err != nil || resp != "OK" {
		t.Fatalf("SET failed: resp=%q err=%v", resp, err)
	}

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("daemon exited with error: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("daemon did not auto-expire after TTL")
	}
}

func TestSplitAndParseArgs(t *testing.T) {
	argv, err := splitCommand(`op read "op://My Vault/Age Key/private_key"`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(argv) != 3 || argv[0] != "op" || argv[1] != "read" || argv[2] != "op://My Vault/Age Key/private_key" {
		t.Fatalf("unexpected argv: %#v", argv)
	}

	ttl, cmd, err := parseSubcommandArgs([]string{"--ttl=15m", "--", "op", "read", "op://Vault/Item/key"}, 30*time.Minute)
	if err != nil {
		t.Fatalf("parseSubcommandArgs error: %v", err)
	}
	if ttl != 15*time.Minute || len(cmd) != 3 || cmd[0] != "op" {
		t.Fatalf("unexpected parsed result: ttl=%v cmd=%#v", ttl, cmd)
	}
}
