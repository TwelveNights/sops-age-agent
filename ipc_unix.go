//go:build !windows

package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type ipcServer struct {
	ln   net.Listener
	path string
}

func defaultEndpoint() (string, error) {
	dir := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
	if dir == "" {
		dir = filepath.Join(os.TempDir(), fmt.Sprintf("sops-age-agent-%d", os.Getuid()))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		_ = os.Chmod(dir, 0o700)
	}
	return filepath.Join(dir, "sops-age-agent.sock"), nil
}

func listenIPC(endpoint string) (*ipcServer, error) {
	// Refuse to unlink a socket that a live daemon is already serving.
	if conn, err := net.DialTimeout("unix", endpoint, 100*time.Millisecond); err == nil {
		_ = conn.Close()
		return nil, fmt.Errorf("agent already running on %s", endpoint)
	}
	_ = os.Remove(endpoint)
	if err := os.MkdirAll(filepath.Dir(endpoint), 0o700); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", endpoint)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(endpoint, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(endpoint)
		return nil, err
	}
	return &ipcServer{ln: ln, path: endpoint}, nil
}

func (s *ipcServer) acceptOne(handle func(line string) (resp string, stop bool)) error {
	conn, err := s.ln.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 4096), 65536)
	if !sc.Scan() {
		return sc.Err()
	}
	line := strings.TrimRight(sc.Text(), "\r\n")
	if line == "" {
		return nil
	}
	resp, stop := handle(line)
	_, _ = conn.Write([]byte(resp + "\n"))
	if stop {
		return io.EOF
	}
	return nil
}

func (s *ipcServer) close() {
	_ = s.ln.Close()
	_ = os.Remove(s.path)
}

func dialIPC(endpoint string, timeout time.Duration) (io.ReadWriteCloser, error) {
	conn, err := net.DialTimeout("unix", endpoint, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return conn, nil
}

func wakeIPC(endpoint string) {
	if c, err := dialIPC(endpoint, 200*time.Millisecond); err == nil {
		_ = c.Close()
	}
}

func detachedSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Setsid: true,
	}
}
