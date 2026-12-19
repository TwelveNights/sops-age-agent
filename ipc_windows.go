//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	modKernel32                                        = syscall.NewLazyDLL("kernel32.dll")
	modAdvapi32                                        = syscall.NewLazyDLL("advapi32.dll")
	procCreateNamedPipeW                               = modKernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe                               = modKernel32.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe                            = modKernel32.NewProc("DisconnectNamedPipe")
	procWaitNamedPipeW                                 = modKernel32.NewProc("WaitNamedPipeW")
	procLocalFree                                      = modKernel32.NewProc("LocalFree")
	procConvertStringSecurityDescriptorToSecurityDescW = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
)

const (
	pipeAccessDuplex       = 0x00000003
	pipeTypeByte           = 0x00000000
	pipeReadmodeByte       = 0x00000000
	pipeWait               = 0x00000000
	pipeRejectRemoteClient = 0x00000008
	pipeUnlimitedInstances = 255
	errPipeConnected       = syscall.Errno(535)
	errFileNotFound        = syscall.Errno(2)
	sddlRevision1          = 1
)

type securityAttributes struct {
	Length             uint32
	SecurityDescriptor uintptr
	InheritHandle      uint32
}

type ipcServer struct {
	handle syscall.Handle
}

func defaultEndpoint() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	name := u.Username
	if idx := strings.LastIndex(name, `\`); idx >= 0 {
		name = name[idx+1:]
	}
	return `\\.\pipe\sops-age-agent-` + name, nil
}

func ownerOnlySecurityDescriptor() (uintptr, error) {
	u, err := user.Current()
	if err != nil {
		return 0, fmt.Errorf("current user: %w", err)
	}
	// Protected DACL granting Generic All strictly to the current user's Windows SID.
	sddl := fmt.Sprintf("D:P(A;;GA;;;%s)", u.Uid)
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return 0, err
	}
	var sd uintptr
	r1, _, e1 := procConvertStringSecurityDescriptorToSecurityDescW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		sddlRevision1,
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r1 == 0 {
		return 0, fmt.Errorf("ConvertStringSecurityDescriptor: %w", e1)
	}
	return sd, nil
}

func listenIPC(endpoint string) (*ipcServer, error) {
	pName, err := syscall.UTF16PtrFromString(endpoint)
	if err != nil {
		return nil, err
	}
	sd, err := ownerOnlySecurityDescriptor()
	if err != nil {
		return nil, err
	}
	defer procLocalFree.Call(sd)

	sa := securityAttributes{
		Length:             uint32(unsafe.Sizeof(securityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}

	h, _, e1 := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(pName)),
		pipeAccessDuplex,
		pipeTypeByte|pipeReadmodeByte|pipeWait|pipeRejectRemoteClient,
		pipeUnlimitedInstances,
		4096,
		4096,
		0,
		uintptr(unsafe.Pointer(&sa)),
	)
	if syscall.Handle(h) == syscall.InvalidHandle {
		return nil, fmt.Errorf("CreateNamedPipeW: %w", e1)
	}
	return &ipcServer{handle: syscall.Handle(h)}, nil
}

func (s *ipcServer) acceptOne(handle func(line string) (resp string, stop bool)) error {
	r1, _, e1 := procConnectNamedPipe.Call(uintptr(s.handle), 0)
	if r1 == 0 && e1 != errPipeConnected {
		procDisconnectNamedPipe.Call(uintptr(s.handle))
		return e1
	}
	defer procDisconnectNamedPipe.Call(uintptr(s.handle))

	line, err := readPipeLine(s.handle)
	if err != nil || line == "" {
		return err
	}
	resp, stop := handle(line)
	if err := writePipeLine(s.handle, resp); err == nil {
		_ = syscall.FlushFileBuffers(s.handle)
	}
	if stop {
		return io.EOF
	}
	return nil
}

func (s *ipcServer) close() {
	_ = syscall.CloseHandle(s.handle)
}

func readPipeLine(h syscall.Handle) (string, error) {
	var out []byte
	buf := make([]byte, 512)
	for {
		n, err := syscall.Read(h, buf)
		if n > 0 {
			out = append(out, buf[:n]...)
			if idx := strings.IndexByte(string(out), '\n'); idx >= 0 {
				return strings.TrimRight(string(out[:idx]), "\r\n"), nil
			}
		}
		if err != nil {
			if len(out) > 0 {
				return strings.TrimRight(string(out), "\r\n"), nil
			}
			return "", err
		}
		if len(out) > 65536 {
			return "", errors.New("request too large")
		}
	}
}

func writePipeLine(h syscall.Handle, s string) error {
	data := []byte(s + "\n")
	for len(data) > 0 {
		n, err := syscall.Write(h, data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func dialIPC(endpoint string, timeout time.Duration) (io.ReadWriteCloser, error) {
	pName, err := syscall.UTF16PtrFromString(endpoint)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		h, err := syscall.CreateFile(
			pName,
			syscall.GENERIC_READ|syscall.GENERIC_WRITE,
			0,
			nil,
			syscall.OPEN_EXISTING,
			0,
			0,
		)
		if err == nil {
			return os.NewFile(uintptr(h), endpoint), nil
		}
		if errors.Is(err, errFileNotFound) {
			return nil, os.ErrNotExist
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(pName)), 100)
		time.Sleep(25 * time.Millisecond)
	}
}

func wakeIPC(endpoint string) {
	if c, err := dialIPC(endpoint, 200*time.Millisecond); err == nil {
		_, _ = c.Write([]byte("\n"))
		_ = c.Close()
	}
}

func detachedSysProcAttr() *syscall.SysProcAttr {
	const (
		detachedProcess = 0x00000008
		createNoWindow  = 0x08000000
	)
	return &syscall.SysProcAttr{
		CreationFlags: detachedProcess | createNoWindow,
	}
}
