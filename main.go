package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const defaultTTL = 30 * time.Minute

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func configuredTTL() time.Duration {
	if v := strings.TrimSpace(os.Getenv("SOPS_AGE_AGENT_TTL")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return defaultTTL
}

// splitCommand splits a command string into argv tokens with basic single/double quote support.
func splitCommand(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	var quote rune
	inTok := false

	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
			inTok = true
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if inTok {
				args = append(args, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteRune(r)
			inTok = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote in command")
	}
	if inTok {
		args = append(args, cur.String())
	}
	return args, nil
}

func resolveFetchCommand(explicit []string) ([]string, error) {
	if len(explicit) > 0 {
		return explicit, nil
	}
	if raw := strings.TrimSpace(os.Getenv("SOPS_AGE_AGENT_CMD")); raw != "" {
		args, err := splitCommand(raw)
		if err != nil {
			return nil, fmt.Errorf("parse SOPS_AGE_AGENT_CMD: %w", err)
		}
		if len(args) > 0 {
			return args, nil
		}
	}
	if ref := strings.TrimSpace(os.Getenv("SOPS_AGE_OP_REF")); ref != "" {
		args := []string{"op", "read", ref}
		if acct := strings.TrimSpace(os.Getenv("OP_ACCOUNT")); acct != "" {
			args = append(args, "--account", acct)
		}
		return args, nil
	}
	return nil, errors.New("no fetch command configured: pass '-- <cmd...>', set SOPS_AGE_AGENT_CMD, or set SOPS_AGE_OP_REF")
}

func runFetchCommand(argv []string) ([]byte, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("fetch command %q failed: %w", argv[0], err)
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		zeroBytes(out)
		return nil, errors.New("fetch command returned empty output")
	}
	key := make([]byte, len(trimmed))
	copy(key, trimmed)
	zeroBytes(out)
	return key, nil
}

func sendCommand(endpoint, req string) (string, error) {
	c, err := dialIPC(endpoint, 2*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()

	if _, err := c.Write([]byte(req + "\n")); err != nil {
		return "", err
	}
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 0, 4096), 65536)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return "", err
		}
		return "", errors.New("empty response from agent")
	}
	return sc.Text(), nil
}

func spawnDaemon(endpoint string, ttl time.Duration) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "daemon", "--endpoint", endpoint, "--ttl", ttl.String())
	cmd.SysProcAttr = detachedSysProcAttr()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start daemon: %w", err)
	}
	_ = cmd.Process.Release()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := sendCommand(endpoint, "STATUS"); err == nil {
			return nil
		}
		time.Sleep(40 * time.Millisecond)
	}
	return errors.New("timed out waiting for agent daemon to start")
}

func runDaemon(endpoint string, defaultDur time.Duration) error {
	var (
		mu       sync.Mutex
		keyBuf   []byte
		expires  time.Time
		shutting bool
	)

	srv, err := listenIPC(endpoint)
	if err != nil {
		return err
	}
	defer srv.close()

	stopCh := make(chan struct{})
	var stopOnce sync.Once
	triggerStop := func() {
		stopOnce.Do(func() {
			mu.Lock()
			shutting = true
			zeroBytes(keyBuf)
			keyBuf = nil
			mu.Unlock()
			close(stopCh)
			wakeIPC(endpoint)
		})
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-sigCh:
			triggerStop()
		case <-stopCh:
		}
	}()

	// Self-terminate and zero RAM once TTL expires (or if no key is ever set).
	go func() {
		tick := time.NewTicker(1 * time.Second)
		defer tick.Stop()
		idleDeadline := time.Now().Add(15 * time.Second)
		for {
			select {
			case <-stopCh:
				return
			case now := <-tick.C:
				mu.Lock()
				hasKey := len(keyBuf) > 0
				exp := expires
				mu.Unlock()
				if hasKey && !exp.IsZero() && now.After(exp) {
					triggerStop()
					return
				}
				if !hasKey && now.After(idleDeadline) {
					triggerStop()
					return
				}
			}
		}
	}()

	handleLine := func(line string) (string, bool) {
		switch {
		case line == "GET":
			mu.Lock()
			defer mu.Unlock()
			if len(keyBuf) > 0 && time.Now().Before(expires) {
				return "OK " + base64.StdEncoding.EncodeToString(keyBuf), false
			}
			zeroBytes(keyBuf)
			keyBuf = nil
			return "LOCKED", false

		case strings.HasPrefix(line, "SET "):
			parts := strings.SplitN(line, " ", 3)
			if len(parts) != 3 {
				return "ERR bad SET", false
			}
			secs, err := strconv.Atoi(parts[1])
			if err != nil || secs <= 0 {
				secs = int(defaultDur.Seconds())
			}
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(parts[2]))
			if err != nil || len(decoded) == 0 {
				return "ERR bad key encoding", false
			}
			mu.Lock()
			zeroBytes(keyBuf)
			keyBuf = decoded
			expires = time.Now().Add(time.Duration(secs) * time.Second)
			mu.Unlock()
			return "OK", false

		case line == "STATUS":
			mu.Lock()
			defer mu.Unlock()
			if len(keyBuf) > 0 && time.Now().Before(expires) {
				rem := time.Until(expires).Round(time.Second)
				return fmt.Sprintf("UNLOCKED %s", rem), false
			}
			return "LOCKED", false

		case line == "LOCK":
			return "OK", true

		default:
			return "ERR unknown command", false
		}
	}

	consecErrs := 0
	for {
		mu.Lock()
		done := shutting
		mu.Unlock()
		if done {
			return nil
		}

		err := srv.acceptOne(handleLine)
		if errors.Is(err, io.EOF) {
			triggerStop()
			return nil
		}
		if err != nil {
			mu.Lock()
			done = shutting
			mu.Unlock()
			if done {
				return nil
			}
			consecErrs++
			if consecErrs >= 20 {
				triggerStop()
				return fmt.Errorf("ipc accept failed repeatedly: %w", err)
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		consecErrs = 0
	}
}

func storeInDaemon(endpoint string, key []byte, ttl time.Duration) error {
	b64 := make([]byte, base64.StdEncoding.EncodedLen(len(key)))
	base64.StdEncoding.Encode(b64, key)
	defer zeroBytes(b64)

	setReq := fmt.Sprintf("SET %d %s", int(ttl.Seconds()), string(b64))
	resp, err := sendCommand(endpoint, setReq)
	if err == nil && resp == "OK" {
		return nil
	}
	if err := spawnDaemon(endpoint, ttl); err != nil {
		return err
	}
	resp, err = sendCommand(endpoint, setReq)
	if err != nil {
		return err
	}
	if resp != "OK" {
		return fmt.Errorf("agent rejected SET: %s", resp)
	}
	return nil
}

func parseSubcommandArgs(args []string, defaultDur time.Duration) (ttl time.Duration, fetchCmd []string, err error) {
	ttl = defaultDur
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			return ttl, args[i+1:], nil
		}
		if strings.HasPrefix(args[i], "--ttl=") {
			raw := strings.TrimPrefix(args[i], "--ttl=")
			d, parseErr := time.ParseDuration(raw)
			if parseErr != nil || d <= 0 {
				return 0, nil, fmt.Errorf("invalid duration %q (example: 30m, 1h)", raw)
			}
			ttl = d
			continue
		}
		if args[i] == "--ttl" && i+1 < len(args) {
			d, parseErr := time.ParseDuration(args[i+1])
			if parseErr != nil || d <= 0 {
				return 0, nil, fmt.Errorf("invalid duration %q (example: 30m, 1h)", args[i+1])
			}
			ttl = d
			i++
			continue
		}
		if d, parseErr := time.ParseDuration(args[i]); parseErr == nil && d > 0 {
			ttl = d
			continue
		}
		return 0, nil, fmt.Errorf("unexpected argument %q (use '--' before fetch command)", args[i])
	}
	return ttl, nil, nil
}

func cmdGet(endpoint string, ttl time.Duration, explicitCmd []string) error {
	if resp, err := sendCommand(endpoint, "GET"); err == nil && strings.HasPrefix(resp, "OK ") {
		decoded, decErr := base64.StdEncoding.DecodeString(strings.TrimPrefix(resp, "OK "))
		if decErr == nil && len(decoded) > 0 {
			defer zeroBytes(decoded)
			_, _ = os.Stdout.Write(decoded)
			_, _ = os.Stdout.Write([]byte("\n"))
			return nil
		}
	}
	argv, err := resolveFetchCommand(explicitCmd)
	if err != nil {
		return err
	}
	key, err := runFetchCommand(argv)
	if err != nil {
		return err
	}
	defer zeroBytes(key)
	_ = storeInDaemon(endpoint, key, ttl)
	_, _ = os.Stdout.Write(key)
	_, _ = os.Stdout.Write([]byte("\n"))
	return nil
}

func cmdUnlock(endpoint string, ttl time.Duration, explicitCmd []string) error {
	argv, err := resolveFetchCommand(explicitCmd)
	if err != nil {
		return err
	}
	key, err := runFetchCommand(argv)
	if err != nil {
		return err
	}
	defer zeroBytes(key)
	if err := storeInDaemon(endpoint, key, ttl); err != nil {
		return err
	}
	fmt.Printf("sops-age-agent unlocked in RAM for %s\n", ttl)
	return nil
}

func cmdStatus(endpoint string) error {
	resp, err := sendCommand(endpoint, "STATUS")
	if err != nil {
		fmt.Println("locked")
		return nil
	}
	if strings.HasPrefix(resp, "UNLOCKED ") {
		fmt.Printf("unlocked (%s remaining)\n", strings.TrimPrefix(resp, "UNLOCKED "))
	} else {
		fmt.Println("locked")
	}
	return nil
}

func cmdLock(endpoint string) error {
	if _, err := sendCommand(endpoint, "LOCK"); err != nil {
		fmt.Println("already locked")
		return nil
	}
	fmt.Println("locked (RAM zeroed)")
	return nil
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  sops-age-agent get [--ttl 30m] [-- <fetch-cmd...>]
  sops-age-agent unlock [duration|--ttl 30m] [-- <fetch-cmd...>]
  sops-age-agent status
  sops-age-agent lock`)
}

func main() {
	endpoint, err := defaultEndpoint()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if envEp := strings.TrimSpace(os.Getenv("SOPS_AGE_AGENT_ENDPOINT")); envEp != "" {
		endpoint = envEp
	}
	ttl := configuredTTL()

	args := os.Args[1:]
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}

	switch args[0] {
	case "-h", "--help", "help":
		usage()
		return
	case "get":
		d, fetchCmd, parseErr := parseSubcommandArgs(args[1:], ttl)
		if parseErr != nil {
			fmt.Fprintln(os.Stderr, parseErr)
			os.Exit(2)
		}
		err = cmdGet(endpoint, d, fetchCmd)
	case "unlock":
		d, fetchCmd, parseErr := parseSubcommandArgs(args[1:], ttl)
		if parseErr != nil {
			fmt.Fprintln(os.Stderr, parseErr)
			os.Exit(2)
		}
		err = cmdUnlock(endpoint, d, fetchCmd)
	case "status":
		err = cmdStatus(endpoint)
	case "lock":
		err = cmdLock(endpoint)
	case "daemon":
		for i := 1; i+1 < len(args); i += 2 {
			switch args[i] {
			case "--endpoint":
				endpoint = args[i+1]
			case "--ttl":
				if d, parseErr := time.ParseDuration(args[i+1]); parseErr == nil && d > 0 {
					ttl = d
				}
			}
		}
		err = runDaemon(endpoint, ttl)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", args[0])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
