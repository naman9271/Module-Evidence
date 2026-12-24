package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func build(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds the program")
	}
	bin := filepath.Join(t.TempDir(), "moduleevidence.exe")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return bin
}

func TestT36SignalsStopTheProgram(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("signals cannot be sent on Windows")
	}
	bin := build(t)
	for sig, want := range map[syscall.Signal]int{syscall.SIGINT: 130, syscall.SIGTERM: 143} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		accepted := make(chan net.Conn, 1)
		go func() {
			if c, err := l.Accept(); err == nil {
				accepted <- c
			}
		}()
		dir := t.TempDir()
		out := filepath.Join(dir, "report.json")
		host := l.Addr().String()
		cmd := exec.CommandContext(t.Context(), bin, "inspect", "example.org/m@v1.0.0", "--proxy", "http://"+host, "--allow-local-host", host, "--no-cache", "--out", out)
		cmd.Env = append(os.Environ(), "TMPDIR="+dir, "GOENV=off")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		select {
		case c := <-accepted:
			defer c.Close()
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatalf("the program made no request: %s", stderr.String())
		}
		if err := cmd.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
		var exit *exec.ExitError
		if err := cmd.Wait(); !errors.As(err, &exit) || exit.ExitCode() != want {
			t.Errorf("%v: %v, want exit %d: %s", sig, err, want, stderr.String())
		}
		l.Close()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			t.Errorf("%v left %s behind", sig, e.Name())
		}
	}
}

func TestProgram(t *testing.T) {
	bin := build(t)
	out, err := exec.CommandContext(t.Context(), bin, "version").Output()
	if err != nil || !strings.Contains(string(out), "VERSION") {
		t.Errorf("%s %v", out, err)
	}
	var exit *exec.ExitError
	if err := exec.CommandContext(t.Context(), bin, "nonsense").Run(); !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Errorf("%v", err)
	}
}
