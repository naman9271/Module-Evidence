package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/naman9271/Module-Evidence/internal/cli"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	received := make(chan int, 1)
	go func() {
		s := <-signals
		code := cli.ExitInterrupt
		if s == syscall.SIGTERM {
			code = cli.ExitTerminated
		}
		received <- code
		cancel()
		<-signals
		os.Exit(code)
	}()
	app := &cli.App{Stdout: os.Stdout, Stderr: os.Stderr, Stdin: os.Stdin, Getenv: os.Getenv, Now: time.Now, Color: terminal(os.Stdout)}
	code := app.Run(ctx, os.Args[1:])
	select {
	case interrupted := <-received:
		if code != cli.ExitOK {
			return interrupted
		}
	default:
	}
	return code
}

func terminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
