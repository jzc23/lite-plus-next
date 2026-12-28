//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

func readPasswordInteractive(stdin io.Reader, stderr io.Writer) ([]byte, error) {
	f, ok := stdin.(*os.File)
	if !ok || !isTerminal(f) {
		return nil, errors.New("stdin is not an interactive terminal; use --password-stdin instead")
	}

	fd := int(f.Fd())
	orig, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, fmt.Errorf("read terminal state: %w", err)
	}

	var restoreOnce sync.Once
	restore := func() {
		restoreOnce.Do(func() {
			_ = unix.IoctlSetTermios(fd, unix.TCSETS, orig)
		})
	}
	defer restore()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	doneCh := make(chan struct{})
	defer func() {
		signal.Stop(sigCh)
		close(doneCh)
	}()

	go func() {
		select {
		case sig := <-sigCh:
			restore()
			fmt.Fprintln(stderr)
			if sig == syscall.SIGTERM {
				os.Exit(143)
			}
			os.Exit(130)
		case <-doneCh:
		}
	}()

	noEcho := *orig
	noEcho.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &noEcho); err != nil {
		return nil, fmt.Errorf("disable terminal echo: %w", err)
	}

	fmt.Fprint(stderr, "Enter new password: ")
	first, err := readBoundedLine(f, maxPasswordStdinBytes)
	fmt.Fprintln(stderr)
	if err != nil {
		clear(first)
		return nil, fmt.Errorf("read new password: %w", err)
	}
	if len(first) == 0 {
		clear(first)
		return nil, errors.New("password must not be empty")
	}

	fmt.Fprint(stderr, "Confirm new password: ")
	second, err := readBoundedLine(f, maxPasswordStdinBytes)
	fmt.Fprintln(stderr)
	if err != nil {
		clear(first)
		clear(second)
		return nil, fmt.Errorf("read password confirmation: %w", err)
	}
	defer clear(second)

	if !bytes.Equal(first, second) {
		clear(first)
		return nil, errors.New("passwords do not match")
	}
	return first, nil
}
