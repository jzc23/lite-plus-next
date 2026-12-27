//go:build !linux

package main

import (
	"errors"
	"io"
	"os"
)

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func readPasswordInteractive(_ io.Reader, _ io.Writer) ([]byte, error) {
	return nil, errors.New("interactive password input without echo is not supported on this platform; use --password-stdin instead")
}
