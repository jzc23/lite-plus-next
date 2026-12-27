//go:build !unix

package main

import (
	"fmt"
	"io"
)

type ownershipGuard struct{}

func formatReadonlyHint(_, subcommand string) string {
	return fmt.Sprintf("database is read-only or permission denied; run as the database file owner (admin %s)", subcommand)
}

func checkAndSnapshotOwnership(_ string, _ bool, _ string, _ io.Writer) (*ownershipGuard, error) {
	return &ownershipGuard{}, nil
}

func (g *ownershipGuard) restore(_ string) error {
	return nil
}
