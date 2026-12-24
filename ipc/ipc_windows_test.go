//go:build windows

package ipc

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsPipeSDDLDeniesUnauthorizedSID(t *testing.T) {
	// Restrict pipe DACL solely to SYSTEM + a synthetic SID that does NOT match the current user.
	ep := fmt.Sprintf(`\\.\pipe\nektar-ipc-deny-%d`, time.Now().UnixNano())
	ln, err := Listen(ep, PeerPolicy{AllowedSIDs: []string{"S-1-5-21-999999999-999999999-999999999-9999"}})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	_, dialErr := Dial(context.Background(), ep)
	if !errors.Is(dialErr, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("SECURITY FAILURE: expected kernel ERROR_ACCESS_DENIED for unauthorized SID, got %v", dialErr)
	}
}

func TestWindowsPipeImmediateDialNoRace(t *testing.T) {
	sid, err := CurrentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	for i := range 25 {
		ep := fmt.Sprintf(`\\.\pipe\nektar-ipc-race-%d-%d`, time.Now().UnixNano(), i)
		ln, err := Listen(ep, PeerPolicy{AllowedSIDs: []string{sid}})
		if err != nil {
			t.Fatalf("iter %d Listen: %v", i, err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			if c, aErr := ln.Accept(); aErr == nil {
				_ = c.Close()
			}
		}()
		c, dErr := Dial(context.Background(), ep)
		if dErr != nil {
			_ = ln.Close()
			<-done
			t.Fatalf("iter %d immediate Dial failed (startup race!): %v", i, dErr)
		}
		_ = c.Close()
		_ = ln.Close()
		<-done
	}
}
