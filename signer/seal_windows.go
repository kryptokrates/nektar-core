//go:build windows

package signer

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

const cryptProtectUIForbidden = 0x1

type dpapiSealProvider struct{}

// NewOSKeySealProvider returns a Windows DPAPI-backed KeySealProvider bound to the signer OS principal.
func NewOSKeySealProvider(string) (KeySealProvider, error) {
	return dpapiSealProvider{}, nil
}

func (dpapiSealProvider) Kind() string { return "windows-dpapi" }

func bytesToBlob(b []byte) windows.DataBlob {
	if len(b) == 0 {
		return windows.DataBlob{}
	}
	return windows.DataBlob{
		Size: uint32(len(b)), // #nosec G115 -- caller-bounded key blob
		Data: &b[0],
	}
}

func blobToBytesAndFree(blob windows.DataBlob) []byte {
	if blob.Size == 0 || blob.Data == nil {
		return nil
	}
	out := make([]byte, blob.Size)
	copy(out, unsafe.Slice(blob.Data, blob.Size))                       // #nosec G103 -- Win32 LocalAlloc buffer from CryptProtectData
	_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(blob.Data))) // #nosec G103 -- Win32 LocalFree contract
	return out
}

func (dpapiSealProvider) Seal(purpose, plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("signer: empty plaintext")
	}
	in := bytesToBlob(plaintext)
	ent := bytesToBlob(purpose)
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, &ent, 0, nil, cryptProtectUIForbidden, &out); err != nil {
		return nil, err
	}
	return blobToBytesAndFree(out), nil
}

func (dpapiSealProvider) Unseal(purpose, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, errors.New("signer: empty ciphertext")
	}
	in := bytesToBlob(ciphertext)
	ent := bytesToBlob(purpose)
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, &ent, 0, nil, cryptProtectUIForbidden, &out); err != nil {
		return nil, err
	}
	return blobToBytesAndFree(out), nil
}
