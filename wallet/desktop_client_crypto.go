package wallet

import (
	"context"
	"encoding/json"
	"fmt"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
)

type desktopGetPublicKeyWire struct {
	ProtocolID       *sdkwallet.Protocol     `json:"protocolID,omitempty"`
	KeyID            string                  `json:"keyID,omitempty"`
	Counterparty     *sdkwallet.Counterparty `json:"counterparty,omitempty"`
	Privileged       bool                    `json:"privileged,omitempty"`
	PrivilegedReason string                  `json:"privilegedReason,omitempty"`
	SeekPermission   bool                    `json:"seekPermission,omitempty"`
	IdentityKey      bool                    `json:"identityKey,omitempty"`
	ForSelf          *bool                   `json:"forSelf,omitempty"`
}

// GetPublicKey omits empty ProtocolID/KeyID when IdentityKey is true so BSV Desktop does not
// reject an empty [0,""] protocol tuple; derived key calls serialize via go-sdk v1.7.11 value marshalers.
func (c *DesktopJSONClient) GetPublicKey(ctx context.Context, args sdkwallet.GetPublicKeyArgs, originator string) (*sdkwallet.GetPublicKeyResult, error) {
	if !args.IdentityKey {
		return c.sdk.GetPublicKey(withDesktopOriginator(ctx, originator), args)
	}
	wire := desktopGetPublicKeyWire{
		Privileged:       args.Privileged,
		PrivilegedReason: args.PrivilegedReason,
		SeekPermission:   args.SeekPermission,
		IdentityKey:      true,
		ForSelf:          args.ForSelf,
	}
	data, err := c.call(ctx, "getPublicKey", &wire, originator)
	if err != nil {
		return nil, err
	}
	var res sdkwallet.GetPublicKeyResult
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, fmt.Errorf("desktop wallet getPublicKey decode: %w", err)
	}
	return &res, nil
}

func (c *DesktopJSONClient) Encrypt(ctx context.Context, args sdkwallet.EncryptArgs, originator string) (*sdkwallet.EncryptResult, error) {
	return c.sdk.Encrypt(withDesktopOriginator(ctx, originator), args)
}

func (c *DesktopJSONClient) Decrypt(ctx context.Context, args sdkwallet.DecryptArgs, originator string) (*sdkwallet.DecryptResult, error) {
	return c.sdk.Decrypt(withDesktopOriginator(ctx, originator), args)
}

func (c *DesktopJSONClient) CreateHMAC(ctx context.Context, args sdkwallet.CreateHMACArgs, originator string) (*sdkwallet.CreateHMACResult, error) {
	return c.sdk.CreateHMAC(withDesktopOriginator(ctx, originator), args)
}

func (c *DesktopJSONClient) VerifyHMAC(ctx context.Context, args sdkwallet.VerifyHMACArgs, originator string) (*sdkwallet.VerifyHMACResult, error) {
	return c.sdk.VerifyHMAC(withDesktopOriginator(ctx, originator), args)
}

func (c *DesktopJSONClient) CreateSignature(ctx context.Context, args sdkwallet.CreateSignatureArgs, originator string) (*sdkwallet.CreateSignatureResult, error) {
	return c.sdk.CreateSignature(withDesktopOriginator(ctx, originator), args)
}

func (c *DesktopJSONClient) VerifySignature(ctx context.Context, args sdkwallet.VerifySignatureArgs, originator string) (*sdkwallet.VerifySignatureResult, error) {
	return c.sdk.VerifySignature(withDesktopOriginator(ctx, originator), args)
}

func (c *DesktopJSONClient) RevealCounterpartyKeyLinkage(ctx context.Context, args sdkwallet.RevealCounterpartyKeyLinkageArgs, originator string) (*sdkwallet.RevealCounterpartyKeyLinkageResult, error) {
	return c.sdk.RevealCounterpartyKeyLinkage(withDesktopOriginator(ctx, originator), args)
}

func (c *DesktopJSONClient) RevealSpecificKeyLinkage(ctx context.Context, args sdkwallet.RevealSpecificKeyLinkageArgs, originator string) (*sdkwallet.RevealSpecificKeyLinkageResult, error) {
	return c.sdk.RevealSpecificKeyLinkage(withDesktopOriginator(ctx, originator), args)
}

func (c *DesktopJSONClient) AcquireCertificate(ctx context.Context, args sdkwallet.AcquireCertificateArgs, originator string) (*sdkwallet.Certificate, error) {
	return c.sdk.AcquireCertificate(withDesktopOriginator(ctx, originator), &args)
}

func (c *DesktopJSONClient) ListCertificates(ctx context.Context, args sdkwallet.ListCertificatesArgs, originator string) (*sdkwallet.ListCertificatesResult, error) {
	return c.sdk.ListCertificates(withDesktopOriginator(ctx, originator), args)
}

func (c *DesktopJSONClient) ProveCertificate(ctx context.Context, args sdkwallet.ProveCertificateArgs, originator string) (*sdkwallet.ProveCertificateResult, error) {
	return c.sdk.ProveCertificate(withDesktopOriginator(ctx, originator), &args)
}

func (c *DesktopJSONClient) RelinquishCertificate(ctx context.Context, args sdkwallet.RelinquishCertificateArgs, originator string) (*sdkwallet.RelinquishCertificateResult, error) {
	return c.sdk.RelinquishCertificate(withDesktopOriginator(ctx, originator), &args)
}

func (c *DesktopJSONClient) DiscoverByIdentityKey(ctx context.Context, args sdkwallet.DiscoverByIdentityKeyArgs, originator string) (*sdkwallet.DiscoverCertificatesResult, error) {
	return c.sdk.DiscoverByIdentityKey(withDesktopOriginator(ctx, originator), &args)
}

func (c *DesktopJSONClient) DiscoverByAttributes(ctx context.Context, args sdkwallet.DiscoverByAttributesArgs, originator string) (*sdkwallet.DiscoverCertificatesResult, error) {
	return c.sdk.DiscoverByAttributes(withDesktopOriginator(ctx, originator), args)
}
