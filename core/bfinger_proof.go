package core

// BfingerHandleProof embeds a standalone, strictly offline-verifiable LightBSV `bfinger` handle
// proof (`bf\x01` mined state token BEEF/BUMP + `bfr\x01` unmined carrier AtomicBEEF) binding a
// human handle (e.g. `alice@nektar.run`) to a 33-byte compressed secp256k1 identity public key.
type BfingerHandleProof struct {
	Handle         string `cbor:"1,keyasint" json:"handle"`
	IdentityPubHex string `cbor:"2,keyasint" json:"identityPubHex"`
	Seq            uint64 `cbor:"3,keyasint" json:"seq"`
	CarrierTxID    string `cbor:"4,keyasint" json:"carrierTxId"`
	TokenTxID      string `cbor:"5,keyasint" json:"tokenTxId"`
	CarrierBEEFHex string `cbor:"6,keyasint" json:"carrierBeefHex"`
	TokenBEEFHex   string `cbor:"7,keyasint" json:"tokenBeefHex"`
}
