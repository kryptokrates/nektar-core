package protocol

// PayeeShare declares one secondary basis-point revenue recipient (1..10000 bps)
// for atomic multi-payee BRC-29 settlement in a single BSV transaction.
type PayeeShare struct {
	RecipientPubHex string `json:"recipientPubHex"`
	Bps             uint32 `json:"bps"`
	Role            string `json:"role,omitempty"` // e.g. "author" | "upstream_citation" | "hub_curator"
}
