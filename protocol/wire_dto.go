package protocol

// HubRelayDescriptor advertises an Overlay Hub's zero-credit L1 relay bounty policy on
// GET /.well-known/nektar/relay, /manifest.json (metanet.nektar.relay), and HTTP 402 challenges.
type HubRelayDescriptor struct {
	HubPubKey       string   `json:"hubPubKey"`
	HubPKHHex       string   `json:"hubPkhHex"`
	MinRelayFeeSats uint64   `json:"minRelayFeeSats"`
	Fastlane        bool     `json:"fastlane,omitempty"`
	Peers           []string `json:"peers,omitempty"`
}

// FreshnessCheckRequest is accepted by POST /v1/freshness/check and MCP verify(action="freshness_check").
type FreshnessCheckRequest struct {
	Shard             string   `json:"shard,omitempty"` // optional local Space name; server resolves ShardTag
	ShardTag          string   `json:"shardTag,omitempty"`
	OldBatchN         int64    `json:"oldBatchN"`
	OldLeafHex        string   `json:"oldLeafHex"`
	AnchorTxID        string   `json:"anchorTxid,omitempty"`
	AnchorVout        uint32   `json:"anchorVout,omitempty"`
	IncludeLatestUTXO bool     `json:"includeLatestUtxo,omitempty"`
	Hubs              []string `json:"hubs,omitempty"`
	Offline           bool     `json:"offline,omitempty"`
	Force             bool     `json:"force,omitempty"`
}
