package hub

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/kryptokrates/nektar-core/eventbus"
	"github.com/kryptokrates/nektar-core/fabric"
	policy "github.com/kryptokrates/nektar-core/guard"
)

// TransportMode selects how external live propagation is deployed beside this replica.
type TransportMode string

const (
	// TransportPlane (default) relies on external overlay-bridge / interest-relay on the BRC-148/149/223 plane.
	TransportPlane TransportMode = "plane"
	// TransportLanRelay embeds stock lightwebinc/interest-relay/relay + publish for single-LAN clusters.
	TransportLanRelay TransportMode = "lan-relay"
	// TransportUnicast relies on publisher fan-out via bcommon/unicast + GASP/Replayer repair.
	TransportUnicast TransportMode = "unicast"
)

var (
	// ErrHubRefused classifies permanent consensus, SPV, carrier, or topic manager refusals.
	ErrHubRefused = errors.New("hub: submission permanently refused")
	// ErrHubTransient classifies transient chain-tracker, deadline, or storage unavailability.
	ErrHubTransient = errors.New("hub: transient verification error")
	// ErrRateLimited classifies admission / GASP rate limiting (HTTP 429).
	ErrRateLimited = errors.New("hub: rate limit exceeded")
	// ErrHubTakedown classifies operator takedown / tombstoned items (HTTP 451).
	ErrHubTakedown = errors.New("hub: blocked by operator takedown policy")
	// ErrRelayFeeRequired classifies unpaid store-and-forward bbox envelope submissions when MinRelayFeeSats > 0 (HTTP 402).
	ErrRelayFeeRequired = errors.New("hub: relay bounty fee required")
	// ErrHubRequiresUnix is returned on Windows when starting an overlay-engine host replica (D7).
	ErrHubRequiresUnix = errors.New("hub: LightBSV overlay-engine host requires Linux or macOS (use WSL2 or Docker on Windows)")
)

// Config configures a pure LightBSV overlay-engine host replica mounting Nektar's module alongside bstack modules.
type Config struct {
	Network               string
	DataDir               string // persistent host directory; empty creates an auto-cleaned temp dir for tests
	DBPath                string // optional legacy alias: filepath.Dir(DBPath) is used when DataDir is empty and DBPath != ":memory:"
	Lanes                 []string
	Halls                 []string
	DynamicTopics         []string
	EnableFinger          bool
	EnableBbox            bool
	EnableBlogs           bool
	EnableBorg            bool
	EnableBsecret         bool
	EnableBstore          bool
	EnableBdns            bool
	EnableBweb            bool
	EnableFabric          bool
	FabricUDPListen       string
	FabricAllowCIDRs      []netip.Prefix
	LanRelayConfig        *fabric.LanRelayConfig
	EventBus              *eventbus.Bus
	Wallet                sdkwallet.Interface
	HandleResolver        http.HandlerFunc
	HandleRegistrar       http.HandlerFunc
	OperatorPubKeys       []string
	Getenv                func(string) string
	ChainTracker          chaintracker.ChainTracker
	HeaderHandler         http.Handler
	TransportMode         TransportMode
	GASPPeers             []string
	UptunnelAddrs         []string // optional BRC-149 TCP uptunnel endpoints (`overlay-bridge/uptunnel`)
	DisablePeerPush       bool     // disables instant async HTTPS push to GASPPeers (useful in pure GASP-only tests)
	GASPInterval          time.Duration
	GASPConcurrency       int
	MinFeeSatPerKB        uint64
	MinRelayFeeSats       uint64 // required NektarRelayBounty sats per paid tm_bbox_* envelope hop (0 = free; env OVERLAY_MIN_RELAY_FEE_SATS)
	BstorePricePerMiBSats uint64 // volumetric BRC-105 rate for bstore closures >64 KiB (defaults to 10 sats/MiB when MinRelayFeeSats > 0; env OVERLAY_BSTORE_PRICE_PER_MIB_SATS)
	STUNListenAddr        string // optional built-in RFC 5389 STUN / RFC 5766 TURN UDP listen addr (e.g. ":3478"; env NEKTAR_HUB_STUN_LISTEN)
	TURNPublicIP          string // optional public IPv4 enabling RFC 5766/8656 TURN relay on STUNListenAddr (env NEKTAR_HUB_TURN_PUBLIC_IP)
	TURNRealm             string // optional TURN realm (default "nektar.run"; env NEKTAR_HUB_TURN_REALM)
	TURNMinPort           uint16 // optional TURN relay min UDP port (default 49152; env NEKTAR_HUB_TURN_PORT_MIN)
	TURNMaxPort           uint16 // optional TURN relay max UDP port (default 49652; env NEKTAR_HUB_TURN_PORT_MAX)
	TURNAllowLoopback     bool   // strictly for unit tests; allows loopback TURN relay targets
	FreePeerPubKeys       []string
	RelayPayoutPKH        []byte // optional 20-byte P2PKH override for swept relay bounties (defaults to Hub's BRC-42 relay claim PKH)
	RelayBroadcaster      func(ctx context.Context, claimTx *transaction.Transaction, claimedSats uint64) error
	DenyList              *policy.DenyList
}

// SyncResult summarizes one GASP + ordered Replayer catch-up round from a sibling replica.
type SyncResult struct {
	Peer     string `json:"peer"`
	Fetched  int    `json:"fetched"`
	Admitted int    `json:"admitted"`
	Skipped  int    `json:"skipped"`
}

// BlobStore is the content-addressed BEEF blob store interface (backed by Lightweb overlay-engine/pkg/store.Blobs).
type BlobStore interface {
	Put(ctx context.Context, txid chainhash.Hash, data []byte) error
	Get(ctx context.Context, txid chainhash.Hash) ([]byte, error)
	Has(ctx context.Context, txid chainhash.Hash) (bool, error)
	Delete(ctx context.Context, txid chainhash.Hash) error
	Close() error
}
