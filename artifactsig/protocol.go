//go:build !nektar_lite

package artifactsig

import sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"

// Protocol is the BRC-43 protocol descriptor ([1, "nektar"]).
var Protocol = sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: ProtocolName}
