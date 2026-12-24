package protocol

import "strings"

// FailurePresentationSchema is the normative BRC-326 Wallet Failure Presentation schema identifier.
const FailurePresentationSchema = "brc-326/failure/v1"

// FailureClass is the closed 8-class core failure vocabulary defined by BRC-326.
type FailureClass string

const (
	FailureInsufficientFunds FailureClass = "insufficient-funds"
	FailureLocked            FailureClass = "locked"
	FailurePermissionDenied  FailureClass = "permission-denied"
	FailurePolicyBlocked     FailureClass = "policy-blocked"
	FailureUnreachable       FailureClass = "unreachable"
	FailureInvalidRequest    FailureClass = "invalid-request"
	FailureUncertainDelivery FailureClass = "uncertain-delivery"
	FailureUnavailable       FailureClass = "unavailable"
)

// FailureFault identifies fault attribution per BRC-326 (never blaming a user for a standing policy block).
type FailureFault string

const (
	FaultNone        FailureFault = "none"
	FaultUser        FailureFault = "user"
	FaultApplication FailureFault = "application"
	FaultWallet      FailureFault = "wallet"
	FaultNetwork     FailureFault = "network"
)

// FailureRetry dictates whether client applications or UIs may retry an operation per BRC-326.
type FailureRetry string

const (
	RetrySafe       FailureRetry = "safe"
	RetryUnsafe     FailureRetry = "unsafe"
	RetryCheckFirst FailureRetry = "check-first"
)

// FailurePresentation is a BRC-326 structured failure payload emitted alongside legacy `{code, error}` fields
// so UIs and agents distinguish standing policy blocks from explicit operator declines and never offer a
// blind retry on uncertain-delivery broadcasts.
type FailurePresentation struct {
	Schema         string       `json:"schema"`
	Class          FailureClass `json:"class"`
	Fault          FailureFault `json:"fault"`
	Retry          FailureRetry `json:"retry"`
	Code           string       `json:"code"`
	Source         string       `json:"source,omitempty"`
	Title          string       `json:"title"`
	Guidance       string       `json:"guidance"`
	TxID           string       `json:"txid,omitempty"`
	VaultID        string       `json:"vaultId,omitempty"`
	BalanceSats    *uint64      `json:"balanceSats,omitempty"`
	ReservationSeq uint64       `json:"reservationSeq,omitempty"`
	EscalationID   string       `json:"escalationId,omitempty"`
}

// NewPolicyBlockedFailure creates a BRC-326 §4.4 `policy-blocked` failure (standing rule blocked the request
// before any human was prompted; fault=none, retry=unsafe).
func NewPolicyBlockedFailure(code, source, title, guidance string) FailurePresentation {
	if strings.TrimSpace(title) == "" {
		title = "Blocked by Policy"
	}
	if strings.TrimSpace(guidance) == "" {
		guidance = "Stopped automatically by a standing rule. You were not asked to approve this request."
	}
	return FailurePresentation{
		Schema:   FailurePresentationSchema,
		Class:    FailurePolicyBlocked,
		Fault:    FaultNone,
		Retry:    RetryUnsafe,
		Code:     code,
		Source:   source,
		Title:    title,
		Guidance: guidance,
	}
}

// NewPermissionDeniedFailure creates a BRC-326 §4.3 `permission-denied` failure (explicit human refusal;
// fault=user, retry=unsafe).
func NewPermissionDeniedFailure(code, title, guidance string) FailurePresentation {
	if strings.TrimSpace(title) == "" {
		title = "Declined by Operator"
	}
	if strings.TrimSpace(guidance) == "" {
		guidance = "An operator explicitly declined this request. It will not retry automatically."
	}
	return FailurePresentation{
		Schema:   FailurePresentationSchema,
		Class:    FailurePermissionDenied,
		Fault:    FaultUser,
		Retry:    RetryUnsafe,
		Code:     code,
		Source:   "operator-decision",
		Title:    title,
		Guidance: guidance,
	}
}

// NewWalletDeclinedFailure creates a BRC-326 §4.3 `permission-denied` failure specifically for an
// explicit human click on Deny/Cancel in BSV Desktop (fault=user, retry=unsafe, source=bsv-desktop).
func NewWalletDeclinedFailure(guidance string) FailurePresentation {
	if strings.TrimSpace(guidance) == "" {
		guidance = "You declined this confirmation in BSV Desktop. Nothing was signed or spent."
	}
	return FailurePresentation{
		Schema:   FailurePresentationSchema,
		Class:    FailurePermissionDenied,
		Fault:    FaultUser,
		Retry:    RetryUnsafe,
		Code:     "ERR_WALLET_USER_DECLINED",
		Source:   "bsv-desktop",
		Title:    "Declined in BSV Desktop",
		Guidance: guidance,
	}
}

// NewDesktopUncertainDeliveryFailure creates a BRC-326 §4.7 `uncertain-delivery` failure when a
// BSV Desktop createAction/signAction timed out or lost connection before returning a receipt.
func NewDesktopUncertainDeliveryFailure(guidance string) FailurePresentation {
	if strings.TrimSpace(guidance) == "" {
		guidance = "BSV Desktop did not respond in time. Check BSV Desktop → Activity before retrying so you do not submit twice."
	}
	return FailurePresentation{
		Schema:   FailurePresentationSchema,
		Class:    FailureUncertainDelivery,
		Fault:    FaultNone,
		Retry:    RetryCheckFirst,
		Code:     "ERR_BROADCAST_UNCERTAIN",
		Source:   "bsv-desktop",
		Title:    "Outcome Unknown — Check BSV Desktop Before Retrying",
		Guidance: guidance,
	}
}

// NewUncertainDeliveryFailure creates a BRC-326 §4.7 `uncertain-delivery` failure (`fault=none`,
// `retry=check-first`): applications MUST NOT present it as a clean failure or offer a blind retry.
func NewUncertainDeliveryFailure(txid, vaultID string, balanceSats *uint64, reservationSeq uint64) FailurePresentation {
	return FailurePresentation{
		Schema:         FailurePresentationSchema,
		Class:          FailureUncertainDelivery,
		Fault:          FaultNone,
		Retry:          RetryCheckFirst,
		Code:           "ERR_BROADCAST_UNCERTAIN",
		Source:         "bsv-broadcast",
		Title:          "Outcome Unknown — Check Transaction Before Retrying",
		Guidance:       "The transaction was signed and submitted, but network delivery could not be confirmed. Check the transaction ID and vault balance before retrying to avoid a duplicate spend.",
		TxID:           strings.TrimSpace(txid),
		VaultID:        strings.TrimSpace(vaultID),
		BalanceSats:    balanceSats,
		ReservationSeq: reservationSeq,
	}
}

// NewInsufficientFundsFailure creates a BRC-326 `insufficient-funds` failure (fault=none, retry=check-first).
func NewInsufficientFundsFailure(code, vaultID string, balanceSats *uint64, guidance string) FailurePresentation {
	if strings.TrimSpace(guidance) == "" {
		guidance = "The vault or wallet does not have enough spendable balance to complete this transaction."
	}
	return FailurePresentation{
		Schema:      FailurePresentationSchema,
		Class:       FailureInsufficientFunds,
		Fault:       FaultNone,
		Retry:       RetryCheckFirst,
		Code:        code,
		Source:      "vault-balance",
		Title:       "Insufficient Spendable Balance",
		Guidance:    guidance,
		VaultID:     strings.TrimSpace(vaultID),
		BalanceSats: balanceSats,
	}
}

// NewLockedFailure creates a BRC-326 `locked` failure (fault=none, retry=safe).
func NewLockedFailure(code, guidance string) FailurePresentation {
	if strings.TrimSpace(guidance) == "" {
		guidance = "Authentication or wallet unlock is required before continuing."
	}
	return FailurePresentation{
		Schema:   FailurePresentationSchema,
		Class:    FailureLocked,
		Fault:    FaultNone,
		Retry:    RetrySafe,
		Code:     code,
		Source:   "auth",
		Title:    "Authentication Required",
		Guidance: guidance,
	}
}

// NewInvalidRequestFailure creates a BRC-326 `invalid-request` failure (fault=application, retry=unsafe).
func NewInvalidRequestFailure(code, title, guidance string) FailurePresentation {
	if strings.TrimSpace(title) == "" {
		title = "Invalid Request"
	}
	if strings.TrimSpace(guidance) == "" {
		guidance = "The request payload or transaction structure was rejected before signing."
	}
	return FailurePresentation{
		Schema:   FailurePresentationSchema,
		Class:    FailureInvalidRequest,
		Fault:    FaultApplication,
		Retry:    RetryUnsafe,
		Code:     code,
		Source:   "request-validation",
		Title:    title,
		Guidance: guidance,
	}
}

// NewUnavailableFailure creates a BRC-326 `unavailable` failure (fault=wallet, retry=safe).
func NewUnavailableFailure(code, title, guidance string) FailurePresentation {
	if strings.TrimSpace(title) == "" {
		title = "Service Temporarily Unavailable"
	}
	if strings.TrimSpace(guidance) == "" {
		guidance = "The wallet or signing service cannot complete this operation right now."
	}
	return FailurePresentation{
		Schema:   FailurePresentationSchema,
		Class:    FailureUnavailable,
		Fault:    FaultWallet,
		Retry:    RetrySafe,
		Code:     code,
		Source:   "wallet",
		Title:    title,
		Guidance: guidance,
	}
}
