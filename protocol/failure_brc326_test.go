package protocol

import "testing"

func TestBRC326FailureConstructorsAndSemantics(t *testing.T) {
	pb := NewPolicyBlockedFailure("ERR_BRC181_POLICY_REJECTED", "brc181-spend-policy", "Blocked by Spend Policy", "")
	if pb.Schema != FailurePresentationSchema || pb.Class != FailurePolicyBlocked || pb.Fault != FaultNone || pb.Retry != RetryUnsafe {
		t.Fatalf("unexpected policy-blocked failure: %+v", pb)
	}

	pd := NewPermissionDeniedFailure("ERR_OPERATOR_DECLINED", "", "")
	if pd.Class != FailurePermissionDenied || pd.Fault != FaultUser || pd.Retry != RetryUnsafe {
		t.Fatalf("unexpected permission-denied failure: %+v", pd)
	}
	if pb.Fault == pd.Fault || pb.Class == pd.Class {
		t.Fatal("BRC-326 requires policy-blocked and permission-denied to be distinct")
	}

	bal := uint64(4200)
	ud := NewUncertainDeliveryFailure("aabbcc", "vault-1", &bal, 7)
	if ud.Class != FailureUncertainDelivery || ud.Fault != FaultNone || ud.Retry != RetryCheckFirst {
		t.Fatalf("unexpected uncertain-delivery failure: %+v", ud)
	}
	if ud.TxID != "aabbcc" || ud.VaultID != "vault-1" || ud.BalanceSats == nil || *ud.BalanceSats != 4200 || ud.ReservationSeq != 7 {
		t.Fatalf("uncertain-delivery missing txid/vault/balance metadata: %+v", ud)
	}

	if got := NewInsufficientFundsFailure("ERR_VAULT_ALREADY_SPENT", "v1", &bal, ""); got.Class != FailureInsufficientFunds || got.Retry != RetryCheckFirst {
		t.Fatalf("unexpected insufficient-funds failure: %+v", got)
	}
	if got := NewLockedFailure("ERR_AUTH_REQUIRED", ""); got.Class != FailureLocked || got.Retry != RetrySafe {
		t.Fatalf("unexpected locked failure: %+v", got)
	}
	if got := NewInvalidRequestFailure("ERR_VAULT_TX_TOPOLOGY", "", ""); got.Class != FailureInvalidRequest || got.Fault != FaultApplication || got.Retry != RetryUnsafe {
		t.Fatalf("unexpected invalid-request failure: %+v", got)
	}
	if got := NewUnavailableFailure("ERR_UNAVAILABLE", "", ""); got.Class != FailureUnavailable || got.Fault != FaultWallet || got.Retry != RetrySafe {
		t.Fatalf("unexpected unavailable failure: %+v", got)
	}
}
