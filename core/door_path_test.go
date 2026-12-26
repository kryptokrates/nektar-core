package core

import "testing"

func TestNormalizeDoorPath(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"STRIPE_API_KEY", "STRIPE_API_KEY"},
		{"@stripe-api-key", "STRIPE_API_KEY"},
		{"{{1password_token}}", "K_1PASSWORD_TOKEN"},
		{"aws/prod/stripe-key", "aws/prod/STRIPE_KEY"},
		{"@AWS/Prod-EU/v2.1/deploy_token", "aws/prod-eu/v2.1/DEPLOY_TOKEN"},
		{"{{finance/treasury/ROOT_SEED}}", "finance/treasury/ROOT_SEED"},
		{"/aws/prod/STRIPE_KEY", "aws/prod/STRIPE_KEY"},
		// Fail-closed rejections:
		{"", ""},
		{".", ""},
		{"..", ""},
		{"aws/../prod/KEY", ""},
		{"aws/./prod/KEY", ""},
		{"aws//prod/KEY", ""},
		{"aws/prod/", ""},
		{"aws/prod/*", ""},
		{`aws\prod\KEY`, ""},
		{"bsecret://personal/KEY", ""},
		{".ssh/id_rsa", ""},
	}
	for _, tc := range cases {
		if got := NormalizeDoorPath(tc.in); got != tc.want {
			t.Errorf("NormalizeDoorPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHasDoorSubpathPrefixAndSplitPattern(t *testing.T) {
	if !HasDoorSubpathPrefix("aws/prod/STRIPE_KEY", "aws/prod/*") {
		t.Fatal("expected aws/prod/STRIPE_KEY to match aws/prod/*")
	}
	if !HasDoorSubpathPrefix("aws/prod/eu/STRIPE_KEY", "aws/prod") {
		t.Fatal("expected nested aws/prod/eu/STRIPE_KEY to match aws/prod")
	}
	if HasDoorSubpathPrefix("aws/prod_test/STRIPE_KEY", "aws/prod/*") {
		t.Fatal("segment-boundary breach: aws/prod_test/STRIPE_KEY must NOT match aws/prod/*")
	}
	if HasDoorSubpathPrefix("team/aws/prod/STRIPE_KEY", "aws/prod/*") {
		t.Fatal("anchor breach: team/aws/prod/STRIPE_KEY must NOT match root aws/prod/*")
	}
	if dir := DoorSubpathDir("aws/prod/STRIPE_KEY"); dir != "aws/prod" {
		t.Fatalf("DoorSubpathDir = %q, want aws/prod", dir)
	}
	if dir := DoorSubpathDir("STRIPE_KEY"); dir != "" {
		t.Fatalf("DoorSubpathDir flat = %q, want empty", dir)
	}

	v, tgt, sub, all := SplitVaultURIOrDoorPattern("bsecret://Finance/aws/prod/*")
	if v != "finance" || tgt != "aws/prod" || !sub || all {
		t.Fatalf("SplitVaultURIOrDoorPattern got (%q, %q, %v, %v)", v, tgt, sub, all)
	}
	v2, tgt2, sub2, all2 := SplitVaultURIOrDoorPattern("bsecret://personal/aws/prod/stripe_key")
	if v2 != "personal" || tgt2 != "aws/prod/STRIPE_KEY" || sub2 || all2 {
		t.Fatalf("SplitVaultURIOrDoorPattern leaf got (%q, %q, %v, %v)", v2, tgt2, sub2, all2)
	}
}

func TestProgressNextNamesDoorWithSubpaths(t *testing.T) {
	items := []string{"deploy @aws/prod/STRIPE_KEY to eu", "rotate {{STRIPE_WEBHOOK}}"}
	if !ProgressNextNamesDoor(items, "aws/prod/stripe-key") {
		t.Fatal("expected ProgressNextNamesDoor to match @aws/prod/STRIPE_KEY")
	}
	if ProgressNextNamesDoor(items, "aws/prod/STRIPE") {
		t.Fatal("prefix @aws/prod/STRIPE must NOT match @aws/prod/STRIPE_KEY")
	}
	if ProgressNextNamesDoor([]string{"deploy @other/aws/prod/STRIPE_KEY"}, "aws/prod/STRIPE_KEY") {
		t.Fatal("parent-prefixed @other/aws/prod/STRIPE_KEY must NOT spoof @aws/prod/STRIPE_KEY")
	}
	if !ProgressNextNamesDoor(items, "STRIPE_WEBHOOK") {
		t.Fatal("expected legacy flat {{STRIPE_WEBHOOK}} match")
	}
}
