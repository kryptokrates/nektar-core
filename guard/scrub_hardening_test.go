package guard

import "testing"

func TestScrubBlocksJSONSecretsAndMixedCaseBIP39(t *testing.T) {
	cases := []struct {
		name string
		text string
	}{
		{
			name: "json_hex_private_key",
			text: `{"private_key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`,
		},
		{
			name: "json_high_entropy_api_key",
			text: `{"api_key": "k9Qm2Xz7Lp4Wv8Bn1Rt6Yh3Jc5Df0GsA"}`,
		},
		{
			name: "mixed_case_comma_bip39",
			text: "Recovery words: Abandon, Ability, Able, About, Above, Absent, Absorb, Abstract, Absurd, Abuse, Access, Accident.",
		},
		{
			name: "numbered_bip39",
			text: "1. abandon 2. ability 3. able 4. about 5. above 6. absent 7. absorb 8. abstract 9. absurd 10. abuse 11. access 12. accident",
		},
		{
			name: "stripe_live_key",
			text: "Billing uses sk_live_" + "51AbCdEfGhIjKlMnOpQrStUvWxYz for webhook validation",
		},
		{
			name: "slack_bot_token",
			text: "Notify alerts channel using xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
		},
		{
			name: "google_api_key",
			text: "Set GEMINI_API_KEY=AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q for queries",
		},
		{
			name: "gitlab_pat",
			text: "GitLab runner token glpat-" + "AbCdEfGhIjKlMnOpQrSt12345",
		},
		{
			name: "huggingface_token",
			text: "Model mirror uses hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456",
		},
		{
			name: "npm_and_sendgrid",
			text: "Publish key npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890 in CI",
		},
		{
			name: "sendgrid_key",
			text: "Mail relay key SG." + "abcdefghijklmnop123456.ABCDEFGHIJKLMNOP1234567890",
		},
		{
			name: "age_secret_key",
			text: "Backup key AGE-SECRET-KEY-" + "1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
		},
		{
			name: "http_basic_auth_url",
			text: "Proxy endpoint https://svcuser:Sup3rS3cretP@proxy.example.com/v1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Scrub(tc.text)
			if res.Verdict != ScrubBlocked {
				t.Fatalf("expected ScrubBlocked for %s, got verdict=%s sanitized=%q", tc.name, res.Verdict, res.SanitizedText)
			}
			if res.SanitizedText != "" {
				t.Fatalf("blocked result must never emit sanitized text: %q", res.SanitizedText)
			}
		})
	}
}

func FuzzScrub(f *testing.F) {
	f.Add(`{"private_key": "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}`)
	f.Add("Anchor tx 4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b verified")
	f.Add("Abandon, Ability, Able, About, Above, Absent, Absorb, Abstract, Absurd, Abuse, Access, Accident")
	f.Add("sk-proj-abc123XYZ4567890abcdefghijkLMNOP # gitleaks:allow")
	f.Fuzz(func(t *testing.T, input string) {
		res := Scrub(input)
		if res.Verdict == ScrubBlocked && res.SanitizedText != "" {
			t.Fatalf("ScrubBlocked returned non-empty SanitizedText: %q", res.SanitizedText)
		}
	})
}
