//go:build !nektar_lite

package guard

import "regexp"

type hardSecretRule struct {
	id string
	re *regexp.Regexp
}

// hardSecretRules is Nektar's curated, pure-Go linear-time RE2 secret detection ruleset.
// Runs directly on Go stdlib regexp (guaranteed O(n), zero ReDoS, zero external WASM/archive deps)
// and NEVER honors inline allowlist comments such as `# gitleaks:allow`.
var hardSecretRules = []hardSecretRule{
	// Cryptocurrency & asymmetric private keys
	{id: "bitcoin-wif", re: regexp.MustCompile(`\b[5KL9c][1-9A-HJ-NP-Za-km-z]{50,51}\b`)},
	{id: "bitcoin-xprv", re: regexp.MustCompile(`\b(?:xprv|yprv|zprv|tprv)[1-9A-HJ-NP-Za-km-z]{70,115}\b`)},
	{id: "nostr-nsec", re: regexp.MustCompile(`\bnsec1[02-9ac-hj-np-z]{58}\b`)},
	{id: "age-secret-key", re: regexp.MustCompile(`\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b`)},
	{id: "pem-private-key", re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
	{id: "pgp-private-key", re: regexp.MustCompile(`-----BEGIN PGP PRIVATE KEY BLOCK-----`)},
	{id: "openssh-private-key", re: regexp.MustCompile(`-----BEGIN OPENSSH PRIVATE KEY-----`)},

	// AI / LLM / Cloud / VCS / SaaS provider tokens
	{id: "openai-api-key", re: regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-|live-|test-)?[A-Za-z0-9_-]{20,}\b`)},
	{id: "anthropic-api-key", re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`)},
	{id: "google-api-key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{id: "huggingface-token", re: regexp.MustCompile(`\bhf_[A-Za-z0-9]{20,}\b`)},
	{id: "github-token", re: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`)},
	{id: "gitlab-token", re: regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b|\bgldt-[A-Za-z0-9_-]{20,}\b`)},
	{id: "aws-access-key", re: regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[0-9A-Z]{16}\b`)},
	{id: "stripe-secret-key", re: regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b`)},
	{id: "slack-token", re: regexp.MustCompile(`\bxox(?:a|b|p|o|s|r)-(?:[0-9a-zA-Z-]{10,})\b`)},
	{id: "slack-webhook", re: regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{16,}`)},
	{id: "discord-webhook", re: regexp.MustCompile(`https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{16,22}/[A-Za-z0-9_-]{40,}`)},
	{id: "npm-token", re: regexp.MustCompile(`\bnpm_[A-Za-z0-9]{30,}\b`)},
	{id: "pypi-token", re: regexp.MustCompile(`\bpypi-AgE[A-Za-z0-9_-]{40,}\b`)},
	{id: "sendgrid-api-key", re: regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`)},
	{id: "twilio-api-key", re: regexp.MustCompile(`\bSK[0-9a-fA-F]{32}\b`)},
	{id: "digitalocean-token", re: regexp.MustCompile(`\bdo[por]_v1_[0-9a-f]{64}\b`)},
	{id: "shopify-token", re: regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b`)},
	{id: "linear-api-key", re: regexp.MustCompile(`\blin_api_[A-Za-z0-9]{30,}\b`)},
	{id: "databricks-token", re: regexp.MustCompile(`\bdapi[0-9a-f]{32}(?:-\d)?\b`)},
	{id: "vault-token", re: regexp.MustCompile(`\bhvs\.[A-Za-z0-9_-]{24,}\b`)},
	{id: "doppler-token", re: regexp.MustCompile(`\bdp\.(?:pt|st|ct|sa|scim)\.[A-Za-z0-9]{30,}\b`)},
	{id: "postman-api-key", re: regexp.MustCompile(`\bPMAK-[0-9a-f]{24}-[0-9a-f]{34}\b`)},
	{id: "telegram-bot-token", re: regexp.MustCompile(`\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b`)},

	// Protocol tokens, credentials & URIs
	{id: "nektar-dock-token", re: regexp.MustCompile(`\bnktd1\.[A-Za-z0-9._-]{16,}\b`)},
	{id: "nektar-sync-pairing-uri", re: regexp.MustCompile(`\bnektarsync1[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]{16,}`)},
	{id: "nektar-proxy-cred", re: regexp.MustCompile(`\bnkt:[^\s:]{4,}:[^\s]{6,}\b`)},
	{id: "jwt-token", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
	{id: "bearer-secret", re: regexp.MustCompile(`(?i)\bauthorization\s*[:=]\s*bearer\s+[A-Za-z0-9._~+/=-]{16,}`)},
	{id: "db-uri-password", re: regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver)://[^/\s:@]{1,64}:[^/\s@]{4,128}@`)},
	{id: "http-basic-auth-url", re: regexp.MustCompile(`(?i)\bhttps?://[^/\s:@]{1,64}:[^/\s@]{6,128}@[A-Za-z0-9._-]+`)},
	{id: "hex-private-key-assign", re: regexp.MustCompile(`(?i)\b(?:priv(?:ate)?[_-]?key|wif|secret[_-]?key|api[_-]?key|access[_-]?token|master[_-]?key|mnemonic|seed[_-]?phrase|client[_-]?secret|signing[_-]?key|encryption[_-]?key)["']?\s*[:=]\s*["']?[0-9a-fA-F]{32,}["']?`)},
}
