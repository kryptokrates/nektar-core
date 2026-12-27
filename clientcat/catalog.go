// Package clientcat provides Nektar's single-source declarative catalog of supported AI
// harnesses, IDEs, Desktop apps, Terminal CLIs, 24/7 assistants, and Agent Client Protocol
// (ACP) providers across nektar and nektar-memory. It is a pure Layer-0 leaf package with
// zero HTTP, SQLite, or exec dependencies.
package clientcat

import "strings"

// Spec declaratively describes one AI client / harness supported by Nektar.
type Spec struct {
	ID              string
	Label           string
	ShortLabel      string
	Layer           string // "Desktop App" | "Desktop & CLI" | "AI IDE" | "Terminal CLI" | "24/7 Assistant"
	TopTier         bool
	DockTier        string // "L1" (MCP) | "L2" (MCP + Hooks) | "L3" (Native Plugin)
	ConfigKind      string // "json" | "codex" | "hermes" | "goose" | "continue" | "openclaw" | "openbot"
	RootKey         string
	MCPMode         string // "stdio" | "vscode" | "opencode" | "http"
	HooksSupported  bool
	RequiresRestart bool
	ACPBinary       string
	ACPArgs         []string
	ACPNative       bool // true if provider ships native ACP, false if community/official ACP adapter
}

var canonicalSpecs = []Spec{
	{
		ID: "claude-desktop", Label: "Claude Desktop", ShortLabel: "Claude App",
		Layer: "Desktop App", TopTier: true, DockTier: "L1",
		ConfigKind: "json", RootKey: "mcpServers", MCPMode: "stdio", RequiresRestart: true,
	},
	{
		ID: "claude", Label: "Claude Code", ShortLabel: "Claude",
		Layer: "Terminal CLI", TopTier: true, DockTier: "L2",
		ConfigKind: "json", RootKey: "mcpServers", MCPMode: "stdio", HooksSupported: true,
		ACPBinary: "claude-agent-acp", ACPNative: false,
	},
	{
		ID: "codex", Label: "Codex", ShortLabel: "Codex",
		Layer: "Desktop & CLI", TopTier: true, DockTier: "L2",
		ConfigKind: "codex", MCPMode: "stdio", HooksSupported: true,
		ACPBinary: "codex-acp", ACPNative: false,
	},
	{
		ID: "hermes", Label: "Hermes", ShortLabel: "Hermes",
		Layer: "24/7 Assistant", TopTier: true, DockTier: "L3",
		ConfigKind: "hermes", MCPMode: "stdio", HooksSupported: true,
		ACPBinary: "hermes", ACPArgs: []string{"acp"}, ACPNative: true,
	},
	{
		ID: "cursor", Label: "Cursor", ShortLabel: "Cursor",
		Layer: "AI IDE", TopTier: true, DockTier: "L2",
		ConfigKind: "json", RootKey: "mcpServers", MCPMode: "stdio", HooksSupported: true, RequiresRestart: true,
		ACPBinary: "cursor-agent", ACPArgs: []string{"acp"}, ACPNative: true,
	},
	{
		ID: "antigravity", Label: "Antigravity", ShortLabel: "Antigravity",
		Layer: "AI IDE", TopTier: true, DockTier: "L2",
		ConfigKind: "json", RootKey: "mcpServers", MCPMode: "stdio", HooksSupported: true, RequiresRestart: true,
		ACPBinary: "agy", ACPArgs: []string{"acp"}, ACPNative: true,
	},
	{
		ID: "vscode", Label: "VS Code (Copilot)", ShortLabel: "VS Code",
		Layer: "AI IDE", TopTier: true, DockTier: "L1",
		ConfigKind: "json", RootKey: "servers", MCPMode: "vscode", RequiresRestart: true,
	},
	{
		ID: "devin", Label: "Devin", ShortLabel: "Devin",
		Layer: "Desktop & CLI", TopTier: true, DockTier: "L2",
		ConfigKind: "json", RootKey: "mcpServers", MCPMode: "stdio", HooksSupported: true, RequiresRestart: true,
		ACPBinary: "devin", ACPArgs: []string{"acp"}, ACPNative: true,
	},
	{
		ID: "windsurf", Label: "Windsurf", ShortLabel: "Windsurf",
		Layer: "AI IDE", TopTier: true, DockTier: "L2",
		ConfigKind: "json", RootKey: "mcpServers", MCPMode: "stdio", HooksSupported: true, RequiresRestart: true,
	},
	{
		ID: "gemini", Label: "Gemini CLI", ShortLabel: "Gemini",
		Layer: "Terminal CLI", TopTier: true, DockTier: "L2",
		ConfigKind: "json", RootKey: "mcpServers", MCPMode: "stdio", HooksSupported: true,
		ACPBinary: "gemini", ACPArgs: []string{"--acp"}, ACPNative: true,
	},
	{
		ID: "openclaw", Label: "OpenClaw", ShortLabel: "OpenClaw",
		Layer: "24/7 Assistant", TopTier: true, DockTier: "L3",
		ConfigKind: "openclaw", MCPMode: "stdio", RequiresRestart: true,
	},
	{
		ID: "openbot", Label: "OpenBot", ShortLabel: "OpenBot",
		Layer: "Desktop App", TopTier: true, DockTier: "L3",
		ConfigKind: "openbot", MCPMode: "stdio", HooksSupported: true, RequiresRestart: true,
	},
	{
		ID: "zed", Label: "Zed", ShortLabel: "Zed",
		Layer: "AI IDE", DockTier: "L1",
		ConfigKind: "json", RootKey: "context_servers", MCPMode: "stdio", RequiresRestart: true,
	},
	{
		ID: "kiro", Label: "Kiro", ShortLabel: "Kiro",
		Layer: "AI IDE", DockTier: "L1",
		ConfigKind: "json", RootKey: "mcpServers", MCPMode: "stdio", RequiresRestart: true,
		ACPBinary: "kiro-cli", ACPArgs: []string{"acp", "--agent-engine=v3"}, ACPNative: true,
	},
	{
		ID: "copilot", Label: "GitHub Copilot CLI", ShortLabel: "Copilot",
		Layer: "Terminal CLI", DockTier: "L1",
		ConfigKind: "json", RootKey: "mcpServers", MCPMode: "stdio",
		ACPBinary: "copilot", ACPArgs: []string{"--acp", "--stdio"}, ACPNative: true,
	},
	{
		ID: "cline", Label: "Cline", ShortLabel: "Cline",
		Layer: "AI IDE", DockTier: "L1",
		ConfigKind: "json", RootKey: "mcpServers", MCPMode: "stdio", RequiresRestart: true,
		ACPBinary: "cline", ACPArgs: []string{"--acp"}, ACPNative: true,
	},
	{
		ID: "roo-code", Label: "Roo Code", ShortLabel: "Roo Code",
		Layer: "AI IDE", DockTier: "L1",
		ConfigKind: "json", RootKey: "mcpServers", MCPMode: "stdio", RequiresRestart: true,
	},
	{
		ID: "goose", Label: "Goose", ShortLabel: "Goose",
		Layer: "Desktop & CLI", DockTier: "L1",
		ConfigKind: "goose", MCPMode: "stdio", RequiresRestart: true,
		ACPBinary: "goose", ACPArgs: []string{"acp"}, ACPNative: true,
	},
	{
		ID: "opencode", Label: "OpenCode", ShortLabel: "OpenCode",
		Layer: "Terminal CLI", DockTier: "L1",
		ConfigKind: "json", RootKey: "mcp", MCPMode: "opencode",
		ACPBinary: "opencode", ACPArgs: []string{"acp"}, ACPNative: true,
	},
	{
		ID: "continue", Label: "Continue", ShortLabel: "Continue",
		Layer: "AI IDE", DockTier: "L1",
		ConfigKind: "continue", MCPMode: "stdio", RequiresRestart: true,
	},
}

var aliasMap = map[string]string{
	"claude-code":        "claude",
	"claudecode":         "claude",
	"claude_code":        "claude",
	"claude-app":         "claude-desktop",
	"codex-cli":          "codex",
	"codex-desktop":      "codex",
	"agy":                "antigravity",
	"google-antigravity": "antigravity",
	"gemini-cli":         "gemini",
	"hermes-agent":       "hermes",
	"vscode-copilot":     "vscode",
	"github-copilot":     "copilot",
	"copilot-cli":        "copilot",
	"kiro-cli":           "kiro",
	"roo":                "roo-code",
	"roocode":            "roo-code",
	"cascade":            "windsurf",
}

// All returns a defensive copy of all canonical AI client specifications in display priority order.
func All() []Spec {
	out := make([]Spec, len(canonicalSpecs))
	for i, s := range canonicalSpecs {
		if len(s.ACPArgs) > 0 {
			args := make([]string, len(s.ACPArgs))
			copy(args, s.ACPArgs)
			s.ACPArgs = args
		}
		out[i] = s
	}
	return out
}

// NormalizeID normalizes common harness/client aliases to Nektar's canonical client ID.
func NormalizeID(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "" {
		return ""
	}
	if mapped, ok := aliasMap[low]; ok {
		return mapped
	}
	return low
}

// Lookup resolves a client specification by ID or alias.
func Lookup(idOrAlias string) (Spec, bool) {
	norm := NormalizeID(idOrAlias)
	for _, s := range canonicalSpecs {
		if s.ID == norm {
			if len(s.ACPArgs) > 0 {
				cp := make([]string, len(s.ACPArgs))
				copy(cp, s.ACPArgs)
				s.ACPArgs = cp
			}
			return s, true
		}
	}
	return Spec{}, false
}

// ACPCommand returns the default Agent Client Protocol executable and subcommand flags for a provider ID.
func ACPCommand(idOrAlias string) (string, []string, bool) {
	sp, ok := Lookup(idOrAlias)
	if !ok || sp.ACPBinary == "" {
		return "", nil, false
	}
	return sp.ACPBinary, sp.ACPArgs, true
}
