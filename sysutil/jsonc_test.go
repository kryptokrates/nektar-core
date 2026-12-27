package sysutil

import (
	"encoding/json"
	"testing"
)

func TestStripJSONCPreservesStringsAndStripsCommentsAndTrailingCommas(t *testing.T) {
	input := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{
  // VS Code & Cursor style JSONC config
  "servers": {
    "nektar": {
      "url": "http://127.0.0.1:18420/mcp", // preserve // inside URLs!
      "globs": ["aws/prod/*", "a, ]",], /* block
         comment across lines */
    },
  },
}`)...)

	cleaned := StripJSONC(input)
	var doc struct {
		Servers map[string]struct {
			URL   string   `json:"url"`
			Globs []string `json:"globs"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(cleaned, &doc); err != nil {
		t.Fatalf("json.Unmarshal after StripJSONC failed: %v\ncleaned:\n%s", err, string(cleaned))
	}
	nk := doc.Servers["nektar"]
	if nk.URL != "http://127.0.0.1:18420/mcp" {
		t.Fatalf("URL corrupted by comment stripper: %q", nk.URL)
	}
	if len(nk.Globs) != 2 || nk.Globs[0] != "aws/prod/*" || nk.Globs[1] != "a, ]" {
		t.Fatalf("string literals corrupted: %+v", nk.Globs)
	}
}
