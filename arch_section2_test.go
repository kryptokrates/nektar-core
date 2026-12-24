package nektarcore_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var bannedSection2ImportSubstrings = []string{
	"openai",
	"anthropic",
	"generative-ai",
	"genai",
	"ollama",
	"cohere",
	"hugot",
	"chromem",
	"qdrant",
	"weaviate",
	"milvus",
	"pinecone",
	"pgvector",
	"faiss",
	"hnsw",
	"langchain",
	"llamaindex",
	"transformers",
	"onnxruntime",
	"jdkato/prose",
	"gonum.org/v1/gonum/mat",
	"archive/zip",
}

var section2PureFormalPkgs = map[string]bool{
	"core":      true,
	"merkle":    true,
	"abox":      true,
	"receipt":   true,
	"ilangcore": true,
}

// TestArchSection2NoStochasticEmbeddingOrLLMImports mechanically enforces arXiv:2506.13246v1 §2:
// zero LLM SDKs, neural embedding libraries, or vector DB imports, and zero time.Now() inside pure formal/crypto packages.
func TestArchSection2NoStochasticEmbeddingOrLLMImports(t *testing.T) {
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".agents", ".github", "testdata", "scripts":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		f, pErr := parser.ParseFile(fset, path, nil, 0)
		if pErr != nil {
			t.Errorf("parse %s: %v", path, pErr)
			return nil
		}
		rel := filepath.ToSlash(path)
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			low := strings.ToLower(p)
			for _, bad := range bannedSection2ImportSubstrings {
				if strings.Contains(low, bad) {
					t.Errorf("%s: forbidden stochastic/LLM/vector-DB import %q (matched %q; violates arXiv:2506.13246v1 §2)", rel, p, bad)
				}
			}
		}

		pkg, _, _ := strings.Cut(rel, "/")
		if !section2PureFormalPkgs[pkg] {
			return nil
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" && sel.Sel.Name == "Now" {
				t.Errorf("%s: forbidden wall-clock time.Now() in pure formal/crypto package %q (violates arXiv:2506.13246v1 §2 repeatability)", rel, pkg)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk nektar-core: %v", err)
	}
}
