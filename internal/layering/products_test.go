package layering

import (
	"fmt"
	"go/build"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// allowedShared is the only module package both product binaries may import.
// One name, not a pattern: a new shared package must fail the test.
const allowedShared = "internal/version"

const (
	binDNS64 = "cmd/circle6-dns64"
	binNAT64 = "cmd/circle6-nat64"
)

// TestProductsShareOnlyVersion fails when the dns64 and nat64 production
// graphs share a module package other than allowedShared. Non-test files
// only, GOOS darwin and linux, GOARCH arm64. ImportDir reads each directory;
// go/build.Import shells out to `go list` in module mode, and that would
// hide the graph behind the go command.
func TestProductsShareOnlyVersion(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	mod, err := modulePath(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, goos := range []string{"darwin", "linux"} {
		t.Run(goos, func(t *testing.T) {
			ctx := build.Default
			ctx.GOOS = goos
			ctx.GOARCH = "arm64"
			// The linux binary is built with CGO_ENABLED=0. Darwin keeps the
			// copied default: a normal build (the Makefile does not clear cgo).
			if goos == "linux" {
				ctx.CgoEnabled = false
			}
			dns, err := walkProd(&ctx, root, mod, binDNS64)
			if err != nil {
				t.Fatal(err)
			}
			nat, err := walkProd(&ctx, root, mod, binNAT64)
			if err != nil {
				t.Fatal(err)
			}
			// An empty or short walk shares nothing and would pass. These
			// packages are on the production path; missing one means the
			// walk is not the graph.
			if len(dns.pkgs) == 0 || len(nat.pkgs) == 0 {
				t.Fatalf("walk is empty: %s=%d %s=%d", binDNS64, len(dns.pkgs), binNAT64, len(nat.pkgs))
			}
			for _, req := range []struct {
				g   *importGraph
				bin string
				pkg string
			}{
				{dns, binDNS64, "internal/server"},
				{nat, binNAT64, "internal/nat64/stats"},
				{dns, binDNS64, allowedShared},
				{nat, binNAT64, allowedShared},
			} {
				if !req.g.pkgs[req.pkg] {
					t.Fatalf("%s: walk did not reach %s", req.bin, req.pkg)
				}
			}
			var shared []string
			for pkg := range dns.pkgs {
				if pkg == allowedShared || !nat.pkgs[pkg] {
					continue
				}
				shared = append(shared, pkg)
			}
			slices.Sort(shared)
			for _, pkg := range shared {
				t.Errorf("shared package %s\n\t%s: %s\n\t%s: %s",
					pkg, binDNS64, dns.chain(pkg), binNAT64, nat.chain(pkg))
			}
		})
	}
}

// importGraph is one binary's production import graph. pkgs keys are module
// paths relative to the module (internal/version, not the full import path).
// via records one importer, so a failure can name one chain from the binary.
type importGraph struct {
	pkgs map[string]bool
	via  map[string]string
}

func (g *importGraph) chain(pkg string) string {
	var rev []string
	seen := map[string]bool{}
	for pkg != "" && !seen[pkg] {
		seen[pkg] = true
		rev = append(rev, pkg)
		pkg = g.via[pkg]
	}
	slices.Reverse(rev)
	return strings.Join(rev, " -> ")
}

// walkProd walks non-test imports under mod, starting at start
// (cmd/circle6-dns64). The standard library and other modules are not walked.
func walkProd(ctx *build.Context, root, mod, start string) (*importGraph, error) {
	g := &importGraph{pkgs: map[string]bool{}, via: map[string]string{}}
	g.pkgs[start] = true
	queue := []string{start}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		dir := filepath.Join(root, filepath.FromSlash(cur))
		pkg, err := ctx.ImportDir(dir, 0)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cur, err)
		}
		for _, imp := range pkg.Imports {
			if build.IsLocalImport(imp) {
				return nil, fmt.Errorf("%s: local import %q is not a module path", cur, imp)
			}
			rel, ok := moduleRel(mod, imp)
			if !ok {
				continue
			}
			if g.pkgs[rel] {
				continue
			}
			g.pkgs[rel] = true
			g.via[rel] = cur
			queue = append(queue, rel)
		}
	}
	return g, nil
}

// moduleRel reports the path of imp under mod (internal/server). Imports
// outside the module, including the standard library, are not a package of it.
func moduleRel(mod, imp string) (string, bool) {
	if imp == mod {
		return ".", true
	}
	prefix := mod + "/"
	if !strings.HasPrefix(imp, prefix) {
		return "", false
	}
	return strings.TrimPrefix(imp, prefix), true
}

// modulePath reads the module path from go.mod. The test does not spell that
// path itself: a second copy would drift from the file the binaries build as.
func modulePath(root string) (string, error) {
	b, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		path, ok := strings.CutPrefix(line, "module ")
		if !ok {
			return "", fmt.Errorf("go.mod: first directive is %q, want module", line)
		}
		path = strings.Trim(strings.TrimSpace(path), `"`)
		if path == "" || strings.ContainsAny(path, " \t") {
			return "", fmt.Errorf("go.mod: bad module path %q", path)
		}
		return path, nil
	}
	return "", fmt.Errorf("go.mod: no module path")
}
