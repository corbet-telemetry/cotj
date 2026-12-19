// Command oracle is a TEST ORACLE for the cotj journal: it reads a log directory with
// transparency-dev's tlog-tiles client (tessera/client) and checks what that reader can check.
// It is not linked into the Rust crates. Usage: oracle <log dir> <vkey file>
//
// For every signed checkpoint (checkpoint and checkpoints/<size>) it checks the note signature and
// origin, then, per size, an inclusion proof of every leaf built from the tiles and verified
// against the checkpoint root with the entry bundles' leaf hashes; and consistency proofs between
// every pair of per-size checkpoints.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/client"
	"golang.org/x/mod/sumdb/note"
)

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL: "+format+"\n", args...)
	os.Exit(1)
}

func main() {
	if len(os.Args) != 3 {
		fail("usage: oracle <log dir> <vkey file>")
	}
	dir := os.Args[1]
	vkeyRaw, err := os.ReadFile(os.Args[2])
	if err != nil {
		fail("%v", err)
	}
	vkey := strings.TrimSpace(string(vkeyRaw))
	verifier, err := note.NewVerifier(vkey)
	if err != nil {
		fail("vkey: %v", err)
	}
	origin := verifier.Name()
	ctx := context.Background()
	f := client.FileFetcher{Root: dir}

	// The latest checkpoint.
	cp, _, _, err := client.FetchCheckpoint(ctx, f.ReadCheckpoint, verifier, origin)
	if err != nil {
		fail("checkpoint: %v", err)
	}

	// The per-size checkpoints.
	entries, err := os.ReadDir(filepath.Join(dir, "checkpoints"))
	if err != nil {
		fail("checkpoints: %v", err)
	}
	var sizes []uint64
	roots := map[uint64][]byte{}
	for _, e := range entries {
		size, err := strconv.ParseUint(e.Name(), 10, 64)
		if err != nil {
			fail("checkpoints/%s is not a size", e.Name())
		}
		raw, err := os.ReadFile(filepath.Join(dir, "checkpoints", e.Name()))
		if err != nil {
			fail("%v", err)
		}
		c, _, _, err := log.ParseCheckpoint(raw, origin, verifier)
		if err != nil {
			fail("checkpoints/%s: %v", e.Name(), err)
		}
		if c.Size != size {
			fail("checkpoints/%s says size %d", e.Name(), c.Size)
		}
		sizes = append(sizes, size)
		roots[size] = c.Hash
	}
	sort.Slice(sizes, func(i, j int) bool { return sizes[i] < sizes[j] })
	if len(sizes) == 0 || sizes[len(sizes)-1] != cp.Size || string(roots[cp.Size]) != string(cp.Hash) {
		fail("checkpoint is not the latest per-size checkpoint")
	}

	h := rfc6962.DefaultHasher
	// Every leaf of the latest tree: its entry bundle gives the entry, the tiles give the proof.
	leaves := make([][]byte, 0, cp.Size)
	for i := uint64(0); i*256 < cp.Size; i++ {
		b, err := client.GetEntryBundle(ctx, f.ReadEntryBundle, i, cp.Size)
		if err != nil {
			fail("entry bundle %d: %v", i, err)
		}
		for _, e := range b.Entries {
			leaves = append(leaves, h.HashLeaf(e))
		}
	}
	if uint64(len(leaves)) != cp.Size {
		fail("bundles hold %d entries, checkpoint says %d", len(leaves), cp.Size)
	}

	// Per size: the tiles of that size's checkpoint must prove every leaf up to it.
	for _, size := range sizes {
		pb, err := client.NewProofBuilder(ctx, size, f.ReadTile)
		if err != nil {
			fail("size %d: %v", size, err)
		}
		for i := uint64(0); i < size; i++ {
			p, err := pb.InclusionProof(ctx, i)
			if err != nil {
				fail("size %d inclusion %d: %v", size, i, err)
			}
			if err := proof.VerifyInclusion(h, i, size, leaves[i], p, roots[size]); err != nil {
				fail("size %d inclusion %d: %v", size, i, err)
			}
		}
	}
	// Consistency between every pair of per-size checkpoints.
	for i, small := range sizes {
		for _, large := range sizes[i+1:] {
			pb, err := client.NewProofBuilder(ctx, large, f.ReadTile)
			if err != nil {
				fail("%v", err)
			}
			p, err := pb.ConsistencyProof(ctx, small, large)
			if err != nil {
				fail("consistency %d to %d: %v", small, large, err)
			}
			if err := proof.VerifyConsistency(h, small, large, p, roots[small], roots[large]); err != nil {
				fail("consistency %d to %d: %v", small, large, err)
			}
		}
	}
	fmt.Printf("OK origin=%s latest=%d checkpoints=%v\n", origin, cp.Size, sizes)
}
