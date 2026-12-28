// Copyright 2026 libsignal-go contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testBase = "1111111111111111111111111111111111111111"
const testRev = "2222222222222222222222222222222222222222"
const testTag = "v0.105.0"
const testTagObject = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

const spqrSource = "git+https://github.com/signalapp/SparsePostQuantumRatchet.git?tag=v1.6.0#06959b4708f9b7b1e94d0f8cc835f3958c077e94"

func lockFixture(rev string) []byte {
	return []byte(`version = 4

[[package]]
name = "rust-harness"
version = "0.1.0"
dependencies = [
 "libsignal-protocol",
]

[[package]]
name = "libsignal-protocol"
version = "0.1.0"
source = "` + signalOrigin + "?rev=" + rev + "#" + rev + `"

[[package]]
name = "spqr"
version = "1.6.0"
source = "` + spqrSource + `"

[[package]]
name = "serde"
version = "1.0.0"
source = "` + cratesIO + `"
checksum = "` + strings.Repeat("a", 64) + `"
`)
}

func original(name string) []byte {
	if name == files[0] {
		return lockFixture(testBase)
	}
	return []byte("original")
}

func fixture(t *testing.T) (*os.Root, handoff) {
	t.Helper()
	p := t.TempDir()
	root, err := os.OpenRoot(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	h := handoff{Base: testBase, Tag: testTag, TagObject: testTagObject, Revision: testRev}
	for i, name := range files {
		if err := root.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(name, original(name), 0600); err != nil {
			t.Fatal(err)
		}
		data := []byte(`[{"valid":true}]`)
		if i == 0 {
			data = lockFixture(testRev)
		}
		h.Files = append(h.Files, file{Path: name, Data: data})
	}
	return root, h
}

func encoded(t *testing.T, h handoff) *bytes.Reader {
	t.Helper()
	data, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(data)
}

func TestHandoffValidRoundTrip(t *testing.T) {
	root, h := fixture(t)
	if err := apply(root, encoded(t, h), testBase, testTag, testTagObject, testRev); err != nil {
		t.Fatal(err)
	}
	out, err := collect(root, testBase, testTag, testTagObject, testRev)
	if err != nil {
		t.Fatal(err)
	}
	if out.TagObject != testTagObject {
		t.Fatal("tag object changed")
	}
	for i, f := range out.Files {
		if f.Path != h.Files[i].Path || !bytes.Equal(f.Data, h.Files[i].Data) {
			t.Fatalf("file %d changed", i)
		}
	}
}

func TestHandoffRejectsWithoutWriting(t *testing.T) {
	cases := map[string]func(*handoff){
		"wrong base":     func(h *handoff) { h.Base = testRev },
		"wrong tag":      func(h *handoff) { h.Tag = "v0.106.0" },
		"wrong rev":      func(h *handoff) { h.Revision = testBase },
		"workflow path":  func(h *handoff) { h.Files[9].Path = ".github/workflows/upstream-pin.yml" },
		"traversal":      func(h *handoff) { h.Files[9].Path = "../../outside" },
		"duplicate file": func(h *handoff) { h.Files[9] = h.Files[8] },
		"extra file":     func(h *handoff) { h.Files = append(h.Files, file{Path: "go.mod", Data: []byte("bad")}) },
		"missing file":   func(h *handoff) { h.Files = h.Files[:9] },
		"large file":     func(h *handoff) { h.Files[9].Data = make([]byte, maxFile+1) },
		"bad JSON":       func(h *handoff) { h.Files[9].Data = []byte("not JSON") },
		"wrong lock": func(h *handoff) {
			h.Files[0].Data = bytes.ReplaceAll(h.Files[0].Data, []byte(testRev), []byte(testBase))
		},
		"new git origin": func(h *handoff) {
			h.Files[0].Data = append(h.Files[0].Data, []byte("\n[[package]]\nname = \"extra\"\nversion = \"1.0.0\"\nsource = \"git+https://github.com/elsewhere/project#1234567\"\n")...)
		},
		"alternate registry": func(h *handoff) {
			h.Files[0].Data = bytes.ReplaceAll(h.Files[0].Data, []byte(cratesIO), []byte("registry+https://example.invalid/index"))
		},
		"mismatched SPQR": func(h *handoff) {
			h.Files[0].Data = bytes.ReplaceAll(h.Files[0].Data, []byte(spqrSource), []byte(strings.Replace(spqrSource, "06959b4708f9b7b1e94d0f8cc835f3958c077e94", testRev, 1)))
		},
		"quoted source key": func(h *handoff) {
			h.Files[0].Data = bytes.ReplaceAll(h.Files[0].Data, []byte("source ="), []byte("\"source\" ="))
		},
		"mixed lock": func(h *handoff) {
			h.Files[0].Data = append(h.Files[0].Data, bytes.ReplaceAll(h.Files[0].Data, []byte(testRev), []byte(testBase))...)
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			root, h := fixture(t)
			change(&h)
			if err := apply(root, encoded(t, h), testBase, testTag, testTagObject, testRev); err == nil {
				t.Fatal("invalid handoff accepted")
			}
			for _, name := range files {
				data, err := root.ReadFile(name)
				if err != nil || !bytes.Equal(data, original(name)) {
					t.Fatal("partially wrote invalid handoff")
				}
			}
		})
	}
}

func TestHandoffRejectsNonRegularAndExecutableFiles(t *testing.T) {
	for _, kind := range []string{"symlink", "directory", "executable"} {
		t.Run(kind, func(t *testing.T) {
			root, h := fixture(t)
			victim := files[len(files)-1]
			if err := root.Remove(victim); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "symlink":
				if err := root.Symlink(filepath.Base(files[len(files)-2]), victim); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := root.Mkdir(victim, 0700); err != nil {
					t.Fatal(err)
				}
			case "executable":
				if err := root.WriteFile(victim, []byte("original"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := collect(root, testBase, testTag, testTagObject, testRev); err == nil {
				t.Fatal("invalid source accepted")
			}
			if err := apply(root, encoded(t, h), testBase, testTag, testTagObject, testRev); err == nil {
				t.Fatal("invalid target accepted")
			}
			data, err := root.ReadFile(files[0])
			if err != nil || !bytes.Equal(data, original(files[0])) {
				t.Fatal("partially wrote invalid handoff")
			}
		})
	}
}

func TestHandoffRejectsMalformedEnvelope(t *testing.T) {
	root, h := fixture(t)
	data, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"null", string(data) + " {}", strings.Replace(string(data), `"Base":`, `"Unknown":`, 1)} {
		if err := apply(root, strings.NewReader(bad), testBase, testTag, testTagObject, testRev); err == nil {
			t.Fatal("invalid envelope accepted")
		}
	}
}

func TestCommittedCargoLockFormat(t *testing.T) {
	data, err := os.ReadFile("../../compat/rust-harness/Cargo.lock")
	if err != nil {
		t.Fatal(err)
	}
	sources, err := lockSources(data)
	if err != nil {
		t.Fatal(err)
	}
	if !sources[cratesIO] {
		t.Fatalf("missing crates.io source")
	}
	// Exercise actual lock format with a verified hypothetical Signal revision change.
	old := ""
	for source := range sources {
		if strings.HasPrefix(source, signalOrigin+"?rev=") {
			old, _, _ = strings.Cut(strings.TrimPrefix(source, signalOrigin+"?rev="), "#")
		}
	}
	if !shaPattern.MatchString(old) {
		t.Fatal("missing actual Signal pin")
	}
	next := bytes.ReplaceAll(data, []byte(old), []byte(testRev))
	if err := verifyLock(next, data, testRev); err != nil {
		t.Fatal(err)
	}
}
