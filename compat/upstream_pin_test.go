package compat

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func upstreamPinFixture(t *testing.T, manifest string) (root, script string) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("upstream updater requires bash")
	}
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("upstream updater requires jq")
	}
	root = t.TempDir()
	scriptDir := filepath.Join(root, "scripts")
	harnessDir := filepath.Join(root, "compat", "rust-harness")
	binDir := filepath.Join(root, "bin")
	for _, dir := range []string{scriptDir, harnessDir, binDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile("../scripts/update-upstream-pin.sh")
	if err != nil {
		t.Fatal(err)
	}
	script = filepath.Join(scriptDir, "update-upstream-pin.sh")
	if err := os.WriteFile(script, raw, 0o600); err != nil { // #nosec G703 -- fixed child path inside t.TempDir, never user input.
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(harnessDir, "Cargo.toml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	// Substitute only Cargo metadata, not the updater being exercised.
	const cargo = `#!/bin/sh
printf '%s\n' '{"packages":[{"name":"rust-harness","metadata":{"libsignal":{"upstream_tag":"v0.104.0"}},"dependencies":[{"name":"libsignal-protocol","source":"git+https://github.com/signalapp/libsignal?rev=257105c55a7389ca6b1e85185e2769465e6729f1"}]}]}'
`
	if err := os.WriteFile(filepath.Join(binDir, "cargo"), []byte(cargo), 0o700); err != nil { // #nosec G306 -- owner-only executable test dependency.
		t.Fatal(err)
	}
	const gh = `#!/bin/sh
case "$2" in
*/git/ref/tags/v0.104.0) printf '%s\n' '{"sha":"1111111111111111111111111111111111111111","type":"tag"}' ;;
*/git/tags/1111111111111111111111111111111111111111) printf '%s\n' '{"sha":"257105c55a7389ca6b1e85185e2769465e6729f1","type":"commit"}' ;;
*/git/ref/tags/v0.105.0) printf '%s\n' '{"sha":"3333333333333333333333333333333333333333","type":"tag"}' ;;
*/git/tags/3333333333333333333333333333333333333333) printf '%s\n' '{"sha":"2222222222222222222222222222222222222222","type":"commit"}' ;;
*) exit 90 ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(gh), 0o700); err != nil { // #nosec G306 -- owner-only executable test dependency.
		t.Fatal(err)
	}
	return root, script
}

func runUpstreamPin(t *testing.T, root, script, tag string, extraEnv ...string) ([]byte, error) {
	t.Helper()
	binDir := filepath.Join(root, "bin")
	cmd := exec.CommandContext(t.Context(), "bash", script, tag) // #nosec G204 -- local updater and fixed test tags.
	cmd.Env = append(append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH")), extraEnv...)
	return cmd.CombinedOutput()
}

func immutablePinManifest() string {
	manifest := "[package.metadata.libsignal]\nupstream_tag = \"v0.104.0\"\nupstream_tag_object = \"1111111111111111111111111111111111111111\"\n[dependencies]\n"
	for _, name := range []string{"libsignal-protocol", "libsignal-account-keys", "usernames"} {
		manifest += name + ` = { git = "https://github.com/signalapp/libsignal", rev = "257105c55a7389ca6b1e85185e2769465e6729f1" }` + "\n"
	}
	return manifest
}

func TestUpstreamPinReadsImmutableReleaseMetadata(t *testing.T) {
	for _, manifest := range []string{immutablePinManifest(), `libsignal-protocol = { git = "https://github.com/signalapp/libsignal", tag = "v0.104.0" }`} {
		root, script := upstreamPinFixture(t, manifest)
		if !strings.Contains(manifest, "rev =") {
			if err := os.WriteFile(filepath.Join(root, "bin", "cargo"), []byte("#!/bin/sh\nexit 88\n"), 0o700); err != nil { // #nosec G306 -- owner-only executable test dependency.
				t.Fatal(err)
			}
		}
		out, err := runUpstreamPin(t, root, script, "v0.104.0")
		if err != nil || !strings.Contains(string(out), "already pinned to v0.104.0") {
			t.Fatalf("pin no-op failed: %v\n%s", err, out)
		}
		unchanged, err := os.ReadFile(filepath.Join(root, "compat", "rust-harness", "Cargo.toml")) // #nosec G304 -- fixed child of the test-owned temporary directory.
		if err != nil || string(unchanged) != manifest {
			t.Fatal("same-release updater modified its pin")
		}
	}
}

func TestUpstreamPinRefusesStaleSameTag(t *testing.T) {
	const rev = "257105c55a7389ca6b1e85185e2769465e6729f1"
	for _, tc := range []struct{ manifest, want string }{
		{strings.Replace(immutablePinManifest(), strings.Repeat("1", 40), strings.Repeat("4", 40), 1), "different object or commit"},
		{strings.ReplaceAll(immutablePinManifest(), rev, strings.Repeat("5", 40)), "different object or commit"},
		{strings.Replace(immutablePinManifest(), rev, strings.Repeat("6", 40), 1), "inconsistent revision"},
	} {
		root, script := upstreamPinFixture(t, tc.manifest)
		if out, err := runUpstreamPin(t, root, script, "v0.104.0", "UPSTREAM_METADATA_ONLY=1"); err == nil || !strings.Contains(string(out), tc.want) {
			t.Fatalf("want refusal containing %q, got %v: %s", tc.want, err, out)
		}
		raw, err := os.ReadFile(filepath.Join(root, "compat", "rust-harness", "Cargo.toml")) // #nosec G304 -- fixed fixture path.
		if err != nil || string(raw) != tc.manifest {
			t.Fatal("stale pin was rewritten")
		}
	}
}

func TestUpstreamPinMovesLegacyTagOnly(t *testing.T) {
	const manifest = "libsignal-protocol = { tag = \"v0.104.0\" }\n# historical v0.104.0\n"
	root, script := upstreamPinFixture(t, manifest)
	out, err := runUpstreamPin(t, root, script, "v0.105.0", "UPSTREAM_METADATA_ONLY=1", "UPSTREAM_REV=unused", "UPSTREAM_TAG_OBJECT=unused")
	if err != nil {
		t.Fatalf("legacy update: %v: %s", err, out)
	}
	raw, err := os.ReadFile(filepath.Join(root, "compat", "rust-harness", "Cargo.toml")) // #nosec G304 -- fixed fixture path.
	if err != nil || string(raw) != strings.Replace(manifest, "v0.104.0", "v0.105.0", 1) {
		t.Fatal("legacy update did not change just the dependency tag")
	}
}

func TestUpstreamPinMovesAllImmutableDependencies(t *testing.T) {
	const current = "257105c55a7389ca6b1e85185e2769465e6729f1"
	const next = "2222222222222222222222222222222222222222"
	manifest := immutablePinManifest()
	root, script := upstreamPinFixture(t, manifest)
	untouched := []string{
		"README.md", "compat/README.md", "compat/coverage_manifest.json", "compat/coverage_manifest_test.go",
		"proofreport/report_test.go", "accountkeys/accountkeys_test.go", "usernames/usernames_test.go",
		"compat/rust-harness/README.md", "compat/session_interop_test.go", ".github/workflows/compat.yml", ".github/workflows/compat-drift.yml",
	}
	for _, path := range untouched {
		file := filepath.Join(root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("v0.104.0"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cargoPath := filepath.Join(root, "bin", "cargo")
	cargo, err := os.ReadFile(cargoPath) // #nosec G304 -- fixed child of the test-owned temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	// Stop at the build boundary; no network, dependency resolution or Go tests.
	cargo = bytes.Replace(cargo, []byte("#!/bin/sh\n"), []byte("#!/bin/sh\nif [ \"$1\" != metadata ]; then exit 77; fi\n"), 1)
	if err := os.WriteFile(cargoPath, cargo, 0o700); err != nil { // #nosec G306 G703 -- owner-only executable at a fixed t.TempDir child, never user input.
		t.Fatal(err)
	}
	out, err := runUpstreamPin(t, root, script, "v0.105.0")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 77 {
		t.Fatalf("updater failed before mocked build boundary: %v\n%s", err, out)
	}
	updated, err := os.ReadFile(filepath.Join(root, "compat", "rust-harness", "Cargo.toml")) // #nosec G304 -- fixed child of the test-owned temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(updated), next) != 3 || strings.Contains(string(updated), current) || !strings.Contains(string(updated), `upstream_tag = "v0.105.0"`) {
		t.Fatal("updater did not move all three libsignal revisions and release metadata together")
	}
	if !strings.Contains(string(updated), `upstream_tag_object = "3333333333333333333333333333333333333333"`) {
		t.Fatal("missing annotated release object")
	}
	// Rewind the trusted manifest and replay only deterministic metadata.
	if err := os.WriteFile(filepath.Join(root, "compat", "rust-harness", "Cargo.toml"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cargoPath, []byte("#!/bin/sh\nexit 88\n"), 0700); err != nil { // #nosec G306 -- owner-only executable mock in the test-owned bin directory.
		t.Fatal(err)
	}
	out, err = runUpstreamPin(t, root, script, "v0.105.0", "UPSTREAM_METADATA_ONLY=1")
	if err != nil {
		t.Fatalf("trusted publisher unexpectedly ran Cargo or failed metadata: %v\n%s", err, out)
	}
	replayed, err := os.ReadFile(filepath.Join(root, "compat", "rust-harness", "Cargo.toml")) // #nosec G304 -- fixed child path in the test-owned temporary directory.
	if err != nil || !bytes.Equal(replayed, updated) {
		t.Fatal("trusted metadata replay differs from generation")
	}
	for _, name := range untouched {
		raw, err := os.ReadFile(filepath.Join(root, name)) // #nosec G304 -- fixed fixture paths in the test-owned directory.
		if err != nil || string(raw) != "v0.104.0" {
			t.Fatalf("updater changed %s", name)
		}
	}
}

func TestUpstreamPinRejectsNonReleaseTags(t *testing.T) {
	root, script := upstreamPinFixture(t, `libsignal-protocol = { git = "https://github.com/signalapp/libsignal", tag = "v0.104.0"}`)
	for _, tag := range []string{"v0.105.0/../../", "v0.105.0\nworkflow", "v0.105.0-beta"} {
		if _, err := runUpstreamPin(t, root, script, tag); err == nil {
			t.Fatalf("accepted invalid tag %q", tag)
		}
	}
}
