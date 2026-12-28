// Copyright 2026 libsignal-go contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// The updater's unprivileged build hands off only inert, bounded files. The
// publication job independently reconstructs metadata from the trusted base.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	maxFile    = 4 << 20
	maxPayload = 16 << 20
)

var files = []string{
	"compat/rust-harness/Cargo.lock",
	"compat/vectors/curve.json",
	"compat/vectors/kem-decaps.json",
	"compat/vectors/hkdf.json",
	"compat/vectors/messages.json",
	"compat/vectors/fingerprint.json",
	"compat/vectors/sessions.json",
	"compat/vectors/groups.json",
	"compat/vectors/sealedsender.json",
	"compat/vectors/username-links.json",
}

var (
	shaPattern        = regexp.MustCompile(`^[0-9a-f]{40}$`)
	tagPattern        = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
	namePattern       = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	versionPattern    = regexp.MustCompile(`^[0-9][A-Za-z0-9.+-]*$`)
	checksumPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	dependencyPattern = regexp.MustCompile(`^ "[A-Za-z0-9_-]+( [0-9][A-Za-z0-9.+-]*)?",$`)
)

type file struct {
	Path string
	Data []byte
}

type handoff struct {
	Base      string
	Tag       string
	TagObject string
	Revision  string
	Files     []file
}

// An annotated object is distinct from its peeled commit; a lightweight
// release has no annotated object and uses only the exact explicit sentinel.
func validTagObject(object, rev string) bool {
	return object == "lightweight" || (shaPattern.MatchString(object) && object != rev)
}

func validate(h handoff, base, tag, object, rev string) error {
	if !shaPattern.MatchString(base) || !shaPattern.MatchString(rev) || !tagPattern.MatchString(tag) ||
		!validTagObject(object, rev) || h.Base != base || h.Tag != tag || h.TagObject != object || h.Revision != rev {
		return errors.New("handoff identity mismatch")
	}
	if len(h.Files) != len(files) {
		return errors.New("unexpected handoff file count")
	}
	total := 0
	for i, f := range h.Files {
		if f.Path != files[i] || len(f.Data) == 0 || len(f.Data) > maxFile {
			return fmt.Errorf("invalid handoff file at index %d", i)
		}
		total += len(f.Data)
		if strings.HasSuffix(f.Path, ".json") {
			if !json.Valid(f.Data) {
				return fmt.Errorf("invalid vector JSON at index %d", i)
			}
		} else if err := verifyLock(f.Data, nil, rev); err != nil {
			return err
		}
	}
	if total > maxPayload {
		return errors.New("handoff data limit exceeded")
	}
	return nil
}

const cratesIO = "registry+https://github.com/rust-lang/crates.io-index"
const signalOrigin = "git+https://github.com/signalapp/libsignal"

// Parse only the canonical generated Cargo.lock v4 package format. Reject
// alternate TOML spellings, escaping, unknown keys, and source-less packages
// except the known local harness. A format change needs manual review.
func lockSources(data []byte) (map[string]bool, error) {
	sources := map[string]bool{}
	invalid := errors.New("unrecognized Cargo.lock format; manual review required")
	versionSeen, packageSeen, inDependencies, localSeen := false, false, false, false
	fields := map[string]string{}
	finish := func() error {
		if !namePattern.MatchString(fields["name"]) || !versionPattern.MatchString(fields["version"]) {
			return invalid
		}
		source := fields["source"]
		switch {
		case source == "":
			if localSeen || fields["name"] != "rust-harness" || fields["checksum"] != "" {
				return invalid
			}
			localSeen = true
		case source == cratesIO:
			if !checksumPattern.MatchString(fields["checksum"]) {
				return invalid
			}
			sources[source] = true
		case strings.HasPrefix(source, "git+https://"):
			if fields["checksum"] != "" {
				return invalid
			}
			sources[source] = true
		default:
			return invalid
		}
		return nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		if inDependencies {
			if line == "]" {
				inDependencies = false
				continue
			}
			if !dependencyPattern.MatchString(line) {
				return nil, invalid
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "# ") {
			continue
		}
		if !versionSeen {
			if line != "version = 4" {
				return nil, invalid
			}
			versionSeen = true
			continue
		}
		if line == "[[package]]" {
			if packageSeen {
				if err := finish(); err != nil {
					return nil, err
				}
			}
			packageSeen = true
			fields = map[string]string{}
			continue
		}
		if !packageSeen {
			return nil, invalid
		}
		if line == "dependencies = [" {
			if _, ok := fields["dependencies"]; ok {
				return nil, invalid
			}
			fields["dependencies"] = "present"
			inDependencies = true
			continue
		}
		key, value, ok := strings.Cut(line, " = ")
		if !ok || (key != "name" && key != "version" && key != "source" && key != "checksum") {
			return nil, invalid
		}
		if _, ok := fields[key]; ok {
			return nil, invalid
		}
		if len(value) < 3 || value[0] != '"' || value[len(value)-1] != '"' {
			return nil, invalid
		}
		value = value[1 : len(value)-1]
		if strings.ContainsAny(value, `\"`) || strings.ContainsAny(value, "\r\t") {
			return nil, invalid
		}
		fields[key] = value
	}
	if !versionSeen || !packageSeen || inDependencies {
		return nil, invalid
	}
	if err := finish(); err != nil {
		return nil, err
	}
	if !localSeen {
		return nil, invalid
	}
	return sources, nil
}

func verifyLock(candidate, trusted []byte, rev string) error {
	sources, err := lockSources(candidate)
	if err != nil {
		return err
	}
	expected := signalOrigin + "?rev=" + rev + "#" + rev
	if !sources[expected] {
		return errors.New("missing verified upstream lock pin")
	}
	var prior map[string]bool
	if trusted != nil {
		prior, err = lockSources(trusted)
		if err != nil {
			return err
		}
	}
	for source := range sources {
		if strings.HasPrefix(source, signalOrigin+"?") && source != expected {
			return errors.New("incorrect upstream lock pin")
		}
		if source == expected || source == cratesIO {
			continue
		}
		if trusted != nil && !prior[source] {
			return errors.New("new Cargo source or revision requires manual review")
		}
	}
	return nil
}

func regular(root *os.Root, name string) error {
	for parent := filepath.Dir(name); parent != "."; parent = filepath.Dir(parent) {
		st, err := root.Lstat(parent)
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return errors.New("handoff parent is not a real directory")
		}
	}
	st, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0111 != 0 || st.Size() > maxFile {
		return errors.New("handoff file is not a bounded non-executable regular file")
	}
	return nil
}

func collect(root *os.Root, base, tag, object, rev string) (handoff, error) {
	h := handoff{Base: base, Tag: tag, TagObject: object, Revision: rev}
	for _, name := range files {
		if err := regular(root, name); err != nil {
			return handoff{}, err
		}
		f, err := root.Open(name)
		if err != nil {
			return handoff{}, err
		}
		data, readErr := io.ReadAll(io.LimitReader(f, maxFile+1))
		closeErr := f.Close()
		if err := errors.Join(readErr, closeErr); err != nil {
			return handoff{}, err
		}
		h.Files = append(h.Files, file{Path: name, Data: data})
	}
	return h, validate(h, base, tag, object, rev)
}

func apply(root *os.Root, input io.Reader, base, tag, object, rev string) error {
	raw, err := io.ReadAll(io.LimitReader(input, 2*maxPayload+1))
	if err != nil {
		return err
	}
	if len(raw) > 2*maxPayload {
		return errors.New("handoff envelope limit exceeded")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var h handoff
	invalid := errors.New("invalid handoff envelope")
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return invalid
	}
	// Require each exact top-level key once. encoding/json normally accepts
	// duplicate and case-folded struct keys, making release identity ambiguous.
	seen := make(map[string]bool, 5)
	for dec.More() {
		rawKey, err := dec.Token()
		key, ok := rawKey.(string)
		if err != nil || !ok || seen[key] {
			return invalid
		}
		seen[key] = true
		var dst any
		switch key {
		case "Base":
			dst = &h.Base
		case "Tag":
			dst = &h.Tag
		case "TagObject":
			dst = &h.TagObject
		case "Revision":
			dst = &h.Revision
		case "Files":
			dst = &h.Files
		default:
			return invalid
		}
		if err := dec.Decode(dst); err != nil {
			return invalid
		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') || len(seen) != 5 {
		return invalid
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("trailing handoff data")
	}
	if err := validate(h, base, tag, object, rev); err != nil {
		return err
	}
	// Validate every destination before changing anything. The publisher's checkout
	// is trusted, isolated, and there is no concurrent untrusted process.
	for _, name := range files {
		if err := regular(root, name); err != nil {
			return err
		}
	}
	trustedLock, err := root.ReadFile(files[0])
	if err != nil {
		return err
	}
	if err := verifyLock(h.Files[0].Data, trustedLock, rev); err != nil {
		return err
	}
	for _, f := range h.Files {
		if err := root.WriteFile(f.Path, f.Data, 0644); err != nil {
			return err
		}
	}
	return nil
}

func run(args []string, input io.Reader, output io.Writer) error {
	if len(args) != 5 {
		return errors.New("expected collect|apply BASE TAG TAG_OBJECT REVISION")
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	switch args[0] {
	case "collect":
		h, err := collect(root, args[1], args[2], args[3], args[4])
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(h)
	case "apply":
		return apply(root, input, args[1], args[2], args[3], args[4])
	default:
		return errors.New("unknown handoff operation")
	}
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
