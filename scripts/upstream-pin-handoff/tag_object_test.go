// Copyright 2026 libsignal-go contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const generatedTagObject = "3333333333333333333333333333333333333333"
const publishedTagObject = "4444444444444444444444444444444444444444"

// Both fixtures have the same base/tag/peeled revision. The only independent
// publisher metadata difference is a re-pointed annotated tag object.
func writeTagObjectMetadata(t *testing.T, root *os.Root, object string) {
	t.Helper()
	raw := "[package.metadata.libsignal]\nupstream_tag = \"" + testTag + "\"\nupstream_tag_object = \"" + object + "\"\n"
	if err := root.WriteFile("compat/rust-harness/Cargo.toml", []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	observed, err := root.ReadFile("compat/rust-harness/Cargo.toml")
	if err != nil || string(observed) != raw {
		t.Fatal("fixture metadata readback")
	}
}

func TestHandoffAnnotatedObjectCustody(t *testing.T) {
	generator, h := fixture(t)
	writeTagObjectMetadata(t, generator, generatedTagObject)
	for _, f := range h.Files {
		if err := generator.WriteFile(f.Path, f.Data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// The generator passes the exact selected object from its updater result.
	collected, err := collect(generator, testBase, testTag, generatedTagObject, testRev)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(collected)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if string(fields["TagObject"]) != "\""+generatedTagObject+"\"" {
		t.Error("generator handoff does not bind the exact annotated object")
	}
	publisher, _ := fixture(t)
	writeTagObjectMetadata(t, publisher, publishedTagObject)
	// The publisher passes the independently reconstructed object. The base,
	// tag and peeled revision remain exactly the same.
	if err := apply(publisher, bytes.NewReader(raw), testBase, testTag, publishedTagObject, testRev); err == nil {
		t.Error("publisher accepted handoff from different annotated object with same peeled revision")
	}
	for _, name := range files {
		got, err := publisher.ReadFile(name)
		if err != nil || !bytes.Equal(got, original(name)) {
			t.Errorf("refused handoff wrote destination %s", name)
		}
	}
	got, err := publisher.ReadFile("compat/rust-harness/Cargo.toml")
	if err != nil || !strings.Contains(string(got), publishedTagObject) {
		t.Fatal("publisher metadata changed by handoff")
	}
	positive, _ := fixture(t)
	writeTagObjectMetadata(t, positive, generatedTagObject)
	if err := apply(positive, bytes.NewReader(raw), testBase, testTag, generatedTagObject, testRev); err != nil {
		t.Fatal(err)
	}
	for _, f := range collected.Files {
		got, err := positive.ReadFile(f.Path)
		if err != nil || !bytes.Equal(got, f.Data) {
			t.Fatalf("matching annotated handoff changed %s", f.Path)
		}
	}
}

func TestHandoffTagObjectEnvelopeRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, expected string
		mutate         func(string) string
	}{
		{"missing", testTagObject, func(s string) string { return strings.Replace(s, `"TagObject":"`+testTagObject+`",`, "", 1) }},
		{"null", testTagObject, func(s string) string {
			return strings.Replace(s, `"TagObject":"`+testTagObject+`"`, `"TagObject":null`, 1)
		}},
		{"malformed", testTagObject, func(s string) string { return strings.Replace(s, testTagObject, "short", 1) }},
		{"uppercase", testTagObject, func(s string) string { return strings.Replace(s, testTagObject, strings.ToUpper(testTagObject), 1) }},
		{"wrong-object", testTagObject, func(s string) string { return strings.Replace(s, testTagObject, publishedTagObject, 1) }},
		{"duplicate", testTagObject, func(s string) string {
			return strings.Replace(s, `"TagObject":`, `"TagObject":"`+publishedTagObject+`","TagObject":`, 1)
		}},
		{"case-alias", testTagObject, func(s string) string { return strings.Replace(s, `"TagObject":`, `"tagobject":`, 1) }},
		{"annotated-to-lightweight", "lightweight", func(s string) string { return s }},
		{"missing-expected-object", "", func(s string) string { return s }},
		{"object-equals-peeled", testRev, func(s string) string { return strings.Replace(s, testTagObject, testRev, 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, h := fixture(t)
			raw, err := json.Marshal(h)
			if err != nil {
				t.Fatal(err)
			}
			mutated := tc.mutate(string(raw))
			if err := apply(root, strings.NewReader(mutated), testBase, testTag, tc.expected, testRev); err == nil {
				t.Fatal("ambiguous or mismatched object admitted")
			}
			for _, name := range files {
				got, err := root.ReadFile(name)
				if err != nil || !bytes.Equal(got, original(name)) {
					t.Fatalf("invalid object handoff wrote %s", name)
				}
			}
		})
	}
}

func TestHandoffLightweightObjectRoundTrip(t *testing.T) {
	generator, h := fixture(t)
	for _, f := range h.Files {
		if err := generator.WriteFile(f.Path, f.Data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	h, err := collect(generator, testBase, testTag, "lightweight", testRev)
	if err != nil || h.TagObject != "lightweight" {
		t.Fatal("lightweight collect refused")
	}
	root, _ := fixture(t)
	if err := apply(root, encoded(t, h), testBase, testTag, testTagObject, testRev); err == nil {
		t.Fatal("lightweight object admitted as annotated")
	}
	for _, name := range files {
		got, err := root.ReadFile(name)
		if err != nil || !bytes.Equal(got, original(name)) {
			t.Fatal("mismatch wrote destination")
		}
	}
	if err := apply(root, encoded(t, h), testBase, testTag, "lightweight", testRev); err != nil {
		t.Fatal(err)
	}
	for _, f := range h.Files {
		got, err := root.ReadFile(f.Path)
		if err != nil || !bytes.Equal(got, f.Data) {
			t.Fatal("lightweight handoff data changed")
		}
	}
}

func TestHandoffTagObjectRequiredArity(t *testing.T) {
	for _, action := range []string{"collect", "apply"} {
		for _, args := range [][]string{
			{action, testBase, testTag, testRev},
			{action, testBase, testTag, testTagObject, testRev, "extra"},
		} {
			if err := run(args, strings.NewReader(""), &bytes.Buffer{}); err == nil ||
				!strings.Contains(err.Error(), "BASE TAG TAG_OBJECT REVISION") {
				t.Fatal("invalid handoff arity accepted")
			}
		}
	}
}
