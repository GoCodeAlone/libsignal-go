package accountkeys

import (
	"bytes"
	"fmt"
	"log"
	"log/slog"
	"strings"
	"testing"
)

func TestAccountEntropyPoolImplicitFormattingRedaction(t *testing.T) {
	raw := strings.Repeat("m", 64)
	pool, err := ParseAccountEntropyPool(raw)
	if err != nil {
		t.Fatal(err)
	}
	const redacted = "[REDACTED AccountEntropyPool]"
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%20.3s"} {
		for _, value := range []any{pool, &pool} {
			if got := fmt.Sprintf(format, value); got != redacted {
				t.Errorf("format %q exposed or failed to redact account entropy", format)
			}
		}
	}
	var buf bytes.Buffer
	log.New(&buf, "", 0).Print(pool)
	slog.New(slog.NewTextHandler(&buf, nil)).Info("synthetic", "entropy", pool)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("synthetic", "entropy", &pool)
	fmt.Fprintln(&buf, fmt.Errorf("synthetic: %v", pool))
	if strings.Count(buf.String(), redacted) != 4 || strings.Contains(buf.String(), raw) {
		t.Error("default logging or wrapped error failed to redact entropy")
	}
	// Explicit serialization and derivation remain compatible with existing API.
	rawBytes := pool.Bytes()
	if pool.String() != raw || string(rawBytes[:]) != raw {
		t.Fatal("explicit serialization changed")
	}
	parsed, err := ParseAccountEntropyPool(pool.String())
	if err != nil || parsed.DeriveSVRKey() != pool.DeriveSVRKey() {
		t.Fatal("explicit raw round-trip changed key derivation")
	}
}
