package accountability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

const verifierOrg = "12345678901234567890123456789012"
const verifierSession = "23456789012345678901234567890123"

func sampleVerifier(t *testing.T) *Verifier {
	t.Helper()
	trust := []byte(`{"profile":"alcazarix/sandbox/key-status/v1","policy":{"organization":"12345678901234567890123456789012","environment":"sandbox","session":"*","participants":[{"name":"spiffe://example.test/a","role":"owner","public":"a"},{"name":"spiffe://example.test/b","role":"platform","public":"b"},{"name":"spiffe://example.test/c","role":"observer","public":"c"}]}}`)
	pin := Digest(trust)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	history := []byte("[]")
	v, err := NewVerifier(exe, trust, pin, history, pin)
	if err != nil {
		t.Fatal(err)
	}
	trust[0] = '!'
	history[0] = '!'
	if v.Organization() != verifierOrg || v.TrustSHA256() != pin || v.Tip() != pin ||
		Digest(v.trust) != pin || string(v.history) != "[]" {
		t.Fatal("trust snapshot drifted")
	}
	return v
}

func TestReaderPins(t *testing.T) {
	v := sampleVerifier(t)
	participant, ok := v.Participant("platform")
	if !ok || participant.Name != "spiffe://example.test/b" {
		t.Fatal("missing participant")
	}
	foreign := `{"profile":"alcazarix/sandbox/key-status/v1","organization":"` + verifierSession + `","trust":"` + v.pin + `","previous":"` + v.pin + `","sequence":1}`
	history, err := json.Marshal([]map[string]string{{"body": foreign}})
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []struct {
		binary, pin, tip string
		history          []byte
	}{
		{"reader", v.pin, v.pin, v.history},
		{v.binary, strings.Repeat("a", 64), v.pin, v.history},
		{v.binary, v.pin, strings.Repeat("a", 64), v.history},
		{v.binary, v.pin, Digest([]byte(foreign)), history},
		{v.binary, v.pin, v.pin, []byte("null")},
	} {
		if _, err := NewVerifier(in.binary, v.trust, in.pin, in.history, in.tip); !errors.Is(err, ErrVerification) {
			t.Fatal("accepted invalid pins")
		}
	}
	_, err = v.Inspect(context.Background(), verifierSession, []byte("snapshot"), &Prior{[]byte("prior"), v.pin})
	if !errors.Is(err, ErrVerification) {
		t.Fatal("accepted unrelated snapshot pin")
	}
}

func TestReaderReport(t *testing.T) {
	v := sampleVerifier(t)
	e := evidenceReport{Organization: v.Organization(), Session: verifierSession, Tip: v.Tip(),
		Verdict: "undecidable", Findings: []finding{{Verdict: "undecidable"}}}
	if _, err := v.report(verifierSession, nil, 3, e.Verdict, &e); err != nil {
		t.Fatal(err)
	}
	if _, err := v.report(verifierSession, nil, 0, e.Verdict, &e); err == nil {
		t.Fatal("accepted wrong exit status")
	}
	if _, err := v.report(verifierOrg, nil, 3, e.Verdict, &e); err == nil {
		t.Fatal("accepted other session")
	}
	e.Verdict = "pass"
	e.Findings[0].Verdict = "pass"
	e.Fresh = true
	if _, err := v.report(verifierSession, nil, 0, e.Verdict, &e); err == nil {
		t.Fatal("passed unobserved receipt")
	}
	e.Findings[0].Observed = new(uint64)
	if _, err := v.report(verifierSession, nil, 0, e.Verdict, &e); err != nil {
		t.Fatal(err)
	}
}

func TestLocalSelection(t *testing.T) {
	id := strings.Repeat("f", 64)
	raw, err := Selection(map[string][]byte{id: []byte("foo")}, nil)
	if err != nil || string(raw) != `{"records":[{"statement":"`+id+`","data":"666f6f"}],"withholding":[]}` {
		t.Fatal("wrong local selection")
	}
	for _, records := range []map[string][]byte{nil, {id: nil}, {"other": []byte("data")}, {id: make([]byte, 65537)}} {
		if _, err := Selection(records, nil); err == nil {
			t.Fatal("accepted invalid selection")
		}
	}
	if deliveryEnvelope(raw) {
		t.Fatal("raw original accepted as an authenticated delivery")
	}
}

func TestReaderProcess(t *testing.T) {
	if os.Args[len(os.Args)-1] == "reader-child" {
		info, err := os.Stat("trust.json")
		if err != nil || info.Mode().Perm()&0077 != 0 || os.Getenv("ALCAZARIX_TEST_SECRET") != "" {
			os.Exit(1)
		}
		if _, err := io.Copy(os.Stdout, os.Stdin); err != nil {
			os.Exit(1)
		}
		os.Exit(3)
	}
	t.Setenv("ALCAZARIX_TEST_SECRET", "must not reach the reader")
	v := sampleVerifier(t)
	args := []string{"-test.run=^TestReaderProcess$", "reader-child"}
	data := bytes.Repeat([]byte("x"), 131072)
	run := func(ctx context.Context, limit int) ([]byte, int, error) {
		return offlineRun(ctx, v.binary, args, map[string][]byte{"trust.json": v.trust}, data, limit)
	}
	raw, status, err := run(context.Background(), len(data))
	if err != nil || status != 3 || !bytes.Equal(raw, data) {
		t.Fatalf("reader relay failed with %d, %v", status, err)
	}
	if raw, _, err = run(context.Background(), 64); err == nil || raw != nil {
		t.Fatal("accepted oversized output")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err = run(ctx, len(data)); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored canceled caller")
	}
}
