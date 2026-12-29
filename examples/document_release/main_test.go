package main

import (
	"bytes"
	"encoding/json"
	"testing"

	ax "github.com/alcazarix/alcazarix-accountability-go"
)

func TestQuarterlyRelease(t *testing.T) {
	records, err := prepare()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 6 {
		t.Fatalf("expected six signed records, got %d", len(records))
	}
	for i, entry := range records {
		if bytes.Contains(entry.statement, entry.original) {
			t.Fatalf("record %d discloses the original", i)
		}
	}
	for i, src := range []string{platformURI, observerURI} {
		for j, seq := range []string{"000001", "000002"} {
			var event struct {
				Source, Sequence, Type string
				Data                   struct {
					Grant                                string `json:"authorization_sha256"`
					Config                               string `json:"configuration_sha256"`
					Operation, Action, Resource, Outcome string
					Records                              int
				}
			}
			if err := json.Unmarshal(records[2+2*i+j].original, &event); err != nil {
				t.Fatal(err)
			}
			d := event.Data
			if event.Source != src || event.Sequence != seq || d.Grant != ax.Digest(records[1].original) || d.Config != ax.Digest([]byte("document-release-v1")) {
				t.Fatal("incorrect activity references")
			}
			if j == 0 && (event.Type != "example.activity" || d.Operation != "release-001" || d.Action != "release" || d.Resource != "reports/quarterly" || d.Outcome != "success") {
				t.Fatal("unexpected activity")
			}
			if j == 1 && (event.Type != "example.session.end" || d.Records != 2) {
				t.Fatal("missing closing count")
			}
		}
	}
}

func TestRejectMismatchedRecord(t *testing.T) {
	owner, err := participant("owner", ownerURI)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ax.Configuration("release-policy", []byte("document-release-v1"), ownerURI)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := owner.Statement(session, ax.ConfigMedia, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := check(owner, ax.ConfigMedia, append(bytes.Clone(raw), ' '), signed); err == nil {
		t.Fatal("accepted another original")
	}
	if err := check(owner, ax.GrantMedia, raw, signed); err == nil {
		t.Fatal("accepted the wrong media type")
	}
}
