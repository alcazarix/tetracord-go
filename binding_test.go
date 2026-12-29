package accountability

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"testing"
	"time"
)

// Exercise the client boundaries without issuing TLS requests or exporting a key.
func decisionClients(t *testing.T) map[string]*Client {
	t.Helper()
	v := &Verifier{organization: authorOrg, pin: authorPin, participants: make(map[string]Participant)}
	clients := make(map[string]*Client)
	for role, name := range map[string]string{"owner": authorURI, "platform": platformURI, "observer": observerURI} {
		a := participantFor(t, role, name)
		v.participants[role] = Participant{Name: name, Role: role, Public: string(a.PublicPEM())}
		clients[role] = &Client{actor: a, verifier: v, roster: opening{platformURI, observerURI}}
	}
	return clients
}

func approvalProposal(t *testing.T, pin, observer string) []byte {
	t.Helper()
	raw, err := Authorization(authorOrg, authorSID, pin, authorPin, authorPin, observer, authorPin, []string{authorPin})
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n') // The reviewed bytes must survive assembly and replay.
}

func TestClientEnrollmentBeforeSigning(t *testing.T) {
	clients := decisionClients(t)
	owner := clients["owner"]
	other := Digest([]byte("other enrollment"))
	for _, grantee := range []string{observerURI, "spiffe://different.example/platform", platformURI} {
		now := time.Now()
		raw, err := Grant(authorURI, grantee, []string{"read"}, []string{"report/*"}, authorPin, now, now.Add(time.Hour), "review")
		if err != nil {
			t.Fatal(err)
		}
		_, err = owner.Submit(authorSID, GrantMedia, raw, "")
		if (err == nil) != (grantee == platformURI) {
			t.Fatalf("unexpected grant result for %s: %v", grantee, err)
		}
	}
	wrongPin := approvalProposal(t, other, observerURI)
	wrongObserver := approvalProposal(t, authorPin, "spiffe://different.example/observer")
	withdraw, err := Revocation(authorOrg, authorSID, other, "disclosure", authorPin, 0)
	if err != nil {
		t.Fatal(err)
	}
	for role, c := range clients {
		for _, body := range [][]byte{wrongPin, wrongObserver} {
			if _, err := c.Approve(authorSID, body); err == nil {
				t.Fatalf("%s signed a decision outside enrollment", role)
			}
		}
		if _, err := c.Revoke(authorSID, withdraw, ""); err == nil {
			t.Fatalf("%s revoked under wrong pin", role)
		}
		want := 0
		if role == "owner" {
			want = 1 // Only the enrolled platform grant.
		}
		if n := c.actor.signer.(*externalParticipant).calls; n != want {
			t.Fatalf("%s signer invoked %d times, want %d", role, n, want)
		}
	}
}

func corruptDecisionSignature(t *testing.T, sig string) string {
	t.Helper()
	b, err := hex.DecodeString(sig)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] ^= 1
	return hex.EncodeToString(b)
}

// A structurally valid request with an unauthorized signature must fail in
// Execute itself, before any transport access or invocation of a signer.
func rejectStoredDecision(t *testing.T, c *Client, req Prepared) {
	t.Helper()
	raw, err := req.Dump()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Load(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckDecision(req.Organization, req.Session, req.TrustSHA256, req.Operation, restored.Body, req.Actor); err != nil {
		t.Fatalf("fixture should pass structural checks: %v", err)
	}
	if _, err := c.Execute(context.Background(), restored); !errors.Is(err, errDecision) {
		t.Fatalf("expected local decision rejection, got %v", err)
	}
}

func TestClientChecksStoredApprovals(t *testing.T) {
	clients := decisionClients(t)
	body := approvalProposal(t, authorPin, observerURI)
	sigs := map[string]string{}
	for _, c := range clients {
		sig, err := c.Approve(authorSID, body)
		if err != nil {
			t.Fatal(err)
		}
		sigs[c.actor.Identity()] = sig
	}
	observer := clients["observer"]
	assemble := func(approvals map[string]string) []byte {
		t.Helper()
		raw, err := Permit(body, approvals)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	req, err := observer.Disclose(authorSID, assemble(sigs), "")
	if err != nil {
		t.Fatal(err)
	}
	var signed preparedPermit
	if json.Unmarshal(req.Body, &signed) != nil || !bytes.Equal([]byte(signed.Body), body) {
		t.Fatal("approved bytes changed")
	}
	for name, sig := range sigs {
		bad := maps.Clone(sigs)
		bad[name] = corruptDecisionSignature(t, sig)
		req.Body = assemble(bad)
		rejectStoredDecision(t, observer, req)
	}
	for _, name := range []string{platformURI, "spiffe://different.example/platform"} {
		other := participantFor(t, "platform", name)
		sig, err := other.Approve(authorSID, body)
		if err != nil {
			t.Fatal(err)
		}
		bad := maps.Clone(sigs)
		delete(bad, platformURI)
		bad[name] = sig
		req.Body = assemble(bad)
		rejectStoredDecision(t, observer, req)
	}
	for role, c := range clients {
		if c.actor.signer.(*externalParticipant).calls != 1 {
			t.Fatalf("replay exercised %s signing handle", role)
		}
	}
}

func TestClientChecksStoredRevocations(t *testing.T) {
	clients := decisionClients(t)
	raw, err := Revocation(authorOrg, authorSID, authorPin, "grant", authorPin, 0)
	if err != nil {
		t.Fatal(err)
	}
	owner, platform := clients["owner"], clients["platform"]
	req, err := owner.Revoke(authorSID, raw, "")
	if err != nil {
		t.Fatal(err)
	}
	var signed Signed
	if err := json.Unmarshal(req.Body, &signed); err != nil {
		t.Fatal(err)
	}
	signed.Signature = corruptDecisionSignature(t, signed.Signature)
	req.Body, err = json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	rejectStoredDecision(t, owner, req)

	// A valid platform signature still cannot revoke a business grant.
	approval, err := platform.actor.sign(authorSID, revocationMedia, raw)
	if err != nil {
		t.Fatal(err)
	}
	req.Actor = platformURI
	req.Body, err = json.Marshal(Signed{string(raw), hex.EncodeToString(approval)})
	if err != nil {
		t.Fatal(err)
	}
	rejectStoredDecision(t, platform, req)
}
