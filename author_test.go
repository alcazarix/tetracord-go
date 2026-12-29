package accountability

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

const (
	authorOrg   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	authorSID   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	authorURI   = "spiffe://tenant.example/owner"
	platformURI = "spiffe://vendor.example/platform"
	observerURI = "spiffe://tenant.example/observer"
)

var authorPin = Digest([]byte("pins"))

type externalParticipant struct {
	key   *ecdsa.PrivateKey
	calls int
}

func (s *externalParticipant) Public() crypto.PublicKey { return &s.key.PublicKey }
func (s *externalParticipant) Sign(r io.Reader, d []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.calls++
	return s.key.Sign(r, d, opts)
}
func participantFor(t *testing.T, role, name string) *Author {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAuthor(authorOrg, name, role, &externalParticipant{key: key})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestParticipantKeyProfile(t *testing.T) {
	wrong, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, handle := range []crypto.Signer{nil, (*ecdsa.PrivateKey)(nil), wrong} {
		if _, err := NewAuthor(authorOrg, authorURI, "owner", handle); err == nil {
			t.Fatal("invalid key accepted")
		}
	}
}

func TestParticipantStatement(t *testing.T) {
	owner := participantFor(t, "owner", authorURI)
	actor := owner.signer.(*externalParticipant)
	content := []byte("confidential settings")
	raw, err := Configuration("workflow", content, authorURI)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Configuration("workflow", content, authorURI)
	if err != nil || bytes.Equal(raw, second) {
		t.Fatal("salt reused")
	}
	signed, err := owner.Statement(authorSID, ConfigMedia, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.CheckStatement(authorSID, signed); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(signed, content) || bytes.Contains(signed, raw) {
		t.Fatal("unexpected plaintext")
	}
	var tag cbor.RawTag
	var e participantEnvelope
	var h participantHeader
	if cbor.Unmarshal(signed, &tag) != nil || tag.Number != 18 || cbor.Unmarshal(tag.Content, &e) != nil || cbor.Unmarshal(e.Head, &h) != nil {
		t.Fatal("invalid COSE encoding")
	}
	expected := sha256.Sum256(raw)
	if !bytes.Equal(expected[:], e.Payload) || h.Claims[1] != authorURI ||
		h.Claims[2] != "https://custody.sandbox.example/v1/organizations/"+authorOrg+"/sessions/"+authorSID ||
		h.Media != ConfigMedia || len(e.Signature) != 64 || len(e.Extra) != 0 {
		t.Fatal("incorrect envelope")
	}
	changed := bytes.Clone(signed)
	changed[len(changed)-1] ^= 1
	for _, bad := range [][]byte{changed, append(signed, 0), signed[:len(signed)-1], nil} {
		if owner.CheckStatement(authorSID, bad) == nil {
			t.Error("accepted malformed statement")
		}
	}
	if owner.CheckStatement(authorOrg, signed) == nil || actor.calls != 1 {
		t.Fatal("retry scope")
	}
	actor.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := owner.Statement(authorSID, ConfigMedia, raw); err == nil {
		t.Error("changed key accepted")
	}
}

func TestParticipantProfile(t *testing.T) {
	owner := participantFor(t, "owner", authorURI)
	platform := participantFor(t, "platform", platformURI)
	observer := participantFor(t, "observer", observerURI)
	now := time.Now()
	grant, err := Grant(authorURI, platformURI, []string{"read"}, []string{"report/*"}, authorPin,
		now.Add(-time.Minute), now.Add(time.Hour), "report review")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Statement(authorSID, GrantMedia, grant); err != nil {
		t.Fatal(err)
	}
	ev, err := Activity(platformURI, 1, "op-01", "read", "report/42", "success", Digest(grant), authorPin, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = platform.Statement(authorSID, ActivityMedia, ev); err != nil {
		t.Fatal(err)
	}
	last, err := End(observerURI, 2, "", "", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = observer.Statement(authorSID, ActivityMedia, last); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		bytes.Replace(ev, []byte(`"sequence":`), []byte(`"sequence":"000010","sequence":`), 1),
		bytes.Replace(ev, []byte(`"source":`), []byte(`"Source":`), 1),
		bytes.Replace(ev, []byte(platformURI), []byte(authorURI), 1),
		last, grant,
	} {
		if _, err := platform.Statement(authorSID, ActivityMedia, bad); err == nil {
			t.Error("incorrect role or event accepted")
		}
	}
	if _, err := Grant(authorURI, platformURI, []string{"read"}, []string{"report/../*"}, authorPin, now, now.Add(time.Hour), "review"); err == nil {
		t.Error("invalid wildcard")
	}
	if _, err := Activity(platformURI, 1, "id", "read", "report/42", "success", "", authorPin, now); err == nil {
		t.Error("missing grant")
	}
	if _, err := End(observerURI, -1, "", "", now); err == nil {
		t.Error("invalid sequence")
	}
	if platform.signer.(*externalParticipant).calls != 1 {
		t.Error("invalid input reached signer")
	}
}

func TestParticipantDecisions(t *testing.T) {
	owner := participantFor(t, "owner", authorURI)
	platform := participantFor(t, "platform", platformURI)
	observer := participantFor(t, "observer", observerURI)
	statementID := Digest([]byte("statement"))
	body, err := Authorization(authorOrg, authorSID, authorPin, authorPin, authorPin, observerURI, authorPin, []string{statementID})
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, '\n')
	signatures := map[string]string{}
	for _, a := range []*Author{owner, platform, observer} {
		sig, err := a.Approve(authorSID, body)
		if err != nil {
			t.Fatal(err)
		}
		signatures[a.Identity()] = sig
	}
	request, err := Permit(body, signatures)
	if err != nil {
		t.Fatal(err)
	}
	if err = CheckDecision(authorOrg, authorSID, authorPin, "disclosures", request, observerURI); err != nil {
		t.Fatal(err)
	}
	if CheckDecision(authorSID, authorSID, authorPin, "disclosures", request, observerURI) == nil {
		t.Fatal("foreign tenant")
	}
	for _, bad := range [][]byte{
		bytes.Replace(body, []byte("incident-review"), []byte("export"), 1),
		bytes.Replace(body, []byte("sandbox"), []byte("production"), 1),
		bytes.Replace(body, []byte(authorSID), []byte(authorOrg), 1),
		bytes.Replace(body, []byte(observerURI), []byte(platformURI), 1),
		bytes.Replace(body, []byte(statementID), []byte(strings.ToUpper(statementID)), 1),
	} {
		if _, err := observer.Approve(authorSID, bad); err == nil {
			t.Error("approved a malformed decision")
		}
	}
	if _, err := Permit(bytes.TrimSpace(body), signatures); err == nil {
		t.Fatal("changed body")
	}
	signatures[authorURI] = signatures[observerURI]
	if _, err := Permit(body, signatures); err == nil {
		t.Fatal("incorrect signer")
	}
	if _, err := Authorization(authorOrg, authorSID, authorPin, authorPin, authorPin, observerURI, authorPin, []string{statementID, statementID}); err == nil {
		t.Fatal("duplicate selection")
	}

	withdraw, err := Revocation(authorOrg, authorSID, authorPin, "grant", statementID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = platform.Revoke(authorSID, withdraw); err == nil {
		t.Fatal("unauthorized grant revocation")
	}
	signed, err := owner.Revoke(authorSID, withdraw)
	if err != nil {
		t.Fatal(err)
	}
	if err = CheckDecision(authorOrg, authorSID, authorPin, "revocations", signed, authorURI); err != nil {
		t.Fatal(err)
	}
	if CheckDecision(authorOrg, authorSID, authorPin, "revocations", signed, platformURI) == nil {
		t.Fatal("wrong revocation identity")
	}
	if _, err = Revocation(authorOrg, authorSID, authorPin, "disclosure", Digest(body), 1); err == nil {
		t.Fatal("nonzero disclosure cutoff")
	}
	h, err := platform.Withhold(authorSID, authorPin, []string{statementID})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(h)
	if CheckDecision(authorOrg, authorSID, authorPin, "revocations", raw, platformURI) == nil {
		t.Fatal("withholding used as revocation")
	}
}
