package accountability

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"reflect"
	"time"

	"github.com/fxamacker/cbor/v2"
)

const (
	approvalMedia     = "application/vnd.example.disclosure-authorization+json"
	withholdingMedia  = "application/vnd.example.disclosure+json"
	revocationMedia   = "application/vnd.example.revocation+json"
	decisionPurpose   = "incident-review"
	pilotProfile      = "pilot-v1"
	participantOrigin = "https://custody.sandbox.example"
)

var (
	errAuthor                           = errors.New("invalid participant, scope or signature")
	errDecision                         = errors.New("invalid disclosure decision")
	participantCBOR, participantModeErr = cbor.CoreDetEncOptions().EncMode()
)

// Digest returns lowercase SHA-256 hex of the exact supplied bytes.
func Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Author binds one enrolled participant to a caller-controlled signing handle.
// A signer must accept SHA-256 digests and return ASN.1 DER ECDSA signatures.
type Author struct {
	org, identity, role string
	signer              crypto.Signer
	key                 *ecdsa.PublicKey
	kid                 [32]byte
	pem                 []byte
}

// NewAuthor binds an external P-256 signing handle to a tenant and enrolled workload.
func NewAuthor(org, identity, role string, signer crypto.Signer) (*Author, error) {
	if !isHex(org, 32) || !validActor(identity) || (role != "owner" && role != "platform" && role != "observer") ||
		signer == nil || (reflect.ValueOf(signer).Kind() == reflect.Pointer && reflect.ValueOf(signer).IsNil()) || participantModeErr != nil {
		return nil, errAuthor
	}
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || pub == nil || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil || !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, errAuthor
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, errAuthor
	}
	// Pin a copy so a mutable signer cannot replace its public key on retry.
	key := &ecdsa.PublicKey{Curve: pub.Curve, X: new(big.Int).Set(pub.X), Y: new(big.Int).Set(pub.Y)}
	kid, err := participantKeyID(key)
	if err != nil {
		return nil, err
	}
	return &Author{org, identity, role, signer, key, kid, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}, nil
}

func participantKeyID(key *ecdsa.PublicKey) ([32]byte, error) {
	encoded, err := participantCBOR.Marshal(map[int]any{1: 2, -1: 1, -2: key.X.FillBytes(make([]byte, 32)), -3: key.Y.FillBytes(make([]byte, 32))})
	return sha256.Sum256(encoded), err
}

func (a *Author) Organization() string { return a.org }
func (a *Author) Identity() string     { return a.identity }
func (a *Author) Role() string         { return a.role }
func (a *Author) PublicPEM() []byte    { return bytes.Clone(a.pem) }

func authorHeader(org, sid, name, media string, kid []byte) ([]byte, error) {
	subject := participantOrigin + "/v1/organizations/" + org + "/sessions/" + sid
	return participantCBOR.Marshal(map[int]any{1: -7, 4: kid, 15: map[int]string{1: name, 2: subject}, 258: -16, 259: media})
}
func authorDigest(head, payload []byte) ([32]byte, error) {
	message, err := participantCBOR.Marshal([]any{"Signature1", head, []byte{}, payload})
	return sha256.Sum256(message), err
}
func authorEnvelope(head, payload, sig []byte) ([]byte, error) {
	return participantCBOR.Marshal(cbor.Tag{Number: 18, Content: []any{head, map[int]int{}, payload, sig}})
}
func (a *Author) sign(sid, media string, raw []byte) ([]byte, error) {
	if !isHex(sid, 32) || a.signer == nil {
		return nil, errAuthor
	}
	head, err := authorHeader(a.org, sid, a.identity, media, a.kid[:])
	if err != nil {
		return nil, err
	}
	payload := sha256.Sum256(raw)
	hash, err := authorDigest(head, payload[:])
	if err != nil {
		return nil, err
	}
	der, err := a.signer.Sign(rand.Reader, hash[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	if !ecdsa.VerifyASN1(a.key, hash[:], der) {
		return nil, errAuthor
	}
	var rs struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &rs); err != nil || len(rest) != 0 {
		return nil, errAuthor
	}
	sig := make([]byte, 64)
	rs.R.FillBytes(sig[:32])
	rs.S.FillBytes(sig[32:])
	return authorEnvelope(head, payload[:], sig)
}

// Statement signs only the digest of a role-appropriate pilot-v1 record.
// Preserve the original record and exact envelope separately for retries.
func (a *Author) Statement(sid, media string, raw []byte) ([]byte, error) {
	return a.statement(sid, media, raw, "")
}

func (a *Author) statement(sid, media string, raw []byte, platform string) ([]byte, error) {
	if err := validateRecord(raw, media, a.identity, a.role, platform); err != nil {
		return nil, err
	}
	return a.sign(sid, media, raw)
}

type participantEnvelope struct {
	_         struct{} `cbor:",toarray"`
	Head      []byte
	Extra     map[int]int
	Payload   []byte
	Signature []byte
}
type participantHeader struct {
	KeyID  []byte         `cbor:"4,keyasint"`
	Claims map[int]string `cbor:"15,keyasint"`
	Media  string         `cbor:"259,keyasint"`
}

func readParticipant(raw []byte, org, sid string) (participantEnvelope, participantHeader, error) {
	var tag cbor.RawTag
	var e participantEnvelope
	var h participantHeader
	if participantModeErr != nil || len(raw) > 2048 || !isHex(org, 32) || !isHex(sid, 32) || cbor.Unmarshal(raw, &tag) != nil ||
		tag.Number != 18 || cbor.Unmarshal(tag.Content, &e) != nil || len(e.Payload) != 32 || len(e.Signature) != 64 ||
		cbor.Unmarshal(e.Head, &h) != nil || len(h.KeyID) != 32 || !validActor(h.Claims[1]) {
		return e, h, errAuthor
	}
	// Require the entire canonical protected map and exactly one bare envelope.
	head, err := authorHeader(org, sid, h.Claims[1], h.Media, h.KeyID)
	if err != nil || !bytes.Equal(head, e.Head) {
		return e, h, errAuthor
	}
	full, err := authorEnvelope(e.Head, e.Payload, e.Signature)
	if err != nil || !bytes.Equal(full, raw) {
		return e, h, errAuthor
	}
	return e, h, nil
}

// CheckStatement authenticates a retained bare statement without using a private key.
func (a *Author) CheckStatement(sid string, bare []byte) error {
	e, h, err := readParticipant(bare, a.org, sid)
	if err != nil || h.Claims[1] != a.identity || !bytes.Equal(a.kid[:], h.KeyID) {
		return errAuthor
	}
	if a.role == "owner" {
		if h.Media != ConfigMedia && h.Media != GrantMedia {
			return errAuthor
		}
	} else if h.Media != ActivityMedia {
		return errAuthor
	}
	return e.verify(a.key)
}

func (e participantEnvelope) verify(key *ecdsa.PublicKey) error {
	hash, err := authorDigest(e.Head, e.Payload)
	if err != nil || !ecdsa.Verify(key, hash[:], new(big.Int).SetBytes(e.Signature[:32]), new(big.Int).SetBytes(e.Signature[32:])) {
		return errAuthor
	}
	return nil
}

// Signed carries a withdrawal or a holder declaration with its exact UTF-8 body.
type Signed struct {
	Body      string `json:"body"`
	Signature string `json:"signature"`
}
type preparedPermit struct {
	Body       string            `json:"body"`
	Signatures map[string]string `json:"signatures"`
}
type scopeBinding struct {
	Profile     string `json:"profile"`
	Environment string `json:"environment"`
	Org         string `json:"organization"`
	Session     string `json:"session"`
}

func (b scopeBinding) valid() bool {
	return b.Profile == pilotProfile && b.Environment == "sandbox" && isHex(b.Org, 32) && isHex(b.Session, 32)
}

type authorizationBody struct {
	scopeBinding
	Trust         string   `json:"trust_sha256"`
	Manifest      string   `json:"manifest_sha256"`
	Export        string   `json:"export_sha256"`
	Case          string   `json:"case"`
	Purpose       string   `json:"purpose"`
	Recipient     string   `json:"recipient"`
	RecipientHash string   `json:"recipient_sha256"`
	Issued        int64    `json:"issued"`
	Expires       int64    `json:"expires"`
	Statements    []string `json:"statements"`
}
type revocationBody struct {
	scopeBinding
	Trust     string `json:"trust_sha256"`
	Kind      string `json:"kind"`
	Target    string `json:"target"`
	Effective int64  `json:"effective"`
}

func validSelection(ids []string) bool {
	if len(ids) < 1 || len(ids) > 200 {
		return false
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !isHex(id, 64) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}
func (d authorizationBody) valid() bool {
	now := time.Now().Unix()
	return d.scopeBinding.valid() && isHex(d.Trust, 64) && isHex(d.Manifest, 64) && isHex(d.Export, 64) && isHex(d.Case, 32) &&
		d.Purpose == decisionPurpose && validActor(d.Recipient) && isHex(d.RecipientHash, 64) && d.Issued >= 0 &&
		d.Issued <= now && now < d.Expires && d.Expires-d.Issued <= 3600 && validSelection(d.Statements)
}
func (d revocationBody) valid() bool {
	return d.scopeBinding.valid() && isHex(d.Trust, 64) && isHex(d.Target, 64) && d.Effective >= 0 &&
		d.Effective <= time.Now().Unix() && (d.Kind == "grant" || (d.Kind == "disclosure" && d.Effective == 0))
}

// Authorization creates a fresh 30-minute incident case. Review the exact bytes
// and compare all external pins independently before collecting approvals.
func Authorization(org, sid, pin, manifestHash, exportHash, recipient, recipientHash string, statements []string) ([]byte, error) {
	id, err := Alias()
	if err != nil {
		return nil, err
	}
	issued := time.Now().Unix()
	body := authorizationBody{scopeBinding{pilotProfile, "sandbox", org, sid}, pin, manifestHash, exportHash, id, decisionPurpose, recipient, recipientHash, issued, issued + 1800, statements}
	return recordWire(body, body.valid())
}

// Approve signs the exact case bytes received, preserving whitespace and field order.
// Use Client.Approve to enforce the enrolled trust digest and observer.
func (a *Author) Approve(sid string, body []byte) (string, error) {
	return a.approve(sid, body, nil)
}

func (a *Author) approve(sid string, body []byte, enrollment *Verifier) (string, error) {
	var d authorizationBody
	if participantJSON(body, &d) != nil || !d.valid() || d.Org != a.org || d.Session != sid ||
		(d.Recipient == a.identity) != (a.role == "observer") ||
		(enrollment != nil && (d.Trust != enrollment.pin || d.Recipient != enrollment.participants["observer"].Name)) {
		return "", errDecision
	}
	raw, err := a.sign(sid, approvalMedia, body)
	return hex.EncodeToString(raw), err
}

// Revocation targets a bare grant statement digest or an authorization body digest.
func Revocation(org, sid, pin, kind, target string, effective int64) ([]byte, error) {
	d := revocationBody{scopeBinding{pilotProfile, "sandbox", org, sid}, pin, kind, target, effective}
	return recordWire(d, d.valid())
}

// Revoke signs a withdrawal. Only the owner can revoke a business grant.
func (a *Author) Revoke(sid string, body []byte) ([]byte, error) {
	return a.revoke(sid, body, nil)
}

func (a *Author) revoke(sid string, body []byte, enrollment *Verifier) ([]byte, error) {
	var d revocationBody
	if participantJSON(body, &d) != nil || !d.valid() || d.Org != a.org || d.Session != sid ||
		(d.Kind == "grant" && a.role != "owner") || (enrollment != nil && d.Trust != enrollment.pin) {
		return nil, errDecision
	}
	raw, err := a.sign(sid, revocationMedia, body)
	if err != nil {
		return nil, err
	}
	return recordWire(Signed{string(body), hex.EncodeToString(raw)}, true)
}

// Withhold signs a declaration for the holder's own accepted statement IDs.
func (a *Author) Withhold(sid, manifestHash string, statements []string) (Signed, error) {
	d := struct {
		scopeBinding
		Manifest string   `json:"manifest_sha256"`
		Withheld []string `json:"withheld"`
	}{scopeBinding{pilotProfile, "sandbox", a.org, sid}, manifestHash, statements}
	body, err := recordWire(d, d.scopeBinding.valid() && isHex(manifestHash, 64) && validSelection(statements))
	if err != nil {
		return Signed{}, err
	}
	raw, err := a.sign(sid, withholdingMedia, body)
	if err != nil {
		return Signed{}, err
	}
	return Signed{string(body), hex.EncodeToString(raw)}, nil
}

// Enrolled decisions require the precise public key associated with the actor.
// The claimed COSE key identifier alone cannot authenticate an approval.
func (v *Verifier) verifyDecision(actor string, kid []byte, e participantEnvelope) error {
	for _, p := range v.participants {
		if p.Name != actor {
			continue
		}
		block, rest := pem.Decode([]byte(p.Public))
		if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
			return errDecision
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		key, ok := pub.(*ecdsa.PublicKey)
		if err != nil || !ok || key.Curve != elliptic.P256() {
			return errDecision
		}
		expected, err := participantKeyID(key)
		if err != nil || !bytes.Equal(kid, expected[:]) || e.verify(key) != nil {
			return errDecision
		}
		return nil
	}
	return errDecision
}

func checkDecisionSignature(text, body string, scope scopeBinding, actor, media string, enrollment *Verifier) (string, error) {
	if len(text) > 4096 || !isHex(text, len(text)) {
		return "", errDecision
	}
	raw, err := hex.DecodeString(text)
	if err != nil {
		return "", errDecision
	}
	e, h, err := readParticipant(raw, scope.Org, scope.Session)
	hash := sha256.Sum256([]byte(body))
	if err != nil || h.Media != media || h.Claims[1] != actor || !bytes.Equal(e.Payload, hash[:]) {
		return "", errDecision
	}
	if enrollment != nil && enrollment.verifyDecision(actor, h.KeyID, e) != nil {
		return "", errDecision
	}
	return string(h.KeyID), nil
}

func (r preparedPermit) check(enrollment *Verifier) (authorizationBody, error) {
	var d authorizationBody
	if participantJSON([]byte(r.Body), &d) != nil || !d.valid() || len(r.Signatures) != 3 || r.Signatures[d.Recipient] == "" {
		return d, errDecision
	}
	seen := map[string]bool{}
	for name, signature := range r.Signatures {
		kid, err := checkDecisionSignature(signature, r.Body, d.scopeBinding, name, approvalMedia, enrollment)
		if err != nil || seen[kid] {
			return d, errDecision
		}
		seen[kid] = true
	}
	return d, nil
}

// Permit assembles three signatures without normalizing the approved strings.
func Permit(body []byte, signatures map[string]string) ([]byte, error) {
	p := preparedPermit{string(body), signatures}
	if _, err := p.check(nil); err != nil {
		return nil, err
	}
	return recordWire(p, true)
}

// CheckDecision validates restored request shape and scope. The Rust service
// authenticates signatures against its independently enrolled participant keys.
func CheckDecision(org, sid, pin, op string, raw []byte, identity string) error {
	return checkDecision(org, sid, pin, op, raw, identity, nil)
}

func checkDecision(org, sid, pin, op string, raw []byte, identity string, enrollment *Verifier) error {
	switch op {
	case "disclosures":
		var p preparedPermit
		if participantJSON(raw, &p) != nil {
			return errDecision
		}
		d, err := p.check(enrollment)
		if err != nil || d.Org != org || d.Session != sid || d.Trust != pin || d.Recipient != identity {
			return errDecision
		}
	case "revocations":
		var signed Signed
		var d revocationBody
		if participantJSON(raw, &signed) != nil || participantJSON([]byte(signed.Body), &d) != nil || !d.valid() ||
			d.Org != org || d.Session != sid || d.Trust != pin ||
			(enrollment != nil && d.Kind == "grant" && identity != enrollment.participants["owner"].Name) {
			return errDecision
		}
		_, err := checkDecisionSignature(signed.Signature, signed.Body, d.scopeBinding, identity, revocationMedia, enrollment)
		return err
	default:
		return errDecision
	}
	return nil
}
