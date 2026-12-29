package accountability

import (
	"context"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

// Restrict the general OpenSSL CMS decoder to the service's authenticated
// envelope. OpenSSL checks recipient binding and authenticates the GCM tag.
func deliveryEnvelope(der []byte) bool {
	if len(der) == 0 || len(der) > maxDelivery {
		return false
	}
	var info struct {
		Type     asn1.ObjectIdentifier
		Envelope struct {
			Version    int
			Recipients asn1.RawValue
			Encrypted  struct {
				Type      asn1.ObjectIdentifier
				Algorithm pkix.AlgorithmIdentifier
				Data      asn1.RawValue
			}
			MAC []byte
		} `asn1:"explicit,tag:0"`
	}
	rest, err := asn1.Unmarshal(der, &info)
	e := info.Envelope
	if err != nil || len(rest) != 0 || info.Type.String() != "1.2.840.113549.1.9.16.1.23" ||
		e.Version != 0 || e.Recipients.Class != asn1.ClassUniversal || e.Recipients.Tag != asn1.TagSet ||
		!e.Recipients.IsCompound || e.Encrypted.Type.String() != "1.2.840.113549.1.7.1" ||
		e.Encrypted.Algorithm.Algorithm.String() != "2.16.840.1.101.3.4.1.46" ||
		e.Encrypted.Data.Class != asn1.ClassContextSpecific || e.Encrypted.Data.Tag != 0 ||
		len(e.Encrypted.Data.Bytes) == 0 || len(e.MAC) != 16 {
		return false
	}
	var recipient asn1.RawValue
	rest, err = asn1.Unmarshal(e.Recipients.Bytes, &recipient)
	return err == nil && len(rest) == 0 && recipient.Class == asn1.ClassContextSpecific && recipient.Tag == 1
}

type selectedRecord struct {
	Statement string `json:"statement"`
	Data      string `json:"data"`
}

type casePackage struct {
	Records       []selectedRecord `json:"records"`
	Withholding   []Signed         `json:"withholding"`
	Authorization string           `json:"authorization_sha256,omitempty"`
	StatusTip     string           `json:"status_tip,omitempty"`
}

// Selection assembles exact holder originals keyed by bare statement SHA-256.
// Pass the result to Release locally. Never send it to the custody listener.
func Selection(records map[string][]byte, withholding []Signed) ([]byte, error) {
	if len(records) > 200 || len(withholding) > 200 || len(records)+len(withholding) == 0 {
		return nil, ErrVerification
	}
	pkg := casePackage{Records: []selectedRecord{}, Withholding: append([]Signed{}, withholding...)}
	for _, id := range slices.Sorted(maps.Keys(records)) {
		raw := records[id]
		if !isHex(id, 64) || len(raw) == 0 || len(raw) > 65536 {
			return nil, ErrVerification
		}
		pkg.Records = append(pkg.Records, selectedRecord{id, hex.EncodeToString(raw)})
	}
	raw, err := json.Marshal(pkg)
	if err != nil || len(raw) > maxPackage {
		return nil, ErrVerification
	}
	return raw, nil
}

// Release verifies the permit and selected originals against the current
// signed status before returning a DER delivery for the observer.
func (v *Verifier) Release(ctx context.Context, sid string, export, permit, recipient, selection []byte) ([]byte, error) {
	raw, code, err := v.caseCommand(ctx, "release", sid, export, permit, recipient, selection)
	if err != nil {
		return nil, err
	}
	if code != 0 || !deliveryEnvelope(raw) {
		return nil, ErrVerification
	}
	return raw, nil
}

func (v *Verifier) caseCommand(ctx context.Context, mode, sid string, export, permit, recipient, data []byte) ([]byte, int, error) {
	if len(permit) > 65536 || len(recipient) > 16384 || len(data) == 0 {
		return nil, -1, ErrVerification
	}
	files := map[string][]byte{"permit.json": permit, "recipient.pem": recipient}
	return v.run(ctx, mode, sid, export, []string{"permit.json", "recipient.pem"}, files, data)
}

// Decrypt checks the authenticated CMS result for an observer using an external
// key file. The caller must still run Review on the returned bytes.
func Decrypt(ctx context.Context, openssl string, certificate []byte, keyFile string, encrypted []byte) ([]byte, error) {
	key, err := filepath.Abs(keyFile)
	if err != nil || !executable(openssl) || len(certificate) > 16384 || !deliveryEnvelope(encrypted) {
		return nil, ErrVerification
	}
	st, err := os.Lstat(key)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, ErrVerification
	}
	args := []string{"cms", "-decrypt", "-binary", "-inform", "DER", "-recip", "recipient.pem", "-inkey", key, "-passin", "pass:"}
	raw, code, err := offlineRun(ctx, openssl, args, map[string][]byte{"recipient.pem": certificate}, encrypted, maxPackage)
	if err != nil {
		return nil, err
	}
	// Discard tentative plaintext even when OpenSSL emitted it before checking the tag.
	var pkg casePackage
	if code != 0 || strictJSON(raw, &pkg) != nil || !isHex(pkg.Authorization, 64) || !isHex(pkg.StatusTip, 64) ||
		pkg.Records == nil || pkg.Withholding == nil {
		return nil, ErrVerification
	}
	return raw, nil
}

// Review returns case findings under the supplied historical and current pins.
// An earlier approval can still be evidence after new delivery has been revoked.
func (v *Verifier) Review(ctx context.Context, sid string, export, permit, recipient, delivered []byte) (Report, error) {
	raw, code, err := v.caseCommand(ctx, "review", sid, export, permit, recipient, delivered)
	if err != nil {
		return Report{}, err
	}
	var result struct {
		Verdict       string
		Permission    string `json:"current_permission"`
		Authorization string `json:"authorization_sha256"`
		ReleaseTip    string `json:"release_status_tip"`
		Evidence      evidenceReport
	}
	var pkg casePackage
	var request struct{ Body string }
	if strictJSON(raw, new(json.RawMessage)) != nil || json.Unmarshal(raw, &result) != nil ||
		strictJSON(delivered, &pkg) != nil || json.Unmarshal(permit, &request) != nil || request.Body == "" ||
		result.Authorization != pkg.Authorization || Digest([]byte(request.Body)) != pkg.Authorization ||
		!isHex(pkg.StatusTip, 64) || result.ReleaseTip != pkg.StatusTip || result.Permission == "" {
		return Report{}, ErrVerification
	}
	report, err := v.report(sid, raw, code, result.Verdict, &result.Evidence)
	if err != nil {
		return Report{}, err
	}
	report.CurrentPermission = result.Permission
	return report, nil
}
