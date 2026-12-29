package accountability

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	ConfigMedia      = "application/vnd.in-toto+json"
	GrantMedia       = "application/vnd.example.authorization-grant+json"
	ActivityMedia    = "application/cloudevents+json"
	configKind       = "https://in-toto.io/Statement/v1"
	approvalKind     = "https://example.invalid/approved-configuration/v0"
	participantLimit = 65536
)

var (
	errRecord       = errors.New("invalid participant record")
	workloadPattern = regexp.MustCompile(`^spiffe://[a-z0-9.-]+/[a-zA-Z0-9._/-]+$`)
	datePattern     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)
)

func validActor(s string) bool {
	if len(s) > 256 || !workloadPattern.MatchString(s) {
		return false
	}
	name, path, _ := strings.Cut(strings.TrimPrefix(s, "spiffe://"), "/")
	return !strings.HasPrefix(name, ".") && !strings.HasSuffix(name, ".") && !strings.Contains(name, "..") && safePrefix(path)
}
func safePrefix(s string) bool {
	if strings.ContainsAny(s, "%\\?#") {
		return false
	}
	for _, p := range strings.Split(s, "/") {
		if p == "" || p == "." || p == ".." {
			return false
		}
	}
	return true
}
func recordText(s string) bool {
	return strings.TrimSpace(s) != "" && utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}
func recordLiteral(s string) bool { return recordText(s) && !strings.Contains(s, "*") }
func validSalt(s string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(raw) == 16 && len(s) == 22
}
func freshSalt() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}
func recordDate(value string) (time.Time, error) {
	if !datePattern.MatchString(value) {
		return time.Time{}, errRecord
	}
	return time.Parse(time.RFC3339Nano, value)
}

// Exact shape also rejects case-folded field names, omitted nulls and
// positional or extra data. Verification always uses the original bytes.
func participantJSON(raw []byte, dst any) error {
	if len(raw) == 0 || len(raw) > participantLimit || !utf8.Valid(raw) || strictJSON(raw, dst) != nil {
		return errRecord
	}
	wire, err := json.Marshal(dst)
	if err != nil {
		return errRecord
	}
	normalize := func(b []byte) []byte {
		var value any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if dec.Decode(&value) != nil {
			return nil
		}
		out, _ := json.Marshal(value)
		return out
	}
	if !bytes.Equal(normalize(raw), normalize(wire)) {
		return errRecord
	}
	return nil
}

type configDigest struct {
	SHA256 string `json:"sha256"`
}
type configSubject struct {
	Name   string       `json:"name"`
	Digest configDigest `json:"digest"`
}
type recordApproval struct {
	ApprovedBy string `json:"approvedBy"`
	Salt       string `json:"salt"`
}
type configRecord struct {
	Kind          string          `json:"_type"`
	Subject       []configSubject `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     recordApproval  `json:"predicate"`
}
type grantScope struct {
	Type      string   `json:"type"`
	Actions   []string `json:"actions"`
	Locations []string `json:"locations"`
}
type grantRecord struct {
	Grantor string       `json:"grantor"`
	Grantee string       `json:"grantee"`
	Purpose string       `json:"purpose"`
	Start   string       `json:"not_before"`
	End     string       `json:"not_after"`
	Config  string       `json:"configuration_sha256"`
	Salt    string       `json:"salt"`
	Details []grantScope `json:"authorization_details"`
}
type activityData struct {
	Grant     *string `json:"authorization_sha256"`
	Config    *string `json:"configuration_sha256"`
	Salt      string  `json:"salt"`
	Operation string  `json:"operation,omitempty"`
	Action    string  `json:"action,omitempty"`
	Resource  string  `json:"resource,omitempty"`
	Outcome   string  `json:"outcome,omitempty"`
	Records   int     `json:"records,omitempty"`
}
type eventRecord struct {
	Version  string       `json:"specversion"`
	ID       string       `json:"id"`
	Source   string       `json:"source"`
	Kind     string       `json:"type"`
	Time     string       `json:"time"`
	Media    string       `json:"datacontenttype"`
	Sequence string       `json:"sequence"`
	Data     activityData `json:"data"`
}

func (r configRecord) valid(actor string) bool {
	return r.Kind == configKind && r.PredicateType == approvalKind && len(r.Subject) == 1 &&
		recordText(r.Subject[0].Name) && isHex(r.Subject[0].Digest.SHA256, 64) &&
		r.Predicate.ApprovedBy == actor && validActor(actor) && validSalt(r.Predicate.Salt)
}

func (r grantRecord) valid(actor string) bool {
	start, err1 := recordDate(r.Start)
	end, err2 := recordDate(r.End)
	if err1 != nil || err2 != nil || !start.Before(end) || !validActor(actor) || r.Grantor != actor ||
		!validActor(r.Grantee) || r.Grantee == actor || !isHex(r.Config, 64) || !recordText(r.Purpose) ||
		!validSalt(r.Salt) || len(r.Details) == 0 {
		return false
	}
	for _, scope := range r.Details {
		if scope.Type != "enterprise_workflow" || len(scope.Actions) == 0 || len(scope.Locations) == 0 {
			return false
		}
		for _, a := range scope.Actions {
			if !recordLiteral(a) {
				return false
			}
		}
		for _, loc := range scope.Locations {
			prefix, wildcard := strings.CutSuffix(loc, "/*")
			if !recordLiteral(prefix) || (wildcard && !safePrefix(prefix)) {
				return false
			}
		}
	}
	return true
}

func (e eventRecord) valid(actor, role string) bool {
	d := e.Data
	seq, err := strconv.Atoi(e.Sequence)
	if err != nil || seq < 1 || len(e.Sequence) != 6 || fmt.Sprintf("%06d", seq) != e.Sequence ||
		!validActor(actor) || e.Source != actor || e.ID != e.Sequence || e.Version != "1.0" ||
		e.Media != "application/json" || !validSalt(d.Salt) {
		return false
	}
	if _, err := recordDate(e.Time); err != nil {
		return false
	}
	if role == "platform" || d.Config != nil || d.Grant != nil {
		if d.Config == nil || d.Grant == nil || !isHex(*d.Config, 64) || !isHex(*d.Grant, 64) {
			return false
		}
	}
	switch e.Kind {
	case "example.activity":
		return d.Records == 0 && recordText(d.Operation) && recordLiteral(d.Action) && recordLiteral(d.Resource) &&
			(d.Outcome == "success" || d.Outcome == "denied")
	case "example.session.end":
		return d.Records == seq && d.Operation == "" && d.Action == "" && d.Resource == "" && d.Outcome == ""
	default:
		return false
	}
}
func validateRecord(raw []byte, media, actor, role, platform string) error {
	switch media {
	case ConfigMedia:
		var r configRecord
		if role == "owner" && participantJSON(raw, &r) == nil && r.valid(actor) {
			return nil
		}
	case GrantMedia:
		var r grantRecord
		if role == "owner" && participantJSON(raw, &r) == nil && r.valid(actor) &&
			(platform == "" || r.Grantee == platform) {
			return nil
		}
	case ActivityMedia:
		var r eventRecord
		if (role == "platform" || role == "observer") && participantJSON(raw, &r) == nil && r.valid(actor, role) {
			return nil
		}
	}
	return errRecord
}

func recordWire(v any, valid bool) ([]byte, error) {
	if !valid {
		return nil, errRecord
	}
	raw, err := json.Marshal(v)
	if err != nil || len(raw) > participantLimit {
		return nil, errRecord
	}
	return raw, nil
}

// Configuration creates a salted approval. Use Digest(content) in the grant.
func Configuration(name string, content []byte, approvedBy string) ([]byte, error) {
	salt, err := freshSalt()
	if err != nil {
		return nil, err
	}
	c := configRecord{configKind, []configSubject{{name, configDigest{Digest(content)}}}, approvalKind, recordApproval{approvedBy, salt}}
	return recordWire(c, c.valid(approvedBy))
}

// Grant builds a single scope from notBefore (inclusive) to notAfter (exclusive).
func Grant(grantor, grantee string, actions, locations []string, configHash string, notBefore, notAfter time.Time, purpose string) ([]byte, error) {
	salt, err := freshSalt()
	if err != nil {
		return nil, err
	}
	g := grantRecord{grantor, grantee, purpose, notBefore.UTC().Format(time.RFC3339Nano), notAfter.UTC().Format(time.RFC3339Nano), configHash, salt, []grantScope{{"enterprise_workflow", actions, locations}}}
	return recordWire(g, g.valid(grantor))
}

func cloudEvent(source string, seq int, kind, grantHash, configHash string, at time.Time, d activityData) ([]byte, error) {
	if at.IsZero() {
		at = time.Now()
	}
	salt, err := freshSalt()
	if err != nil {
		return nil, err
	}
	d.Salt = salt
	if grantHash != "" || configHash != "" {
		d.Grant = &grantHash
		d.Config = &configHash
	}
	n := fmt.Sprintf("%06d", seq)
	e := eventRecord{"1.0", n, source, kind, at.UTC().Format(time.RFC3339Nano), "application/json", n, d}
	return recordWire(e, e.valid(source, "observer"))
}

// Activity builds a numbered CloudEvent. Only observers can omit both references.
// A zero timestamp requests the current UTC time.
func Activity(source string, sequence int, operation, action, resource, outcome, grantHash, configHash string, at time.Time) ([]byte, error) {
	data := activityData{Operation: operation, Action: action, Resource: resource, Outcome: outcome}
	return cloudEvent(source, sequence, "example.activity", grantHash, configHash, at, data)
}

// End counts itself as the last record in the actor's session sequence.
func End(source string, sequence int, grantHash, configHash string, at time.Time) ([]byte, error) {
	return cloudEvent(source, sequence, "example.session.end", grantHash, configHash, at, activityData{Records: sequence})
}
