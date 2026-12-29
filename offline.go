package accountability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ErrVerification covers invalid inputs, rejection by the local reader and
// failures to obtain a complete report. A negative finding is a valid report.
var ErrVerification = errors.New("offline verification operation rejected")

const (
	maxPackage  = 28 << 20
	maxDelivery = 29 << 20
	maxSnapshot = 16 << 20
)

// Participant contains the enrolled URI and public signing key for one role.
type Participant struct {
	Name   string `json:"name"`
	Public string `json:"public"`
	Role   string `json:"role"`
}

// Verifier keeps an immutable copy of the public inputs for one tenant.
// Construct another Verifier after obtaining a newly authenticated status tip.
type Verifier struct {
	binary, organization, pin, tip string
	trust, history                 []byte
	participants                   map[string]Participant
}

func (v *Verifier) Organization() string { return v.organization }
func (v *Verifier) TrustSHA256() string  { return v.pin }
func (v *Verifier) Tip() string          { return v.tip }
func (v *Verifier) Participant(role string) (Participant, bool) {
	p, ok := v.participants[role]
	return p, ok
}

func executable(path string) bool {
	info, err := os.Stat(path)
	return filepath.IsAbs(path) && err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0
}

// NewVerifier requires an absolute path to a trusted reader executable.
// Before the first checkpoint use [] history and the enrollment digest as tip.
func NewVerifier(binary string, trust []byte, trustSHA256 string, history []byte, tip string) (*Verifier, error) {
	if !executable(binary) || len(trust) > 131072 || Digest(trust) != trustSHA256 || len(history) > 32<<20 || !isHex(tip, 64) {
		return nil, ErrVerification
	}
	var enrollment map[string]json.RawMessage
	var profile string
	var policy struct {
		Organization string
		Session      string
		Environment  string
		Participants []Participant
	}
	if strictJSON(trust, &enrollment) != nil || json.Unmarshal(enrollment["profile"], &profile) != nil ||
		profile != "alcazarix/sandbox/key-status/v1" || json.Unmarshal(enrollment["policy"], &policy) != nil ||
		policy.Session != "*" || !isHex(policy.Organization, 32) || policy.Environment != "sandbox" || len(policy.Participants) != 3 {
		return nil, ErrVerification
	}
	roster := make(map[string]Participant, 3)
	for _, p := range policy.Participants {
		if (p.Role != "owner" && p.Role != "platform" && p.Role != "observer") || !strings.HasPrefix(p.Name, "spiffe://") || p.Public == "" {
			return nil, ErrVerification
		}
		for _, other := range roster {
			if other.Role == p.Role || other.Name == p.Name || other.Public == p.Public {
				return nil, ErrVerification
			}
		}
		roster[p.Role] = p
	}
	// Check tenant and digest bindings before use. The Rust reader authenticates
	// the full signed chain and historical status on every evaluation.
	var chain []map[string]json.RawMessage
	if strictJSON(history, &chain) != nil || chain == nil || len(chain) > 1024 {
		return nil, ErrVerification
	}
	prior := trustSHA256
	for i, e := range chain {
		var body string
		var change struct {
			Profile, Organization, Trust, Previous string
			Sequence                               int
		}
		if json.Unmarshal(e["body"], &body) != nil || json.Unmarshal([]byte(body), &change) != nil ||
			change.Profile != profile || change.Organization != policy.Organization || change.Trust != trustSHA256 ||
			change.Sequence != i+1 || change.Previous != prior {
			return nil, ErrVerification
		}
		prior = Digest([]byte(body))
	}
	if prior != tip {
		return nil, ErrVerification
	}
	return &Verifier{binary: binary, organization: policy.Organization, pin: trustSHA256, tip: tip,
		trust: bytes.Clone(trust), history: bytes.Clone(history), participants: roster}, nil
}

type boundedOutput struct {
	data   bytes.Buffer
	limit  int
	cancel context.CancelFunc
}

func (out *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > out.limit-out.data.Len() {
		out.cancel()
		return 0, ErrVerification
	}
	return out.data.Write(p)
}

// Run with a private scratch directory, no inherited credentials and bounded
// output. Originals and plaintext pass only through pipes.
func offlineRun(parent context.Context, binary string, args []string, files map[string][]byte, input []byte, limit int) ([]byte, int, error) {
	if err := parent.Err(); err != nil {
		return nil, -1, err
	}
	dir, err := os.MkdirTemp("", "alcazarix-reader-")
	if err != nil {
		return nil, -1, ErrVerification
	}
	defer os.RemoveAll(dir)
	for name, raw := range files {
		if len(raw) == 0 || os.WriteFile(filepath.Join(dir, name), raw, 0600) != nil {
			return nil, -1, ErrVerification
		}
	}
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	out := boundedOutput{limit: limit, cancel: cancel}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = dir
	cmd.Env = []string{"TMPDIR=" + dir, "OPENSSL_CONF=" + os.DevNull}
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stdout = &out
	err = cmd.Run()
	if parent.Err() != nil {
		return nil, -1, parent.Err()
	}
	var exit *exec.ExitError
	if ctx.Err() != nil || (err != nil && !errors.As(err, &exit)) || out.data.Len() == 0 {
		return nil, -1, ErrVerification
	}
	return out.data.Bytes(), cmd.ProcessState.ExitCode(), nil
}

// Prior is an earlier export with its independently retained SHA-256 digest.
type Prior struct {
	Data   []byte
	SHA256 string
}

// Report preserves the complete JSON findings including non-passing outcomes.
// A historical pass alone cannot establish that a snapshot is current.
type Report struct {
	Verdict, Comparison, CurrentPermission, ManifestSHA256, SnapshotStatus string
	Raw                                                                    json.RawMessage
}

type finding struct {
	Verdict  string
	Observed *uint64
	Incident json.RawMessage
	Proof    struct {
		Statement string
		Manifest  *bool
	}
}

type evidenceReport struct {
	Organization, Session, Tip, Verdict, Comparison string
	Fresh                                           bool
	SnapshotStatus                                  string `json:"snapshot_status"`
	ManifestSHA256                                  string `json:"manifest_sha256"`
	PriorSHA256                                     string `json:"prior_sha256"`
	Findings                                        []finding
}

func verdictExit(verdict string) int {
	switch verdict {
	case "pass":
		return 0
	case "fail":
		return 1
	case "undecidable":
		return 3
	case "partial":
		return 4
	}
	return -1
}

func (v *Verifier) report(sid string, raw []byte, code int, verdict string, e *evidenceReport) (Report, error) {
	if code < 0 || code != verdictExit(verdict) || e.Organization != v.organization || e.Session != sid || e.Tip != v.tip ||
		verdictExit(e.Verdict) < 0 || e.Verdict == "partial" || len(e.Findings) < 1 || len(e.Findings) > 201 ||
		(verdict == "pass" && (!e.Fresh || e.Verdict != "pass")) {
		return Report{}, ErrVerification
	}
	for _, f := range e.Findings {
		if verdictExit(f.Verdict) < 0 || f.Verdict == "partial" || (verdict == "pass" && (f.Verdict != "pass" || f.Observed == nil)) {
			return Report{}, ErrVerification
		}
	}
	return Report{Verdict: verdict, Comparison: e.Comparison, ManifestSHA256: e.ManifestSHA256, SnapshotStatus: e.SnapshotStatus, Raw: raw}, nil
}

func (v *Verifier) run(ctx context.Context, mode, sid string, evidence []byte, extra []string, files map[string][]byte, data []byte) ([]byte, int, error) {
	if !isHex(sid, 32) || len(evidence) > maxSnapshot || len(data) > maxPackage {
		return nil, -1, ErrVerification
	}
	files["trust.json"] = v.trust
	files["history.json"] = v.history
	files["evidence.cbor"] = evidence
	args := []string{mode, "trust.json", v.pin, "history.json", v.tip, sid, "evidence.cbor"}
	limit := 1 << 20
	if mode == "release" {
		limit = maxDelivery
	}
	return offlineRun(ctx, v.binary, append(args, extra...), files, data, limit)
}

// Inspect evaluates a Transparent Statement or export. A prior export and pin
// additionally enforce continuity through the latest signed snapshot.
func (v *Verifier) Inspect(ctx context.Context, sid string, evidence []byte, prior *Prior) (Report, error) {
	files := make(map[string][]byte)
	var extra []string
	if prior != nil {
		if len(prior.Data) > maxSnapshot || Digest(prior.Data) != prior.SHA256 {
			return Report{}, ErrVerification
		}
		files["prior.cbor"] = prior.Data
		extra = []string{"prior.cbor", prior.SHA256}
	}
	raw, code, err := v.run(ctx, "inspect", sid, evidence, extra, files, nil)
	if err != nil {
		return Report{}, err
	}
	var result evidenceReport
	if json.Unmarshal(raw, &result) != nil {
		return Report{}, ErrVerification
	}
	if prior != nil {
		if prior.SHA256 != result.PriorSHA256 {
			return Report{}, ErrVerification
		}
		switch result.Comparison {
		case "advanced", "same":
			if result.Verdict == "pass" && result.SnapshotStatus != "current" {
				return Report{}, ErrVerification
			}
		case "stale", "conflict":
			if result.Verdict != "fail" {
				return Report{}, ErrVerification
			}
		default:
			return Report{}, ErrVerification
		}
	}
	return v.report(sid, raw, code, result.Verdict, &result)
}

// Receipt binds a 201 response to the exact submitted envelope. An unobserved
// registration remains undecidable until covered by a signed status decision.
func (v *Verifier) Receipt(ctx context.Context, sid string, wire, bare []byte) (Report, error) {
	if len(wire) > 65536 || len(bare) == 0 || len(bare) > 65536 {
		return Report{}, ErrVerification
	}
	report, err := v.Inspect(ctx, sid, wire, nil)
	if err != nil {
		return Report{}, err
	}
	var e evidenceReport
	if json.Unmarshal(report.Raw, &e) != nil || len(e.Findings) != 1 || e.SnapshotStatus != "" || e.Verdict == "fail" {
		return Report{}, ErrVerification
	}
	f := e.Findings[0]
	if f.Verdict != e.Verdict || string(f.Incident) != "null" || f.Proof.Manifest == nil ||
		*f.Proof.Manifest || f.Proof.Statement != Digest(bare) {
		return Report{}, ErrVerification
	}
	return report, nil
}
