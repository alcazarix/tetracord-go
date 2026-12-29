package accountability

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// Config selects only the enrolled loopback port. The CA is supplied by the
// participant's operator. Certificate and PrivateKey refer to mTLS files.
type Config struct {
	Port                    int
	ServerCA                []byte
	Certificate, PrivateKey string
	Timeout                 time.Duration
}

type Client struct {
	actor    *Author
	verifier *Verifier
	base     string
	client   http.Client
	roster   opening
}
type opening struct {
	Platform string `json:"platform"`
	Observer string `json:"observer"`
}

var (
	ErrBinding  = errors.New("unexpected tenant or participant binding")
	errResponse = errors.New("invalid custody response")
)

// ServiceError status zero means a transport error. An interrupted operation
// may be committed. Only execute the original prepared bytes again.
type ServiceError struct {
	Status     int
	RetryAfter time.Duration
}

func (e *ServiceError) Error() string {
	if e.Status == 0 {
		return "custody transport interrupted"
	}
	return fmt.Sprintf("custody HTTP %d", e.Status)
}
func (e *ServiceError) Retryable() bool {
	return e.Status == 0 || e.Status == 429 || e.Status == 500 || e.Status == 503
}

func NewClient(a *Author, v *Verifier, config Config) (*Client, error) {
	if a == nil || v == nil || a.Organization() != v.Organization() || config.Port < 1 || config.Port > 65535 || config.Timeout < 0 || config.Timeout > 5*time.Minute {
		return nil, ErrBinding
	}
	p, ok := v.Participant(a.Role())
	if !ok || p.Name != a.Identity() || p.Public != string(a.PublicPEM()) {
		return nil, ErrBinding
	}
	ca, rest := pem.Decode(config.ServerCA)
	if ca == nil || ca.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrBinding
	}
	root, err := x509.ParseCertificate(ca.Bytes)
	if err != nil || !root.IsCA {
		return nil, ErrBinding
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	identity, err := tls.LoadX509KeyPair(config.Certificate, config.PrivateKey)
	if err != nil {
		return nil, errors.New("invalid workload certificate or key")
	}
	cert, err := x509.ParseCertificate(identity.Certificate[0])
	if err != nil || cert.IsCA || len(cert.URIs) != 1 || cert.URIs[0].String() != p.Name || len(cert.DNSNames)+len(cert.IPAddresses)+len(cert.EmailAddresses) != 0 {
		return nil, ErrBinding
	}
	if config.Timeout == 0 {
		config.Timeout = 45 * time.Second
	}
	// No ambient roots, HTTP proxies, redirects, shared pools or HTTP/2.
	t := &http.Transport{
		TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{identity}, RootCAs: pool,
			MinVersion: tls.VersionTLS13, ServerName: "127.0.0.1", NextProtos: []string{"http/1.1"},
		},
		MaxResponseHeaderBytes: 16384, DisableCompression: true, DisableKeepAlives: true,
	}
	platform, _ := v.Participant("platform")
	observer, _ := v.Participant("observer")
	return &Client{actor: a, verifier: v, roster: opening{platform.Name, observer.Name},
		base: fmt.Sprintf("https://127.0.0.1:%d/v1/organizations/%s/sessions/", config.Port, v.Organization()),
		client: http.Client{Timeout: config.Timeout, Transport: t,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

// Prepared is the durable, SDK-independent request. Treat these bytes as
// sensitive metadata. A new signature, even for identical input, is a new request.
type Prepared struct {
	Organization, Session, Actor, TrustSHA256, Operation, Key string
	Body                                                      []byte
}
type saved struct {
	Version      string `json:"version"`
	Organization string `json:"organization"`
	Session      string `json:"session"`
	Actor        string `json:"actor"`
	TrustSHA256  string `json:"trust_sha256"`
	Operation    string `json:"operation"`
	Key          string `json:"key"`
	Body         string `json:"body"`
}

func (p Prepared) Dump() ([]byte, error) {
	if len(p.Body) > 65536 {
		return nil, ErrBinding
	}
	return json.Marshal(saved{"pilot-v1", p.Organization, p.Session, p.Actor, p.TrustSHA256, p.Operation, p.Key, hex.EncodeToString(p.Body)})
}

func Load(raw []byte) (Prepared, error) {
	var item saved
	var fields map[string]json.RawMessage
	if len(raw) > 140000 || strictJSON(raw, &item) != nil || json.Unmarshal(raw, &fields) != nil ||
		len(fields) != 8 || item.Version != "pilot-v1" || !isHex(item.Body, len(item.Body)) || len(item.Body) > 131072 ||
		!isHex(item.Organization, 32) || !isHex(item.Session, 32) || !isHex(item.TrustSHA256, 64) || !isHex(item.Key, 32) ||
		len(fields["body"]) == 0 || fields["body"][0] != '"' {
		return Prepared{}, ErrBinding
	}
	body, err := hex.DecodeString(item.Body)
	if err != nil {
		return Prepared{}, ErrBinding
	}
	return Prepared{item.Organization, item.Session, item.Actor, item.TrustSHA256, item.Operation, item.Key, body}, nil
}

func (c *Client) check(p Prepared) error {
	if !isHex(p.Session, 32) || !isHex(p.Key, 32) || len(p.Body) > 65536 || p.Actor != c.actor.Identity() ||
		p.Organization != c.verifier.Organization() || p.TrustSHA256 != c.verifier.TrustSHA256() {
		return ErrBinding
	}
	switch p.Operation {
	case "open":
		var names opening
		if c.actor.Role() != "owner" || strictJSON(p.Body, &names) != nil || names != c.roster {
			return ErrBinding
		}
	case "close":
		if c.actor.Role() != "owner" || len(p.Body) > 0 {
			return ErrBinding
		}
	case "statements":
		return c.actor.CheckStatement(p.Session, p.Body)
	case "disclosures", "revocations":
		if p.Operation == "disclosures" && c.actor.Role() != "observer" {
			return ErrBinding
		}
		return checkDecision(p.Organization, p.Session, p.TrustSHA256, p.Operation, p.Body, p.Actor, c.verifier)
	default:
		return ErrBinding
	}
	return nil
}

func (c *Client) prepare(sid, op, key string, body []byte) (Prepared, error) {
	if key == "" {
		var err error
		key, err = Alias()
		if err != nil {
			return Prepared{}, err
		}
	}
	req := Prepared{c.actor.Organization(), sid, c.actor.Identity(), c.verifier.TrustSHA256(), op, key, bytes.Clone(body)}
	if err := c.check(req); err != nil {
		return Prepared{}, err
	}
	return req, nil
}

func (c *Client) Open(sid, key string) (Prepared, error) {
	data, err := json.Marshal(c.roster)
	if err != nil {
		return Prepared{}, err
	}
	return c.prepare(sid, "open", key, data)
}
func (c *Client) Close(sid, key string) (Prepared, error) { return c.prepare(sid, "close", key, nil) }
func (c *Client) Submit(sid, media string, record []byte, key string) (Prepared, error) {
	data, err := c.actor.statement(sid, media, record, c.roster.Platform)
	if err != nil {
		return Prepared{}, err
	}
	return c.prepare(sid, "statements", key, data)
}

// Approve signs the exact reviewed bytes after checking the tenant's enrollment
// digest and observer. Independently confirm the delivery key and case scope.
func (c *Client) Approve(sid string, body []byte) (string, error) {
	return c.actor.approve(sid, body, c.verifier)
}

func (c *Client) Disclose(sid string, permit []byte, key string) (Prepared, error) {
	return c.prepare(sid, "disclosures", key, permit)
}
func (c *Client) Revoke(sid string, body []byte, key string) (Prepared, error) {
	data, err := c.actor.revoke(sid, body, c.verifier)
	if err != nil {
		return Prepared{}, err
	}
	return c.prepare(sid, "revocations", key, data)
}

// Result separates durable HTTP acceptance from signed historical evidence.
type Result struct {
	Status     int
	Proof      []byte
	Report     Report
	RetryAfter time.Duration
}

func (r Result) Pending() bool { return r.Status == 202 }

type Snapshot struct {
	Data   []byte
	Report Report
}

func (s Snapshot) SHA256() string { return Digest(s.Data) }
func (s Snapshot) Current() bool {
	return s.Report.Verdict == "pass" && s.Report.SnapshotStatus == "current"
}

type Status struct {
	Organization string   `json:"organization"`
	Session      string   `json:"session"`
	State        string   `json:"state"`
	Pending      []string `json:"pending"`
}

type route struct {
	method, media, response string
	code                    int
}

var routes = map[string]route{
	"open":        {"PUT", "application/json", "", 201},
	"statements":  {"POST", "application/cose", "application/cose", 201},
	"close":       {"POST", "", "", 204},
	"disclosures": {"POST", "application/json", "", 201},
	"revocations": {"POST", "application/json", "", 201},
	"status":      {"GET", "", "application/json", 200},
	"bundle":      {"GET", "", "application/cbor", 200},
}

func (c *Client) request(ctx context.Context, op, sid, key string, body []byte) (Result, error) {
	spec, ok := routes[op]
	if !ok || !isHex(sid, 32) {
		return Result{}, ErrBinding
	}
	url := c.base + sid
	if op != "open" {
		url += "/" + op
	}
	req, err := http.NewRequestWithContext(ctx, spec.method, url, bytes.NewReader(body))
	if err != nil {
		return Result{}, ErrBinding
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	if spec.media != "" {
		req.Header.Set("Content-Type", spec.media)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		var certError *tls.CertificateVerificationError
		if errors.As(err, &certError) {
			return Result{}, errors.New("server identity rejected")
		}
		return Result{}, &ServiceError{}
	}
	defer resp.Body.Close()
	limit := int64(65536)
	if op == "bundle" {
		limit = 16 << 20
	}
	if resp.ContentLength < 0 || resp.ContentLength > limit || len(resp.TransferEncoding) > 0 ||
		len(resp.Header.Values("Cache-Control")) != 1 || resp.Header.Get("Cache-Control") != "no-store" ||
		len(resp.Header.Values("Content-Encoding")) > 0 || len(resp.Header.Values("Content-Type")) > 1 {
		return Result{}, errResponse
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(raw)) != resp.ContentLength {
		return Result{}, &ServiceError{}
	}
	var delay time.Duration
	if n, e := strconv.ParseUint(resp.Header.Get("Retry-After"), 10, 16); e == nil {
		delay = time.Duration(n) * time.Second
	}
	if resp.StatusCode == 202 && (op == "statements" || op == "close") && len(raw) == 0 && delay > 0 {
		return Result{Status: 202, RetryAfter: delay}, nil
	}
	if resp.StatusCode != spec.code {
		return Result{}, &ServiceError{resp.StatusCode, delay}
	}
	if resp.Header.Get("Content-Type") != spec.response || (spec.response == "") != (len(raw) == 0) {
		return Result{}, errResponse
	}
	return Result{Status: resp.StatusCode, Proof: raw}, nil
}

// Execute makes one attempt and revalidates the entire stored binding.
func (c *Client) Execute(ctx context.Context, p Prepared) (Result, error) {
	p.Body = bytes.Clone(p.Body)
	if err := c.check(p); err != nil {
		return Result{}, err
	}
	r, err := c.request(ctx, p.Operation, p.Session, p.Key, p.Body)
	if err != nil {
		return Result{}, err
	}
	if r.Status == 201 && p.Operation == "statements" {
		r.Report, err = c.verifier.Receipt(ctx, p.Session, r.Proof, p.Body)
		if err != nil {
			return Result{}, err
		}
	}
	return r, nil
}

func (c *Client) Status(ctx context.Context, sid string) (Status, error) {
	r, err := c.request(ctx, "status", sid, "", nil)
	if err != nil {
		return Status{}, err
	}
	var s Status
	if strictJSON(r.Proof, &s) != nil || s.Organization != c.verifier.Organization() || s.Session != sid || s.Pending == nil || len(s.Pending) > 200 {
		return Status{}, errResponse
	}
	switch s.State {
	case "open", "closing", "closed", "quarantined":
	default:
		return Status{}, errResponse
	}
	seen := map[string]bool{}
	for _, h := range s.Pending {
		if !isHex(h, 64) || seen[h] {
			return Status{}, errResponse
		}
		seen[h] = true
	}
	return s, nil
}

func (c *Client) Bundle(ctx context.Context, sid string, prior *Prior) (Snapshot, error) {
	r, err := c.request(ctx, "bundle", sid, "", nil)
	if err != nil {
		return Snapshot{}, err
	}
	report, err := c.verifier.Inspect(ctx, sid, r.Proof, prior)
	if err != nil {
		return Snapshot{}, err
	}
	if report.SnapshotStatus == "" || !isHex(report.ManifestSHA256, 64) {
		return Snapshot{}, errResponse
	}
	return Snapshot{r.Proof, report}, nil
}
