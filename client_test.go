package accountability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type testExchange func(*http.Request) (*http.Response, error)

func (send testExchange) RoundTrip(r *http.Request) (*http.Response, error) { return send(r) }

func transportClient(t *testing.T, send testExchange) *Client {
	t.Helper()
	return &Client{
		actor:    participantFor(t, "owner", authorURI),
		verifier: &Verifier{organization: authorOrg, pin: authorPin},
		roster:   opening{platformURI, observerURI},
		base:     "https://127.0.0.1/v1/organizations/" + authorOrg + "/sessions/",
		client:   http.Client{Transport: send},
	}
}

func testReply(code int, body, media string) *http.Response {
	h := http.Header{"Cache-Control": {"no-store"}}
	if media != "" {
		h.Set("Content-Type", media)
	}
	return &http.Response{StatusCode: code, Header: h, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}
}

func TestPreparedTransportBindings(t *testing.T) {
	c := transportClient(t, func(*http.Request) (*http.Response, error) {
		t.Fatal("foreign request reached the network")
		return nil, nil
	})
	req, err := c.Open(authorSID, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := req.Dump()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Load(raw)
	if err != nil || got.Key != req.Key || !bytes.Equal(req.Body, got.Body) {
		t.Fatal("request was not retained")
	}
	for _, bad := range [][]byte{
		append(bytes.Clone(raw), []byte("{}")...),
		append([]byte(`{"key":"x",`), raw[1:]...),
		bytes.Replace(raw, []byte(`"body"`), []byte(`"Body"`), 1),
		bytes.Replace(raw, []byte(req.Key), []byte("../"), 1),
	} {
		if _, err := Load(bad); err == nil {
			t.Fatal("malformed request accepted")
		}
	}
	for _, mutate := range []func(*Prepared){
		func(p *Prepared) { p.Actor = platformURI },
		func(p *Prepared) { p.Organization = authorSID },
		func(p *Prepared) { p.TrustSHA256 = Digest(nil) },
		func(p *Prepared) { p.Operation = "status" },
		func(p *Prepared) { p.Session = "../" },
		func(p *Prepared) { p.Body = []byte("{}") },
	} {
		p := got
		mutate(&p)
		if _, err := c.Execute(context.Background(), p); !errors.Is(err, ErrBinding) {
			t.Fatal("invalid binding")
		}
	}
}

func TestPendingAndBackoff(t *testing.T) {
	for _, code := range []int{409, 429, 503, 302, 202} {
		c := transportClient(t, func(r *http.Request) (*http.Response, error) {
			if r.Method != "POST" || !strings.HasSuffix(r.URL.Path, "/"+authorSID+"/close") || r.Header.Get("Idempotency-Key") != authorOrg {
				t.Fatal("wrong route or retry key")
			}
			resp := testReply(code, "", "")
			resp.Header.Set("Retry-After", "15")
			return resp, nil
		})
		req, err := c.Close(authorSID, authorOrg)
		if err != nil {
			t.Fatal(err)
		}
		result, err := c.Execute(context.Background(), req)
		if code == 202 {
			if err != nil || !result.Pending() || len(result.Proof) != 0 || result.Report.Verdict != "" || result.RetryAfter != 15*time.Second {
				t.Fatal("invalid pending result")
			}
			continue
		}
		var failure *ServiceError
		if !errors.As(err, &failure) || failure.Status != code || failure.Retryable() != (code == 429 || code == 503) || failure.RetryAfter != 15*time.Second {
			t.Fatal("unexpected retry policy")
		}
	}
}

func TestStatusScopeAndFraming(t *testing.T) {
	raw, err := json.Marshal(Status{authorOrg, authorSID, "quarantined", []string{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*http.Response){
		func(r *http.Response) { r.ContentLength = 65537 },
		func(r *http.Response) { r.Header.Set("Cache-Control", "public") },
		func(r *http.Response) { r.Header.Set("Content-Encoding", "gzip") },
		func(r *http.Response) { r.TransferEncoding = []string{"chunked"} },
		func(r *http.Response) { r.Header.Set("Content-Type", "text/plain") },
		nil,
	} {
		c := transportClient(t, func(*http.Request) (*http.Response, error) {
			r := testReply(200, string(raw), "application/json")
			if mutate != nil {
				mutate(r)
			}
			return r, nil
		})
		status, err := c.Status(context.Background(), authorSID)
		if mutate == nil {
			if err != nil || status.State != "quarantined" {
				t.Fatal("wrong status")
			}
			if _, err := c.Status(context.Background(), authorOrg); !errors.Is(err, errResponse) {
				t.Fatal("foreign status accepted")
			}
		} else if !errors.Is(err, errResponse) {
			t.Fatal("invalid framing accepted")
		}
	}
}
