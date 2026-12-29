// Command document_release signs a synthetic quarterly report workflow offline.
// The three roles share a process for demonstration only.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"time"

	ax "github.com/alcazarix/alcazarix-accountability-go"
	"github.com/fxamacker/cbor/v2"
)

const (
	org         = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	session     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	ownerURI    = "spiffe://tenant.example/owner"
	platformURI = "spiffe://vendor.example/platform"
	observerURI = "spiffe://audit.example/observer"
)

func participant(role, uri string) (*ax.Author, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return ax.NewAuthor(org, uri, role, key)
}

// Each holder pairs its exact salted original with the bare statement.
// An enrolled application must persist these before attempting registration.
type entry struct {
	original  []byte
	statement []byte
}

// Check the signature and session before comparing the signed digest to the original.
func check(author *ax.Author, media string, record, statement []byte) error {
	if err := author.CheckStatement(session, statement); err != nil {
		return err
	}
	var tag cbor.RawTag
	var envelope struct {
		_         struct{} `cbor:",toarray"`
		Header    []byte
		Extra     map[int]int
		Payload   []byte
		Signature []byte
	}
	var header struct {
		Media string `cbor:"259,keyasint"`
	}
	if cbor.Unmarshal(statement, &tag) != nil || tag.Number != 18 ||
		cbor.Unmarshal(tag.Content, &envelope) != nil ||
		cbor.Unmarshal(envelope.Header, &header) != nil || header.Media != media {
		return errors.New("unexpected record type")
	}
	hash := sha256.Sum256(record)
	if !bytes.Equal(hash[:], envelope.Payload) {
		return errors.New("original does not match signed commitment")
	}
	return nil
}

func prepare() ([]entry, error) {
	var records []entry
	add := func(author *ax.Author, media string, record []byte) error {
		statement, err := author.Statement(session, media, record)
		if err != nil {
			return err
		}
		if err := check(author, media, record, statement); err != nil {
			return err
		}
		records = append(records, entry{record, statement})
		return nil
	}

	owner, err := participant("owner", ownerURI)
	if err != nil {
		return nil, err
	}
	content := []byte("document-release-v1")
	config, err := ax.Configuration("release-policy", content, ownerURI)
	if err != nil {
		return nil, err
	}
	if err := add(owner, ax.ConfigMedia, config); err != nil {
		return nil, err
	}

	start := time.Date(2026, time.January, 1, 12, 0, 0, 0, time.UTC)
	configHash := ax.Digest(content)
	grant, err := ax.Grant(ownerURI, platformURI, []string{"release"},
		[]string{"reports/quarterly"}, configHash, start, start.Add(time.Hour),
		"quarterly report release")
	if err != nil {
		return nil, err
	}
	if err := add(owner, ax.GrantMedia, grant); err != nil {
		return nil, err
	}

	grantHash := ax.Digest(grant)
	for _, source := range []struct{ role, uri string }{
		{"platform", platformURI},
		{"observer", observerURI},
	} {
		author, err := participant(source.role, source.uri)
		if err != nil {
			return nil, err
		}
		activity, err := ax.Activity(source.uri, 1, "release-001", "release",
			"reports/quarterly", "success", grantHash, configHash, start.Add(time.Minute))
		if err != nil {
			return nil, err
		}
		if err := add(author, ax.ActivityMedia, activity); err != nil {
			return nil, err
		}
		end, err := ax.End(source.uri, 2, grantHash, configHash, start.Add(2*time.Minute))
		if err != nil {
			return nil, err
		}
		if err := add(author, ax.ActivityMedia, end); err != nil {
			return nil, err
		}
	}
	return records, nil
}

func main() {
	records, err := prepare()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%d signed commitments checked locally\n", len(records))
	fmt.Println("No registration or receipt requested")
}
