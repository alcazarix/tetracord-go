package accountability

import (
	"encoding/hex"
	"os"
	"testing"
)

// The Python and Go examples share this byte-exact configuration vector.
// Its salt is fixed only in the test. Generate a fresh salt for each new record.
func TestConfigurationVector(t *testing.T) {
	const expected = "56c73ae704b28fe7b9b7495eb2ffe6ecd72e5bb843f9e330727561f5f012e0da"
	record, err := os.ReadFile("testdata/configuration.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(record) != 406 || Digest(record) != expected {
		t.Fatal("fixture changed, including whitespace")
	}
	owner := participantFor(t, "owner", authorURI)
	bare, err := owner.Statement(authorSID, ConfigMedia, record)
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.CheckStatement(authorSID, bare); err != nil {
		t.Fatal(err)
	}
	envelope, _, err := readParticipant(bare, authorOrg, authorSID)
	if err != nil || hex.EncodeToString(envelope.Payload) != expected {
		t.Fatal("statement does not commit to the expected bytes")
	}
}
