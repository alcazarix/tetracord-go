# Alcazarix Tetracord for Go

Independent cryptographic accountability for autonomous systems.

Prepare signed commitments for an autonomous workflow and check them locally. The participant SDK also provides a client for an enrolled evaluation and a wrapper for a separately supplied evidence reader.

**v0.2.0 source preview · pilot-v1 draft · synthetic data only.** The SDK source and examples use [Apache-2.0](LICENSE). Use the versioned source archive for this evaluation. The draft profile can change.

[Tetracord developer documentation](https://alcazarix.com/developers) · [Alcazarix Tetracord](https://alcazarix.com/agentic-accountability) · [Discuss a synthetic evaluation](https://alcazarix.com/contact?interest=agentic-accountability)

## Moving from v0.1.0

Change the module path in your application and imports to `github.com/alcazarix/tetracord-go`. The Go package name remains `accountability`. The example uses the alias `ax`. The draft `pilot-v1` wire identifiers, records and prepared requests are unchanged. Preserve original signatures, enrollment and receipts. See the [migration notes](CHANGELOG.md).

## Check a quarterly report release

Use Go 1.24 or newer. Run these commands from the directory containing `go.mod`. Go may download the two pinned third-party modules on first use. The example itself runs offline.

```sh
go test ./...
go run ./examples/document_release
```

Expected output from the example

```text
6 signed commitments checked locally
No registration or receipt requested
```

The [example](examples/document_release/main.go) creates three ephemeral P-256 keys and keeps all data in memory.

1. The owner signs an approval for the configuration content `document-release-v1`. A separate grant allows the platform to release `reports/quarterly` between 12:00 and 13:00 UTC on January 1, 2026. The upper bound is exclusive.
2. The platform and observer each record operation `release-001` at 12:01 UTC. Their records name the digest of the **exact grant bytes** and the digest of the **configuration content**. Each source ends its sequence at 12:02 with a count of two including its own end record.
3. For each original, `Author.Statement` signs a COSE hash envelope over the salted record. `Author.CheckStatement` checks the signature and session binding. The example then checks the expected media type and compares each signed payload to the original’s SHA-256 digest. The [example test](examples/document_release/main_test.go) also checks the grant linkage, sequences and counts.

The simulation controls all three roles. Local signature checks give no evidence of independent observation, registration, runtime enforcement or completeness. The static [configuration vector](testdata/configuration.json) lets Python and Go check the same exact bytes, including whitespace. Each new generated record uses a fresh salt.

## Integrate with an enrolled evaluation

The following operations require a separately supplied enrollment, a trusted evidence reader and access to an isolated loopback service. These components are outside this source package. There is no self-service sandbox. Contact Alcazarix to discuss an evaluation. Reserved example domains in signed subjects and record types identify the sandbox profile. They are never destinations for network calls.

| Step | Go entry points | Application responsibility |
| --- | --- | --- |
| Establish identity | `NewVerifier`, `NewAuthor`, `NewClient` | Authenticate the enrollment digest and latest signed history tip independently. Use a trusted absolute reader path. Supply one participant's P-256 signing handle, a separate URI-bound mTLS certificate and key, dedicated server CA and assigned port. |
| Prepare | `Open`, `Submit`, `Prepared.Dump` | In this profile the owner opens the session and submits the configuration and grant. Each source submits its activity and end records. Persist the exact prepared bytes and salted originals in protected storage before sending. |
| Register | `Execute`, `Load`, `Status` | Execute once. On pending work or a retryable error, respect `RetryAfter` and reload the exact saved bytes under the same enrollment. A lost response can follow acceptance. Stop on conflict or quarantine. Status only describes queue progress. |
| Retain proofs | `Result.Proof`, `Result.Report`, `Verifier.Receipt` | Preserve the proof, request and complete report. A receipt can remain undecidable pending a checkpoint. Obtain authenticated status, construct a fresh verifier and recheck the proof against the original request body. |
| Export and compare | `Close`, `Bundle`, `Verifier.Inspect` | The owner requests closure in this draft. Retain interim and final bytes and independent digests. Supply `Prior` to check continuity. Review snapshot currency and every finding. |
| Approve disclosure | `Client.Approve`, `Permit`, `Disclose` | Each participant reviews the same purpose, time, case, selection, export and recipient certificate digest. The observer submits the three signatures. This decision is separate from the original workflow grant. |
| Review originals | `Selection`, `Withhold`, `Verifier.Release`, `Decrypt`, `Verifier.Review` | Keep originals with their holders. Use current authenticated status before delivery. The observer needs its own delivery key and a trusted OpenSSL executable for CMS decryption. Protect plaintext and keep signed withholding distinct from an unexplained gap. |
| Withdraw | `Revocation`, `Client.Revoke` | Only the owner can withdraw a grant. Check current permission separately from historical evidence. A withdrawal cannot recall a delivered copy. |

Keep `pass`, `partial`, `undecidable` and `fail` distinct. A missing or rejected report leaves the operation unverified. A passing review alone cannot authorize a new action. Preserve originals, scope, sequence, salts, returned proofs and status history according to the agreed review and retention policy.

See the [changelog](CHANGELOG.md), [contribution guide](CONTRIBUTING.md), [security policy](SECURITY.md), [notice](NOTICE) and [third-party notices](THIRD_PARTY_NOTICES.md).
