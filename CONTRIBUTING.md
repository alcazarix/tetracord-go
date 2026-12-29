# Contributing to Alcazarix Accountability for Go

To propose a change, [contact Alcazarix](https://alcazarix.com/contact?interest=agentic-accountability) with a description and the affected SDK version. Use the [Apache License, Version 2.0](LICENSE) for SDK and example contributions. Keep sensitive issues in the [private reporting process](SECURITY.md).

For local development, use synthetic data and ephemeral participant keys. Keep changes scoped to participant behavior. Include a test for the expected result and for any relevant incomplete case. Update the example or changelog when an interface changes. Confirm permission to contribute every file, including new dependencies and example data.

From the source directory, check formatting, module integrity, tests and the offline example.

```sh
gofmt -l .
go mod verify
go test -count=1 ./...
go vet ./...
go build -trimpath ./...
go run ./examples/document_release
```

Formatting should list no files. Do not attach outboxes, credentials, enrollment material, original evidence, production endpoints or generated state.
