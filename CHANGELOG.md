# Changelog

## v0.1.0 · Source preview

- Builds salted configuration, authorization, activity and closing records for the synthetic pilot-v1 profile.
- Signs participant commitments with a caller-supplied P-256 handle.
- Prepares replayable requests, retains receipt bytes and checks evidence through a separate reader in enrolled evaluations.
- Includes an offline quarterly release example and an exact-byte configuration test vector shared with Python.

## Compatibility

This preview targets Go 1.24 or newer. It has no earlier public release to migrate from. The draft participant profile, prepared request format and reader can change during the 0.x series. Match the SDK, profile and reader versions supplied for an evaluation. Preserve each historical version and its trust inputs for later review. Never rewrite signed records or regenerate an in-flight request as part of an upgrade.

Version tags follow `vMAJOR.MINOR.PATCH`. During 0.x, a minor update may change interfaces. A patch update is intended for compatible fixes. Review migration notes and exercise saved synthetic cases before changing versions.
