# AGENTS.md

Guidance for people and coding agents working on JWTCodable.

## Project

JWTCodable is a dependency-free Swift package that decodes and encodes JSON Web Tokens (JWS compact serialization) with `Codable` types. It's distributed only through Swift Package Manager.

## Scope

In scope:

- Parsing `header.payload.signature` tokens and decoding the header and payload into `Decodable` types.
- Encoding a header and payload, with a caller-supplied closure that computes the signature.
- Modeling registered header parameters (`JWTHeader`) and registered claims (`JWTRegisteredClaims`).

Out of scope. Don't add these without an explicit decision from the maintainer:

- Signature verification, signing, or any other cryptography. Callers bring their own (for example CryptoKit).
- Claims validation, such as checking `exp`, `nbf`, `iss`, or `aud`.
- Encrypted tokens (JWE), JSON serialization of JWS, JWK handling, authentication, or authorization.
- External dependencies, CocoaPods, Carthage, Xcode projects, CI/CD workflows, or release automation.

## Layout

```
Package.swift                 Swift tools 6.0, Swift 6 language mode, no dependencies
Sources/JWTCodable/           One file per public type, plus internal helpers
  Base64URL.swift             Strict unpadded base64url (internal)
  JSONObject.swift            Strict RFC 8259 validator with duplicate-name detection (internal)
Tests/JWTCodableTests/        Swift Testing suites; Fixtures.swift holds shared helpers
```

## Conventions

- Swift 6 language mode with complete strict concurrency. Don't add `@unchecked Sendable`, `nonisolated(unsafe)`, or `@preconcurrency` to silence diagnostics.
- Decoding and encoding are synchronous. Don't add actors, `async`, tasks, dispatch queues, or Combine.
- Public types are value types, `Sendable`, and have immutable stored properties, except the strategy properties on `JWTDecoder` and `JWTEncoder`.
- Give every declaration the narrowest access level: mark public API `public`, implementation details `private`, and leave helpers shared across files at the default `internal`. Keep the public API small.
- Write `public import Foundation` in files whose public API uses Foundation types, and a plain `import Foundation` elsewhere.
- Use only Foundation APIs that are available on Linux. Don't import Apple-only frameworks such as CryptoKit or Security in the library.
- No force unwraps, forced casts, `try!`, or `fatalError` in library code.
- Throw typed errors (`throws(JWTDecodingError)`, `throws(JWTEncodingError)`) from public methods. Never return `nil` or discard errors with `try?` to hide a failure, except where a fallback decode reports the error.
- Header properties use the registered JOSE names (`alg`, `kid`), and claims use the registered claim names (`exp`, `aud`).
- Follow the Swift API Design Guidelines. Document every public declaration with a DocC comment.

## Security rules

- Never log, print, or include tokens or decoded values in error descriptions. Error descriptions may include the segment, the coding path, and Swift type names.
- Reject malformed input instead of repairing it: exactly three segments, unpadded canonical base64url, UTF-8 JSON objects without duplicate member names, and correctly typed registered claims (`null` isn't treated as absent).
- Documentation must state that decoding doesn't verify signatures or validate claims, and that header values such as `alg` are untrusted.
- Tests and documentation use only synthetic tokens or the published RFC examples. Never commit real tokens, keys, or credentials.

## Testing

- Use Swift Testing (`import Testing`, `@Suite`, `@Test`, `#expect`, `#require`). Don't add XCTest.
- Every behavior change needs a test. Add a regression test that reproduces a bug before fixing it.
- Tests must be deterministic, independent, and run offline: no network access, no wall-clock dependencies, no shared mutable state. Use fixed dates such as `Date(timeIntervalSince1970: 1_700_000_000)`.
- Use parameterized tests for families of inputs, such as malformed tokens.
- Decoding failures must be asserted on all three decoding methods when the behavior is shared.
- Guard tests that use CryptoKit with `#if canImport(CryptoKit)` so the suite still builds on Linux.
- Never delete or weaken a failing test to make the suite pass.

Before submitting a change, run:

```sh
swift build
swift build -c release
swift test
```

When an Apple platform SDK is available, also build or test for the other platforms, for example:

```sh
xcodebuild test -scheme JWTCodable -destination 'platform=iOS Simulator,name=<device>'
xcodebuild build -scheme JWTCodable -destination 'generic/platform=watchOS'
```

## Documentation and versioning

- Keep README examples in sync with the public API. Compile them when the API changes.
- Record user-facing changes in `CHANGELOG.md` under `Unreleased`, following Keep a Changelog.
- Follow Semantic Versioning. Never move, delete, or recreate existing release tags.
- Don't commit, tag, push, or publish without the maintainer's approval.
