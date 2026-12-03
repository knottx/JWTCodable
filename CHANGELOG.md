# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/2.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0] - 2026-12-03

### Added

- Swift Package Manager support.
- Support for macOS 12, tvOS 15, watchOS 8, visionOS 1, and Linux.
- `JWTDecoder.decodeHeader(_:from:)` for decoding only the header.
- `JWT.signingInput`, the bytes a signature covers, for verifying signatures with CryptoKit or another library.
- `JWTRegisteredClaims` for the registered claims, such as `exp` and `aud`.
- Key, date, and data strategies and `userInfo` on `JWTDecoder` and `JWTEncoder`, as on `JSONDecoder` and `JSONEncoder`.
- `JWTAlgorithm` values for ES256, ES384, ES512, and EdDSA.

### Changed

- **Breaking:** Rewrote the public API for Swift 6, with `Sendable` value types and typed throws. See [Migrating from 1.x](README.md#migrating-from-1x).
- **Breaking:** `JWTDecoder()` and `JWTEncoder()` replace the `shared` instances.
- **Breaking:** `decode(_:from:)` and `decode(header:payload:from:)` replace `decodePayload(jwtToken:type:)` and `decode(jwtToken:payloadType:)`. They throw `JWTDecodingError` instead of returning `nil`.
- **Breaking:** `JWTEncoder.encode(header:payload:signature:)` replaces `encode(jwt:)`. It passes the signing input to a closure that returns the signature.
- **Breaking:** `JWT` is generic over its header and payload, its properties aren't optional, and `signature` contains the decoded bytes.
- **Breaking:** `JWTHeader.alg` is required, `JWTHeader` properties are read-only, and `JWTAlgorithm` is a struct that accepts any algorithm name.
- **Breaking:** Decoding rejects malformed tokens, such as tokens with extra segments, padding, or invalid JSON.
- **Breaking:** Requires Swift 6.0 or later and iOS 15.0 or later.

### Removed

- **Breaking:** CocoaPods support, including the separate `JWTDecoder` and `JWTEncoder` pods. Use Swift Package Manager instead.
- **Breaking:** `JWTDecoder.decodeDict(jwtToken:)`, `JWT.jwtToken`, `JWTHeader.jwk`, and the `Codable` conformance of `JWT`.
- **Breaking:** `JWTError`, replaced by `JWTDecodingError` and `JWTEncodingError`.
- The Xcode project. Open `Package.swift` in Xcode instead.

### Fixed

- **Breaking:** `Date` values now decode and encode as seconds since 1970, as JWT requires. 1.x used seconds since 2001, so dates were 31 years off.
- Headers with an ES256, EdDSA, or `none` algorithm, or with a `jwk` object, now decode instead of becoming `nil`.
- `JWTHeader.x5tS256` now reads and writes the `x5t#S256` parameter.

### Security

- Tokens and payloads are no longer printed to the console, and error descriptions never include them.

## [1.4.0] - 2021-04-06

### Added

- `JWTEncoder.encode(jwt:)` for creating tokens.
- `JWTAlgorithm`, `JWTError`, and the remaining registered header parameters in `JWTHeader`.

### Changed

- **Breaking:** Renamed `DecodedJWT` to `JWT`.
- **Breaking:** Renamed `JWTHeader.algorithm` to `alg`, now a `JWTAlgorithm`, and `JWTHeader.type` to `typ`.
- **Breaking:** Payload types must conform to `Codable` instead of `Decodable`.

## [1.3.0] - 2021-04-06

### Added

- `JWTDecoder.shared`, with `decodeDict(jwtToken:)`, `decode(jwtToken:payloadType:)`, and `decodePayload(jwtToken:type:)`.
- CocoaPods support with the `JWTCodable`, `JWTDecoder`, and `JWTEncoder` pods.

[Unreleased]: https://github.com/knottx/JWTCodable/compare/2.0.0...HEAD
[2.0.0]: https://github.com/knottx/JWTCodable/compare/1.4.0...2.0.0
[1.4.0]: https://github.com/knottx/JWTCodable/compare/1.3.0...1.4.0
[1.3.0]: https://github.com/knottx/JWTCodable/releases/tag/1.3.0
