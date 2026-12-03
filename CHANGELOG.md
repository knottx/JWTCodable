# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Planned as 2.0.0. This release is a rewrite for Swift 6 and Swift Package Manager, with breaking changes. See [Migrating from 1.x](README.md#migrating-from-1x) for before-and-after examples.

### Added

- Swift Package Manager support (`Package.swift`, tools version 6.0, Swift 6 language mode).
- Support for macOS 12, tvOS 15, watchOS 8, visionOS 1, and Linux.
- `JWTDecoder.decode(_:from:)`, which decodes the payload into a `Decodable` type, modeled on `JSONDecoder`.
- `JWTDecoder.decodeHeader(_:from:)`, which decodes the header into a `Decodable` type.
- `JWTDecoder.decode(header:payload:from:)`, which returns a `JWT` with the header, payload, signature bytes, and signing input.
- `JWT.signingInput`: the exact bytes the signature covers, for verifying signatures with CryptoKit or another library.
- `keyDecodingStrategy`, `dateDecodingStrategy`, `dataDecodingStrategy`, and `userInfo` on `JWTDecoder`, and the matching encoding properties on `JWTEncoder`.
- `JWTRegisteredClaims`, which models `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, and `jti`, with NumericDate dates and string-or-array audiences.
- `JWTAlgorithm.es256`, `.es384`, `.es512`, and `.edDSA`.
- `JWTDecodingError` and `JWTEncodingError`, thrown with typed throws. Their descriptions never include token contents.
- Swift Testing test suite.

### Changed

- **Breaking:** Decoding methods throw `JWTDecodingError` instead of returning `nil` or an empty dictionary.
- **Breaking:** `JWTDecoder` and `JWTEncoder` are `Sendable` structs created with `init()`, replacing the `shared` singletons.
- **Breaking:** `JWT` is generic over both header and payload (`JWT<Header, Payload>`). Its properties are non-optional and immutable, and `signature` holds the decoded bytes (`Data`) instead of the base64url string.
- **Breaking:** `JWTEncoder.encode(header:payload:signature:)` replaces `encode(jwt:)`. The closure receives the signing input and returns the signature, so tokens can be signed correctly.
- **Breaking:** `JWTAlgorithm` is an extensible struct instead of a closed enum.
- **Breaking:** `JWTHeader.alg` is required. `JWTHeader` properties are immutable.
- **Breaking:** Decoding is strict. Tokens must have exactly three segments of unpadded base64url, and the header and payload must be UTF-8 encoded JSON objects without duplicate member names.
- **Breaking:** `Date` values decode and encode as seconds since 1970 (NumericDate) by default.
- **Breaking:** The minimum iOS version is 15.0, and Swift 6.0 or later is required.
- The encoder sorts JSON keys and doesn't escape slashes, so its output is deterministic.

### Removed

- **Breaking:** CocoaPods support, including the `JWTCodable`, `JWTDecoder`, and `JWTEncoder` podspecs. The separate `JWTDecoder` and `JWTEncoder` modules are merged into `JWTCodable`.
- **Breaking:** `JWTDecoder.decodeDict(jwtToken:)`. Decode a `Decodable` type instead.
- **Breaking:** `JWTDecoder.decodePayload(jwtToken:type:)` and `decode(jwtToken:payloadType:)`, replaced by the methods above.
- **Breaking:** `JWT.jwtToken`, and the `Codable` conformance of `JWT`. Store the token string instead of an encoded `JWT`.
- **Breaking:** `JWTHeader.jwk`. Decode a custom header type to read embedded keys.
- **Breaking:** `JWTError`, replaced by `JWTDecodingError` and `JWTEncodingError`.
- The Xcode project. Open `Package.swift` in Xcode instead.

### Fixed

- Headers with an algorithm other than HS, RS, or PS (such as ES256, EdDSA, or `none`) decoded as a `nil` header.
- Headers with a `jwk` object decoded as a `nil` header.
- `JWTHeader.x5tS256` never matched the registered `x5t#S256` parameter.
- Header and payload type mismatches were hidden, producing `nil` properties instead of errors.
- `Date` payload properties decoded 31 years too late, because `JSONDecoder`'s default counts seconds since 2001.
- The base64url decoder ignored invalid characters and accepted tokens with extra segments.
- `JWTError.localizedDescription` returned a generic message when accessed through `Error`.
- `JWT` had no public initializer, so the documented encoding example didn't compile outside the module.

### Security

- Removed logging. 1.x printed every decoded token, including its payload, and every encoded token to the console.
- Documented that decoding doesn't verify signatures or validate claims.
- Error descriptions don't include tokens or values decoded from them.

## [1.4.0] - 2021-04-06

### Added

- `JWTEncoder.encode(jwt:)`.
- `JWTHeader` registered header parameters, `JWTAlgorithm`, and `JWTError`.

### Changed

- `DecodedJWT` was renamed to `JWT`.

## [1.3.0] - 2021-04-06

### Added

- `JWTDecoder` with `decodeDict(jwtToken:)`, `decode(jwtToken:payloadType:)`, and `decodePayload(jwtToken:type:)`.
- CocoaPods podspecs for `JWTCodable`, `JWTDecoder`, and `JWTEncoder`.

[Unreleased]: https://github.com/knottx/JWTCodable/compare/1.4.0...HEAD
[1.4.0]: https://github.com/knottx/JWTCodable/compare/1.3.0...1.4.0
[1.3.0]: https://github.com/knottx/JWTCodable/releases/tag/1.3.0
