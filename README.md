# JWTCodable

JWTCodable decodes and encodes JSON Web Tokens (JWTs) with `Codable` types. It's a small Swift package with no dependencies.

```swift
let claims = try JWTDecoder().decode(UserClaims.self, from: token)
```

JWTCodable reads and writes the JWS compact serialization: `header.payload.signature`. It doesn't verify signatures, sign tokens, or validate claims. See [Security](#security).

## Features

- Decode a token's payload or header into your own `Decodable` types, as with `JSONDecoder`.
- Strict parsing per RFC 7519, RFC 7515, and RFC 4648. Malformed tokens throw a typed `JWTDecodingError` instead of returning `nil`.
- `JWTHeader` and `JWTRegisteredClaims` model the registered header parameters and claims, including NumericDate values and string-or-array audiences.
- The signature bytes and exact signing input are exposed, so you can verify the signature with CryptoKit or another library.
- Encoding takes a closure that computes the signature, so tokens can be signed with any cryptography library.
- Swift 6 language mode, `Sendable` types, typed throws, and no logging.

## Requirements

- Swift 6.0 or later (Xcode 16 or later)

| Platform | Minimum version                       |
| -------- | ------------------------------------- |
| iOS      | 15.0                                  |
| macOS    | 12.0                                  |
| tvOS     | 15.0                                  |
| watchOS  | 8.0                                   |
| visionOS | 1.0                                   |
| Linux    | Any distribution supported by Swift 6 |

JWTCodable uses only cross-platform Foundation APIs. The test suite runs on macOS and on the iOS and tvOS simulators, and the package builds for every Apple platform above. Linux is supported by design but isn't covered by an automated test run yet.

## Installation

JWTCodable is distributed with Swift Package Manager only.

In Xcode, choose **File › Add Package Dependencies…** and enter:

```
https://github.com/knottx/JWTCodable.git
```

In a `Package.swift` manifest:

```swift
dependencies: [
    .package(url: "https://github.com/knottx/JWTCodable.git", from: "2.0.0"),
],
targets: [
    .target(
        name: "MyApp",
        dependencies: [.product(name: "JWTCodable", package: "JWTCodable")]
    ),
]
```

## Usage

### Decoding the payload

Define a `Decodable` type for the claims you need, and decode it like JSON:

```swift
import JWTCodable

struct UserClaims: Decodable {
    let sub: String
    let name: String
    let exp: Date
}

let claims = try JWTDecoder().decode(UserClaims.self, from: token)
```

`Date` properties decode from NumericDate values (seconds since 1970) by default. Unknown claims are ignored, and missing or mistyped claims throw an error.

### Registered claims

`JWTRegisteredClaims` decodes `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, and `jti`. Every claim is optional, but a claim that is present must have the type RFC 7519 requires. A single-string `aud` decodes to a one-element array.

```swift
let claims = try JWTDecoder().decode(JWTRegisteredClaims.self, from: token)

claims.sub  // String?
claims.aud  // [String]?
claims.exp  // Date?
```

To read registered and custom claims, decode both types from the same token.

Decoding doesn't check expiration. After verifying the signature, check the claims your app relies on:

```swift
if let exp = claims.exp, exp <= Date() {
    // The token has expired.
}
```

### Decoding the header

Use `decodeHeader(_:from:)` to read header parameters, such as the key ID, before you verify the token:

```swift
let header = try JWTDecoder().decodeHeader(JWTHeader.self, from: token)

header.alg  // JWTAlgorithm, such as .rs256
header.kid  // String?
```

`JWTHeader` models the registered parameters of RFC 7515. To read others, such as `jwk`, decode your own `Decodable` header type.

### Verifying the signature

`decode(header:payload:from:)` returns a `JWT` with the decoded header and payload, the raw signature bytes, and the signing input. Verify the signature with a key you trust, and only then rely on the payload. This example uses CryptoKit:

```swift
import CryptoKit
import JWTCodable

let jwt = try JWTDecoder().decode(header: JWTHeader.self, payload: UserClaims.self, from: token)

guard jwt.header.alg == .hs256,
      HMAC<SHA256>.isValidAuthenticationCode(jwt.signature, authenticating: jwt.signingInput, using: key)
else {
    throw AuthenticationError.invalidSignature
}
let claims = jwt.payload
```

Always check `alg` against the algorithm you expect for your key. Never pick the algorithm or key from the header alone.

### Decoding strategies

`JWTDecoder` supports the same strategies as `JSONDecoder`. They apply to the header and the payload.

```swift
var decoder = JWTDecoder()
decoder.keyDecodingStrategy = .convertFromSnakeCase  // "user_id" decodes into `userId`
decoder.dateDecodingStrategy = .iso8601              // default: .secondsSince1970
decoder.dataDecodingStrategy = .base64               // default: .base64
decoder.userInfo[contextKey] = context               // passed to init(from:)
```

`JWTRegisteredClaims` always decodes `exp`, `nbf`, and `iat` as NumericDate values, whatever the date strategy is.

### Encoding

`JWTEncoder` encodes a header and payload as JSON with sorted keys, and appends the signature that a closure computes over the signing input. JWTCodable doesn't implement any cryptography.

```swift
let claims = JWTRegisteredClaims(sub: "user-1", exp: Date(timeIntervalSinceNow: 3600))

let token = try JWTEncoder().encode(header: JWTHeader(alg: .hs256), payload: claims) { signingInput in
    Data(HMAC<SHA256>.authenticationCode(for: signingInput, using: key))
}
```

For ECDSA algorithms, return the raw `R || S` signature, such as CryptoKit's `rawRepresentation`, not DER:

```swift
let token = try JWTEncoder().encode(header: JWTHeader(alg: .es256, kid: "key-1"), payload: claims) { signingInput in
    try privateKey.signature(for: signingInput).rawRepresentation
}
```

Without a signature closure, the encoder produces an Unsecured JWT with an empty signature. Use one for tests and previews only:

```swift
let token = try JWTEncoder().encode(header: JWTHeader(alg: JWTAlgorithm(rawValue: "none")), payload: claims)
```

`JWTEncoder` has the matching encoding strategies, with `dateEncodingStrategy` defaulting to `.secondsSince1970`.

### Error handling

Decoding methods throw `JWTDecodingError`, and encoding methods throw `JWTEncodingError`:

```swift
do throws(JWTDecodingError) {
    let claims = try JWTDecoder().decode(UserClaims.self, from: token)
    // Use the claims.
} catch .decodingFailed(let segment, _) {
    // The token is well formed, but its header or payload doesn't match the type.
} catch {
    // The token is malformed: .malformedToken, .invalidBase64URL, or .invalidJSON.
}
```

| Error                                | Cause                                                                                             |
| ------------------------------------ | ------------------------------------------------------------------------------------------------- |
| `malformedToken`                     | The token doesn't have exactly three segments separated by periods.                               |
| `invalidBase64URL(_:)`               | A segment isn't unpadded base64url, for example because it contains `=`, `+`, `/`, or whitespace. |
| `invalidJSON(_:)`                    | The header or payload isn't a UTF-8 encoded JSON object, or it repeats a member name.             |
| `decodingFailed(_:underlyingError:)` | The header or payload doesn't match the requested type.                                           |

Error descriptions name the failing segment and coding path, but never include the token or values from it, so they're safe to log. The underlying error of `decodingFailed` can include decoded values.

## Security

JWTCodable decodes tokens. It doesn't authenticate them.

- **Decoding isn't verification.** A token that decodes successfully may be forged or modified. Treat its header and payload as untrusted input until you verify the signature with a trusted key.
- **The header is controlled by the token's author.** Don't choose a verification algorithm or key from `alg`, `kid`, `jku`, `x5u`, or `x5c` without checking them against values you already trust. Reject `alg: "none"` unless you expect unsecured tokens.
- **Claims aren't validated.** Check `exp`, `nbf`, `iss`, `aud`, and any other claims you rely on yourself, after verifying the signature.
- **Malformed tokens are rejected.** The decoder accepts only three unpadded base64url segments, a header and payload that are UTF-8 JSON objects without duplicate member names, and claims of the declared types.
- **Nothing is logged.** JWTCodable never prints tokens or their contents.
- **Encrypted tokens (JWE) aren't supported.** They fail with `malformedToken`.

Don't decode a token on the client to make authorization decisions. The server that issued it must enforce them.

## Migrating from 1.x

Version 2.0 is a rewrite with breaking changes. CocoaPods is no longer supported: remove `pod 'JWTCodable'`, `pod 'JWTDecoder'`, or `pod 'JWTEncoder'` from your Podfile, add the package with Swift Package Manager, and replace `import JWTDecoder` or `import JWTEncoder` with `import JWTCodable`.

### Decoding a payload

```swift
// 1.x: returns nil on any failure
let payload = JWTDecoder.shared.decodePayload(jwtToken: token, type: Payload.self)

// 2.0: throws JWTDecodingError
let payload = try JWTDecoder().decode(Payload.self, from: token)
```

### Decoding a whole token

```swift
// 1.x: optional header, payload, and signature
let jwt: JWT<Payload>? = JWTDecoder.shared.decode(jwtToken: token, payloadType: Payload.self)
let alg = jwt?.header?.alg

// 2.0: non-optional header and payload, raw signature bytes, and the signing input
let jwt: JWT<JWTHeader, Payload> = try JWTDecoder().decode(header: JWTHeader.self, payload: Payload.self, from: token)
let alg = jwt.header.alg
```

`JWT.signature` is now the decoded signature bytes (`Data`) instead of the base64url string. `JWT.jwtToken` is removed; use the token you passed in, or `signingInput` for verification. `JWT` no longer conforms to `Codable`; to persist a token, store the token string and decode it again.

### Decoding into a dictionary

```swift
// 1.x
let dict: [String: Any] = JWTDecoder.shared.decodeDict(jwtToken: token)

// 2.0: decode Decodable types instead of [String: Any]
let header = try JWTDecoder().decodeHeader(JWTHeader.self, from: token)
let claims = try JWTDecoder().decode([String: String].self, from: token)
```

### Encoding

```swift
// 1.x: the signature had to be computed separately, without access to the encoded bytes
let jwt = JWT<Payload>(header: JWTHeader(alg: .hs256), payload: payload, signature: signature)
let token = JWTEncoder.shared.encode(jwt: jwt)

// 2.0: the closure receives the signing input and returns the signature bytes
let token = try JWTEncoder().encode(header: JWTHeader(alg: .hs256), payload: payload) { signingInput in
    Data(HMAC<SHA256>.authenticationCode(for: signingInput, using: key))
}
```

### Other changes

- `JWTDecoder.shared` and `JWTEncoder.shared` are removed. Create a `JWTDecoder()` or `JWTEncoder()`; both are lightweight `Sendable` structs.
- `JWTHeader.alg` is required and non-optional, so `JWTHeader(alg:)` needs an algorithm and headers without `alg` fail to decode.
- `JWTHeader` properties are constants. Pass values to the initializer instead of setting them afterward.
- `JWTAlgorithm` is a struct instead of an enum, so tokens using ES256, EdDSA, `none`, and other algorithms decode. Add a `default` case to `switch` statements over it. `JWTAlgorithm(rawValue:)` no longer returns an optional.
- `JWTHeader.jwk` is removed. It was a `String`, so headers with a real JSON Web Key failed to decode. Decode a custom header type to read it.
- `JWTHeader.x5tS256` now reads and writes the registered `x5t#S256` parameter.
- `Date` properties in payloads decode as seconds since 1970. 1.x used `JSONDecoder`'s default, seconds since 2001, which put dates 31 years in the future.
- `JWTError` is replaced by `JWTDecodingError` and `JWTEncodingError`.
- Tokens that 1.x accepted are now rejected if they're malformed: extra or missing segments, characters outside the base64url alphabet, padding, whitespace, or a header or payload that isn't a JSON object.
- Header or payload values of the wrong type now throw instead of producing `nil` properties.
- Tokens and payloads are no longer printed to the console.
- The minimum deployment target is iOS 15, up from iOS 10.

## License

JWTCodable is available under the MIT license. See [LICENSE](LICENSE).
