import Foundation
import JWTCodable
import Testing

#if canImport(CryptoKit)
import CryptoKit
#endif

@Suite("Encoding")
struct JWTEncoderTests {
    let encoder = JWTEncoder()
    let unsecured = JWTHeader(alg: JWTAlgorithm(rawValue: "none"))

    struct Claims: Codable, Equatable {
        let sub: String
        let name: String
        let admin: Bool
    }

    let claims = Claims(sub: "user-1", name: "Jane Doe", admin: true)

    @Test func encodesUnsecuredTokenByDefault() throws {
        let token = try encoder.encode(header: unsecured, payload: claims)
        let segments = Fixture.segments(token)

        #expect(segments.count == 3)
        #expect(segments[2].isEmpty)
        #expect(Fixture.data(base64URL: segments[0]) == Data(#"{"alg":"none","typ":"JWT"}"#.utf8))
        #expect(Fixture.data(base64URL: segments[1]) == Data(#"{"admin":true,"name":"Jane Doe","sub":"user-1"}"#.utf8))
    }

    @Test func roundTripsThroughDecoder() throws {
        let token = try encoder.encode(header: JWTHeader(alg: .hs256, kid: "key-1"), payload: claims) { _ in
            Data([1, 2, 3])
        }
        let jwt = try JWTDecoder().decode(header: JWTHeader.self, payload: Claims.self, from: token)
        #expect(jwt.header == JWTHeader(alg: .hs256, kid: "key-1"))
        #expect(jwt.payload == claims)
        #expect(jwt.signature == Data([1, 2, 3]))
    }

    @Test func passesSigningInputToClosureAndAppendsSignature() throws {
        var received: Data?
        let token = try encoder.encode(header: JWTHeader(alg: .hs256), payload: claims) { signingInput in
            received = signingInput
            return Data([0xFB, 0xFF, 0xBF])
        }
        let segments = Fixture.segments(token)

        #expect(received == Data("\(segments[0]).\(segments[1])".utf8))
        #expect(segments[2] == "-_-_")
        #expect(try JWTDecoder().decode(header: JWTHeader.self, payload: Claims.self, from: token).signingInput == received)
    }

    @Test func outputIsDeterministic() throws {
        let payload = ["z": 1, "a": 2, "m": 3, "b": 4, "y": 5]
        let tokens = try (0..<20).map { _ in try encoder.encode(header: unsecured, payload: payload) }
        #expect(Set(tokens).count == 1)
        #expect(Fixture.data(base64URL: Fixture.segments(tokens[0])[1]) == Data(#"{"a":2,"b":4,"m":3,"y":5,"z":1}"#.utf8))
    }

    @Test func doesNotEscapeSlashes() throws {
        let token = try encoder.encode(header: unsecured, payload: JWTRegisteredClaims(iss: "https://issuer.example/a"))
        #expect(Fixture.data(base64URL: Fixture.segments(token)[1]) == Data(#"{"iss":"https://issuer.example/a"}"#.utf8))
    }

    @Test func encodesUnicode() throws {
        let token = try encoder.encode(header: unsecured, payload: ["text": "日本語 🚀 José"])
        #expect(Fixture.data(base64URL: Fixture.segments(token)[1]) == Data(#"{"text":"日本語 🚀 José"}"#.utf8))
        #expect(try JWTDecoder().decode([String: String].self, from: token) == ["text": "日本語 🚀 José"])
    }

    @Test func encodesDatesAsNumericDateByDefault() throws {
        struct Dated: Encodable { let exp: Date }
        let token = try encoder.encode(header: unsecured, payload: Dated(exp: Date(timeIntervalSince1970: 1_700_000_000)))
        #expect(Fixture.data(base64URL: Fixture.segments(token)[1]) == Data(#"{"exp":1700000000}"#.utf8))
    }

    @Test func appliesEncodingStrategies() throws {
        struct Session: Encodable {
            let userId: String
            let issuedOn: Date
            let blob: Data
        }
        var encoder = JWTEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        encoder.dateEncodingStrategy = .iso8601
        encoder.dataEncodingStrategy = .custom { data, encoder in
            var container = encoder.singleValueContainer()
            try container.encode(data.count)
        }
        let token = try encoder.encode(
            header: unsecured,
            payload: Session(userId: "u1", issuedOn: Date(timeIntervalSince1970: 1_700_000_000), blob: Data([1, 2]))
        )
        let json = Fixture.data(base64URL: Fixture.segments(token)[1])
        #expect(json == Data(#"{"blob":2,"issued_on":"2023-11-14T22:13:20Z","user_id":"u1"}"#.utf8))
    }

    static let versionKey = CodingUserInfoKey(rawValue: "version")!

    @Test func passesUserInfoToEncodable() throws {
        struct Versioned: Encodable {
            func encode(to encoder: any Encoder) throws {
                var container = encoder.singleValueContainer()
                try container.encode(["v": encoder.userInfo[JWTEncoderTests.versionKey] as? Int ?? 0])
            }
        }
        var encoder = JWTEncoder()
        encoder.userInfo[Self.versionKey] = 2
        let token = try encoder.encode(header: unsecured, payload: Versioned())
        #expect(Fixture.data(base64URL: Fixture.segments(token)[1]) == Data(#"{"v":2}"#.utf8))
    }

    // MARK: Errors

    @Test(arguments: [
        AnyEncodable("text"),
        AnyEncodable(42),
        AnyEncodable(["array"]),
        AnyEncodable(Optional<String>.none),
    ])
    func rejectsPayloadThatIsNotAJSONObject(payload: AnyEncodable) throws {
        let error = try #require(thrownError(JWTEncodingError.self) {
            try encoder.encode(header: unsecured, payload: payload)
        })
        guard case .invalidPayload(let underlying) = error else {
            Issue.record("Unexpected error \(error)")
            return
        }
        #expect(underlying is EncodingError)
    }

    @Test func rejectsHeaderThatIsNotAJSONObject() throws {
        let error = try #require(thrownError(JWTEncodingError.self) {
            try encoder.encode(header: "HS256", payload: claims)
        })
        guard case .invalidHeader = error else {
            Issue.record("Unexpected error \(error)")
            return
        }
    }

    @Test func reportsPayloadEncodingFailure() throws {
        let error = try #require(thrownError(JWTEncodingError.self) {
            try encoder.encode(header: unsecured, payload: ["value": Double.nan])
        })
        guard case .invalidPayload(let underlying) = error else {
            Issue.record("Unexpected error \(error)")
            return
        }
        #expect(underlying is EncodingError)
    }

    @Test func wrapsSigningErrors() throws {
        struct KeyUnavailable: Error {}
        let error = try #require(thrownError(JWTEncodingError.self) {
            try encoder.encode(header: JWTHeader(alg: .hs256), payload: claims) { _ in throw KeyUnavailable() }
        })
        guard case .signingFailed(let underlying) = error else {
            Issue.record("Unexpected error \(error)")
            return
        }
        #expect(underlying is KeyUnavailable)
    }

    @Test func doesNotSignWhenPayloadFails() throws {
        var called = false
        _ = try #require(thrownError(JWTEncodingError.self) {
            try encoder.encode(header: unsecured, payload: 1) { _ in
                called = true
                return Data()
            }
        })
        #expect(!called)
    }

    // MARK: Signing and verification with CryptoKit

    #if canImport(CryptoKit)
    @Test func signingInputVerifiesRFC7515Signature() throws {
        let key = SymmetricKey(data: try #require(Fixture.data(base64URL: Fixture.rfc7515HS256Key)))
        let jwt = try JWTDecoder().decode(
            header: JWTHeader.self,
            payload: JWTRegisteredClaims.self,
            from: Fixture.rfc7515HS256
        )
        #expect(HMAC<SHA256>.isValidAuthenticationCode(jwt.signature, authenticating: jwt.signingInput, using: key))

        let tampered = try JWTDecoder().decode(
            header: JWTHeader.self,
            payload: JWTRegisteredClaims.self,
            from: Fixture.rfc7515HS256.replacingOccurrences(of: ".eyJpc3MiOiJqb2Ui", with: ".eyJpc3MiOiJib2Ii")
        )
        #expect(tampered.payload.iss == "bob")
        #expect(!HMAC<SHA256>.isValidAuthenticationCode(tampered.signature, authenticating: tampered.signingInput, using: key))
    }

    @Test func signsAndVerifiesHS256() throws {
        let key = SymmetricKey(data: Data(repeating: 0x0B, count: 32))  // synthetic test key
        let token = try encoder.encode(header: JWTHeader(alg: .hs256), payload: claims) { signingInput in
            Data(HMAC<SHA256>.authenticationCode(for: signingInput, using: key))
        }
        let jwt = try JWTDecoder().decode(header: JWTHeader.self, payload: Claims.self, from: token)
        #expect(jwt.signature.count == 32)
        #expect(HMAC<SHA256>.isValidAuthenticationCode(jwt.signature, authenticating: jwt.signingInput, using: key))
    }

    @Test func signsAndVerifiesES256() throws {
        // A synthetic key. ECDSA signatures are randomized, but verification is deterministic.
        let privateKey = try P256.Signing.PrivateKey(rawRepresentation: Data(repeating: 0x01, count: 32))
        let token = try encoder.encode(header: JWTHeader(alg: .es256), payload: claims) { signingInput in
            try privateKey.signature(for: signingInput).rawRepresentation
        }
        let jwt = try JWTDecoder().decode(header: JWTHeader.self, payload: Claims.self, from: token)
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: jwt.signature)
        #expect(jwt.signature.count == 64)
        #expect(privateKey.publicKey.isValidSignature(signature, for: jwt.signingInput))
    }
    #endif
}

/// A type-erased `Encodable` for parameterized tests.
struct AnyEncodable: Encodable, Sendable, CustomTestStringConvertible {
    private let value: any Encodable & Sendable

    init(_ value: some Encodable & Sendable) {
        self.value = value
    }

    func encode(to encoder: any Encoder) throws {
        try value.encode(to: encoder)
    }

    var testDescription: String {
        String(describing: value)
    }
}
