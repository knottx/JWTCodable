import Foundation
import JWTCodable
import Testing

@Suite("Security boundaries")
struct SecurityTests {
    /// A value that must never appear in an error description.
    static let secret = "s3cr3t-Value-9f2c"

    func descriptions(of error: some Error) -> [String] {
        [String(describing: error), String(reflecting: error), error.localizedDescription]
    }

    @Test func decodingDoesNotVerifySignatures() throws {
        // A forged signature decodes exactly like a valid one: decoding isn't verification.
        let segments = Fixture.segments(Fixture.rfc7515HS256)
        let forged = "\(segments[0]).\(segments[1]).AAAA"
        let claims = try JWTDecoder().decode(JWTRegisteredClaims.self, from: forged)
        #expect(claims.iss == "joe")
    }

    @Test func decodingDoesNotValidateClaims() throws {
        // Expired in 1970 and not valid until 2100: still decodes.
        let token = Fixture.token(payload: #"{"exp":1,"nbf":4102444800}"#)
        let claims = try JWTDecoder().decode(JWTRegisteredClaims.self, from: token)
        #expect(claims.exp == Date(timeIntervalSince1970: 1))
    }

    struct Claims: Decodable {
        let sub: Int
        let count: Int8
    }

    @Test(arguments: [
        #"{"sub":"\#(secret)","count":1}"#,  // type mismatch on a secret string
        #"{"sub":1,"count":987654321}"#,      // overflow; Foundation's message includes the number
        #"{"count":1}"#,                       // missing key
    ])
    func decodingErrorDescriptionsOmitPayloadValues(payload: String) throws {
        let error = try #require(thrownError(JWTDecodingError.self) {
            try JWTDecoder().decode(Claims.self, from: Fixture.token(payload: payload))
        })
        for description in descriptions(of: error) {
            #expect(!description.contains(Self.secret))
            #expect(!description.contains("987654321"))
            #expect(description.hasPrefix("The JWT payload couldn't be decoded"))
        }
    }

    @Test func underlyingErrorIsStillAvailableForDebugging() throws {
        let error = try #require(thrownError(JWTDecodingError.self) {
            try JWTDecoder().decode(Claims.self, from: Fixture.token(payload: #"{"sub":1,"count":987654321}"#))
        })
        guard case .decodingFailed(.payload, let underlying) = error else {
            Issue.record("Unexpected error \(error)")
            return
        }
        #expect(underlying is DecodingError)
    }

    @Test(arguments: [
        "\(secret).\(Fixture.payload).",
        "\(Fixture.header).\(Fixture.base64URL(#"{"sub":"\#(secret)""#)).",
        "\(Fixture.header).\(Fixture.base64URL(#"{"sub":"\#(secret)","sub":"x"}"#)).",
        "\(Fixture.header).\(Fixture.payload).\(secret)!",
        "\(secret)",
    ])
    func tokenErrorDescriptionsOmitTokenContents(token: String) throws {
        let error = try #require(thrownError(JWTDecodingError.self) {
            try JWTDecoder().decode(JWTRegisteredClaims.self, from: token)
        })
        for description in descriptions(of: error) {
            #expect(!description.contains(Self.secret))
            #expect(!description.contains(token))
        }
    }

    @Test func describesEveryDecodingError() {
        #expect(JWTDecodingError.malformedToken.description
            == "The token isn't a JWS compact serialization: three base64url segments separated by periods.")
        #expect(JWTDecodingError.invalidBase64URL(.signature).description
            == "The JWT signature isn't valid unpadded base64url.")
        #expect(JWTDecodingError.invalidJSON(.header).description
            == "The JWT header isn't a UTF-8 encoded JSON object.")
        #expect(JWTDecodingError.decodingFailed(.payload, underlyingError: CancellationError()).description
            == "The JWT payload couldn't be decoded: CancellationError was thrown.")
    }

    @Test func describesDecodingErrorKindAndPath() throws {
        struct Nested: Decodable {
            struct Inner: Decodable { let value: Int }
            let inner: Inner
        }
        let cases: [(String, String)] = [
            (#"{}"#, "no value for key 'inner'"),
            (#"{"inner":{}}"#, "no value for key 'inner.value'"),
            (#"{"inner":{"value":"\#(Self.secret)"}}"#, "expected Int at 'inner.value'"),
            (#"{"inner":{"value":null}}"#, "expected Int but found null or no value at 'inner.value'"),
        ]
        for (payload, detail) in cases {
            let error = try #require(thrownError(JWTDecodingError.self) {
                try JWTDecoder().decode(Nested.self, from: Fixture.token(payload: payload))
            })
            #expect(error.description == "The JWT payload couldn't be decoded: \(detail).")
        }
    }

    @Test func encodingErrorDescriptionsOmitPayloadValues() throws {
        struct Secretive: Encodable {
            func encode(to encoder: any Encoder) throws {
                throw EncodingError.invalidValue(
                    SecurityTests.secret,
                    .init(codingPath: [], debugDescription: "Invalid \(SecurityTests.secret)")
                )
            }
        }
        let errors: [JWTEncodingError] = [
            try #require(thrownError(JWTEncodingError.self) {
                try JWTEncoder().encode(header: JWTHeader(alg: .hs256), payload: Secretive())
            }),
            try #require(thrownError(JWTEncodingError.self) {
                try JWTEncoder().encode(header: JWTHeader(alg: .hs256), payload: Self.secret)
            }),
        ]
        for error in errors {
            for description in descriptions(of: error) {
                #expect(!description.contains(Self.secret))
                #expect(description.hasPrefix("The JWT payload couldn't be encoded as a JSON object"))
            }
        }
    }
}

@Suite("Strict JSON parsing")
struct JSONGrammarTests {
    func isAccepted(_ payload: String) -> Bool {
        (try? JWTDecoder().decode(JWTRegisteredClaims.self, from: Fixture.token(payload: payload))) != nil
    }

    func isRejectedAsInvalidJSON(_ payload: String) -> Bool {
        do {
            _ = try JWTDecoder().decode(JWTRegisteredClaims.self, from: Fixture.token(payload: payload))
            return false
        } catch {
            return error.failure == .invalidJSON(.payload)
        }
    }

    @Test(arguments: [
        #"{"a":1,}"#,                // trailing comma in object
        #"{"a":[1,2,]}"#,            // trailing comma in array
        #"{"a":01}"#,                // leading zero
        #"{"a":1.}"#,                // missing fraction digits
        #"{"a":.5}"#,                // missing integer digits
        #"{"a":1e}"#,                // missing exponent digits
        #"{"a":+1}"#,                // plus sign
        #"{"a":-}"#,
        #"{"a":NaN}"#,
        #"{"a":Infinity}"#,
        #"{"a":0x10}"#,
        "{\"a\":\"tab\there\"}",     // unescaped control character
        "{\"a\":\"line\nbreak\"}",
        #"{"a":"\x"}"#,              // invalid escape
        #"{"a":"\u12"}"#,            // short unicode escape
        #"{"a":"\ud800"}"#,          // unpaired high surrogate
        #"{"a":"\udc00"}"#,          // unpaired low surrogate
        #"{"a":"\ud800\u0041"}"#,    // high surrogate followed by non-surrogate
        #"{"a":tru}"#,
        #"{"a":True}"#,
        #"{"a":nul}"#,
        #"{a:1}"#,
        #"{"a" 1}"#,
        #"{"a":1 "b":2}"#,
        #"{"a":1}}"#,
        #"{"a":[1}"#,
        #"{"a":1 /* comment */}"#,
        "{\"a\":1}\u{00A0}",          // non-JSON whitespace
    ])
    func rejectsInvalidJSON(payload: String) {
        #expect(isRejectedAsInvalidJSON(payload))
    }

    @Test(arguments: [
        #"{"a":0,"b":-0,"c":-1.5e-10,"d":1E+2,"e":2.0e3,"f":123456789012345678901234567890}"#,
        #"{"a":"\"\\\/\b\f\n\r\t","b":"\u0041\u00e9\uD83D\uDE80"}"#,
        #"{"a":true,"b":false,"c":null,"d":[],"e":{},"f":[[],{},[{}]]}"#,
        " \t\r\n{ \"a\" : [ 1 , 2 ] }\r\n",
        #"{"":"empty name"}"#,
    ])
    func acceptsValidJSON(payload: String) {
        #expect(isAccepted(payload))
    }

    @Test func limitsNestingDepth() {
        let accepted = "{\"a\":" + String(repeating: "[", count: 510) + String(repeating: "]", count: 510) + "}"
        let rejected = "{\"a\":" + String(repeating: "[", count: 10_000) + String(repeating: "]", count: 10_000) + "}"
        #expect(isAccepted(accepted))
        #expect(isRejectedAsInvalidJSON(rejected))
    }

    @Test func treatsCanonicallyEquivalentNamesAsDuplicates() {
        // JSONDecoder matches keys as Swift strings, so these two names would collide.
        #expect(isRejectedAsInvalidJSON("{\"\u{00E9}\":1,\"e\u{0301}\":2}"))
    }
}
