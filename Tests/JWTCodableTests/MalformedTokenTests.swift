import Foundation
import JWTCodable
import Testing

/// Every decoding method must reject the same malformed tokens with the same error.
@Suite("Rejecting malformed tokens")
struct MalformedTokenTests {
    struct AnyPayload: Decodable {}

    /// Decodes `token` with all three methods and returns their errors.
    func failures(_ token: String) -> [DecodingFailure?] {
        let decoder = JWTDecoder()
        return [
            failure { try decoder.decode(AnyPayload.self, from: token) },
            failure { try decoder.decodeHeader(AnyPayload.self, from: token) },
            failure { try decoder.decode(header: AnyPayload.self, payload: AnyPayload.self, from: token) },
        ]
    }

    private func failure<T>(_ body: () throws -> T) -> DecodingFailure? {
        do {
            _ = try body()
            return nil
        } catch let error as JWTDecodingError {
            return error.failure
        } catch {
            Issue.record(error, "Unexpected error type")
            return nil
        }
    }

    // MARK: Structure

    @Test(arguments: [
        "",
        ".",
        "...",
        "abc",
        "\(Fixture.header).\(Fixture.payload)",
        "\(Fixture.header).\(Fixture.payload)..",
        "\(Fixture.header).\(Fixture.payload).sig.extra",
        // A JWE compact serialization has five segments.
        "\(Fixture.header).key.iv.ciphertext.tag",
    ])
    func rejectsWrongNumberOfSegments(token: String) {
        #expect(failures(token) == Array(repeating: .malformedToken, count: 3))
    }

    @Test(arguments: ["..", ".\(Fixture.payload).", ".\(Fixture.payload).AQID"])
    func rejectsEmptyHeaderSegment(token: String) {
        // An empty segment is valid base64url for zero bytes, which aren't a JSON object.
        #expect(failures(token) == Array(repeating: .invalidJSON(.header), count: 3))
    }

    @Test func rejectsEmptyPayloadSegment() {
        #expect(failures("\(Fixture.header)..") == Array(repeating: .invalidJSON(.payload), count: 3))
    }

    // MARK: Base64URL

    @Test(arguments: [
        "eyJhbGciOiJub25lIn0=",  // padding
        "eyJhbGciOiJub25lIn0==",
        "eyJhbGci OiJub25lIn0",  // whitespace
        "eyJhbGciOiJub25lIn0\n",
        " eyJhbGciOiJub25lIn0",
        "eyJhbGci!OiJub25lIn0",  // character outside the alphabet
        "eyJhbGciOiJub25lIn0%",
        "e",                     // length 1 mod 4 can't encode whole bytes
        "eyJhb",
        "Bearer eyJhbGciOiJub25lIn0",
        "eyJhbGciOiJub25lIn0".replacingOccurrences(of: "J", with: "\u{FF2A}"),  // fullwidth letter
    ])
    func rejectsInvalidBase64URLHeader(segment: String) {
        let token = "\(segment).\(Fixture.payload)."
        #expect(failures(token) == Array(repeating: .invalidBase64URL(.header), count: 3))
    }

    @Test func rejectsStandardBase64Characters() {
        // `{"a":"??>"}` encodes to standard base64 with both `+` and `/`.
        let json = #"{"a":"??>"}"#
        let standard = Data(json.utf8).base64EncodedString().replacingOccurrences(of: "=", with: "")
        #expect(standard.contains("/") || standard.contains("+"))
        let urlSafe = Fixture.base64URL(json)

        #expect(failures("\(standard).\(Fixture.payload).") == Array(repeating: .invalidBase64URL(.header), count: 3))
        #expect(failures("\(Fixture.header).\(standard).") == Array(repeating: .invalidBase64URL(.payload), count: 3))
        #expect(failures("\(urlSafe).\(Fixture.payload).") == [nil, nil, nil])
    }

    @Test func rejectsNonCanonicalPaddingBits() {
        // "eyJhbGciOiJub25lIn0" ends in "0" (0b110100); "1" sets a padding bit that
        // standard decoders silently drop.
        let nonCanonical = "eyJhbGciOiJub25lIn1"
        #expect(Fixture.data(base64URL: nonCanonical) == Fixture.data(base64URL: Fixture.header))
        #expect(failures("\(nonCanonical).\(Fixture.payload).") == Array(repeating: .invalidBase64URL(.header), count: 3))
    }

    @Test(arguments: ["sig=", "s+g", "s/g", "si g", "a", "!!!!"])
    func rejectsInvalidBase64URLSignature(signature: String) {
        let token = "\(Fixture.header).\(Fixture.payload).\(signature)"
        #expect(failures(token) == Array(repeating: .invalidBase64URL(.signature), count: 3))
    }

    @Test(arguments: ["e30=", "e 30", "e3!", "e30\n"])
    func rejectsInvalidBase64URLPayload(payload: String) {
        #expect(failures("\(Fixture.header).\(payload).") == Array(repeating: .invalidBase64URL(.payload), count: 3))
    }

    @Test(arguments: [
        ("", 0),      // empty signature
        ("AQ", 1),    // two padding characters omitted
        ("AQI", 2),   // one padding character omitted
        ("AQID", 3),  // no padding needed
        ("_-_-", 3),  // URL-safe characters
    ])
    func acceptsUnpaddedSignatures(signature: String, byteCount: Int) throws {
        let jwt = try JWTDecoder().decode(
            header: AnyPayload.self,
            payload: AnyPayload.self,
            from: "\(Fixture.header).\(Fixture.payload).\(signature)"
        )
        #expect(jwt.signature == Fixture.data(base64URL: signature))
        #expect(jwt.signature.count == byteCount)
    }

    // MARK: JSON

    @Test(arguments: [
        "not json",
        "{",
        #"{"alg":"none""#,
        #"{"alg":"none"} trailing"#,
        #"{"alg":"none",}"#,
        #"{'alg':'none'}"#,
        "[]",
        #"["alg"]"#,
        #""alg""#,
        "42",
        "true",
        "null",
    ])
    func rejectsHeaderThatIsNotAJSONObject(json: String) {
        let token = "\(Fixture.base64URL(json)).\(Fixture.payload)."
        #expect(failures(token) == Array(repeating: .invalidJSON(.header), count: 3))
    }

    @Test(arguments: ["not json", "[]", #"["sub"]"#, "1", #""sub""#, "null", #"{"sub":"1""#])
    func rejectsPayloadThatIsNotAJSONObject(json: String) {
        let token = "\(Fixture.header).\(Fixture.base64URL(json))."
        #expect(failures(token) == Array(repeating: .invalidJSON(.payload), count: 3))
    }

    @Test func rejectsInvalidUTF8() {
        let invalid = Array(#"{"sub":""#.utf8) + [0xFF, 0xFE] + Array(#""}"#.utf8)
        let token = Fixture.token(headerBytes: Array(#"{"alg":"none"}"#.utf8), payloadBytes: invalid)
        #expect(failures(token) == Array(repeating: .invalidJSON(.payload), count: 3))
    }

    @Test func rejectsUTF16AndByteOrderMark() {
        let utf16 = #"{"alg":"none"}"#.utf16.flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] }
        let bom = [0xEF, 0xBB, 0xBF] + Array(#"{"alg":"none"}"#.utf8)
        let payload = Array(#"{"sub":"1"}"#.utf8)

        #expect(failures(Fixture.token(headerBytes: utf16, payloadBytes: payload)) == Array(repeating: .invalidJSON(.header), count: 3))
        #expect(failures(Fixture.token(headerBytes: bom, payloadBytes: payload)) == Array(repeating: .invalidJSON(.header), count: 3))
    }

    @Test(arguments: [
        #"{"alg":"none","alg":"HS256"}"#,
        #"{"alg":"none","\u0061lg":"HS256"}"#,
        #"{"alg":"none", "kid":"1" , "kid" :"2"}"#,
    ])
    func rejectsDuplicateHeaderParameters(json: String) {
        let token = "\(Fixture.base64URL(json)).\(Fixture.payload)."
        #expect(failures(token) == Array(repeating: .invalidJSON(.header), count: 3))
    }

    @Test func rejectsDuplicateClaims() {
        let token = Fixture.token(payload: #"{"sub":"user","sub":"admin"}"#)
        #expect(failures(token) == Array(repeating: .invalidJSON(.payload), count: 3))
    }

    @Test(arguments: [
        #"{"a":{"b":1},"b":2}"#,
        #"{"a":[{"b":1},{"b":2}]}"#,
        #"{"a":"{\"b\":1,\"b\":2}"}"#,
        #"{"a\"b":1,"a":2,"b":3}"#,
        #"{"a":"x,\"a\":1"}"#,
    ])
    func allowsRepeatedNamesOutsideTheTopLevelObject(json: String) {
        let token = Fixture.token(payload: json)
        #expect(failures(token) == [nil, nil, nil])
    }
}
