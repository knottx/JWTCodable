import Foundation
import JWTCodable
import Testing

@Suite("Decoding valid tokens")
struct JWTDecoderTests {
    let decoder = JWTDecoder()

    struct RFCClaims: Decodable, Equatable {
        let iss: String
        let exp: Int
        let isRoot: Bool

        private enum CodingKeys: String, CodingKey {
            case iss, exp
            case isRoot = "http://example.com/is_root"
        }
    }

    @Test func decodesPayloadOfRFC7515Example() throws {
        let claims = try decoder.decode(RFCClaims.self, from: Fixture.rfc7515HS256)
        #expect(claims == RFCClaims(iss: "joe", exp: 1_300_819_380, isRoot: true))
    }

    @Test func decodesHeaderOfRFC7515Example() throws {
        let header = try decoder.decodeHeader(JWTHeader.self, from: Fixture.rfc7515HS256)
        #expect(header == JWTHeader(typ: "JWT", alg: .hs256))
    }

    @Test func decodesWholeToken() throws {
        let jwt = try decoder.decode(header: JWTHeader.self, payload: RFCClaims.self, from: Fixture.rfc7515HS256)
        let segments = Fixture.segments(Fixture.rfc7515HS256)

        #expect(jwt.header.alg == .hs256)
        #expect(jwt.payload.iss == "joe")
        #expect(jwt.signature == Fixture.data(base64URL: segments[2]))
        #expect(jwt.signature.count == 32)
        #expect(jwt.signingInput == Data("\(segments[0]).\(segments[1])".utf8))
    }

    @Test func decodesUnsecuredTokenWithEmptySignature() throws {
        let jwt = try decoder.decode(header: JWTHeader.self, payload: RFCClaims.self, from: Fixture.rfc7519Unsecured)
        #expect(jwt.header.alg == JWTAlgorithm(rawValue: "none"))
        #expect(jwt.signature.isEmpty)
        #expect(jwt.payload.iss == "joe")
    }

    @Test func allDecodingMethodsReadTheSameToken() throws {
        let token = Fixture.rfc7515HS256
        let jwt = try decoder.decode(header: JWTHeader.self, payload: RFCClaims.self, from: token)
        #expect(try decoder.decodeHeader(JWTHeader.self, from: token) == jwt.header)
        #expect(try decoder.decode(RFCClaims.self, from: token) == jwt.payload)
    }

    @Test func decodesTheSameTokenTwiceIdentically() throws {
        let first = try decoder.decode(header: JWTHeader.self, payload: RFCClaims.self, from: Fixture.rfc7515HS256)
        let second = try decoder.decode(header: JWTHeader.self, payload: RFCClaims.self, from: Fixture.rfc7515HS256)
        #expect(first == second)
    }

    // MARK: Payload models

    struct User: Decodable, Equatable {
        let sub: String
        let name: String
        let admin: Bool?
        let exp: TimeInterval
    }

    @Test func decodesStronglyTypedPayload() throws {
        let token = Fixture.token(payload: #"{"sub":"user-1","name":"Jane Doe","exp":1700000000}"#)
        let user = try decoder.decode(User.self, from: token)
        #expect(user == User(sub: "user-1", name: "Jane Doe", admin: nil, exp: 1_700_000_000))
    }

    @Test func decodesOptionalPropertyWhenPresent() throws {
        let token = Fixture.token(payload: #"{"sub":"user-1","name":"Jane Doe","admin":true,"exp":1700000000}"#)
        #expect(try decoder.decode(User.self, from: token).admin == true)
    }

    @Test func ignoresUnknownClaims() throws {
        let token = Fixture.token(payload: #"{"sub":"user-1","name":"Jane","exp":1,"extra":{"deep":[1,2,3]}}"#)
        #expect(try decoder.decode(User.self, from: token).sub == "user-1")
    }

    @Test(arguments: [
        #"{"name":"Jane","exp":1}"#,
        #"{"sub":"user-1","exp":1}"#,
        #"{"sub":"user-1","name":"Jane"}"#,
    ])
    func missingRequiredPropertyFails(payload: String) throws {
        let error = try #require(thrownError(JWTDecodingError.self) { try decoder.decode(User.self, from: Fixture.token(payload: payload)) })
        #expect(error.failure == .decodingFailed(.payload))
        #expect(error.underlyingDecodingError?.isKeyNotFound == true)
    }

    @Test(arguments: [
        (#"{"sub":1,"name":"Jane","exp":1}"#, "sub"),
        (#"{"sub":"user-1","name":["Jane"],"exp":1}"#, "name"),
        (#"{"sub":"user-1","name":"Jane","exp":"1700000000"}"#, "exp"),
        (#"{"sub":"user-1","name":"Jane","admin":"yes","exp":1}"#, "admin"),
    ])
    func incorrectPropertyTypeFails(payload: String, key: String) throws {
        let error = try #require(thrownError(JWTDecodingError.self) { try decoder.decode(User.self, from: Fixture.token(payload: payload)) })
        let underlying = try #require(error.underlyingDecodingError)
        #expect(error.failure == .decodingFailed(.payload))
        #expect(underlying.isTypeMismatch)
        #expect(underlying.path == key)
    }

    @Test func nullForRequiredPropertyFails() throws {
        let token = Fixture.token(payload: #"{"sub":null,"name":"Jane","exp":1}"#)
        let error = try #require(thrownError(JWTDecodingError.self) { try decoder.decode(User.self, from: token) })
        #expect(error.underlyingDecodingError?.isValueNotFound == true)
    }

    struct Account: Decodable, Equatable {
        struct Profile: Decodable, Equatable {
            let id: Int
            let roles: [String]
        }

        struct Scope: Decodable, Equatable {
            let name: String
            let actions: [String]?
        }

        let profile: Profile
        let scopes: [Scope]
        let limits: [String: Int]
        let matrix: [[Int]]
    }

    @Test func decodesNestedObjectsAndArrays() throws {
        let token = Fixture.token(payload: """
            {"profile":{"id":7,"roles":["admin","dev"]},
             "scopes":[{"name":"read","actions":["list","get"]},{"name":"write"}],
             "limits":{"daily":100,"monthly":3000},
             "matrix":[[1,2],[],[3]]}
            """)
        let account = try decoder.decode(Account.self, from: token)
        #expect(account == Account(
            profile: .init(id: 7, roles: ["admin", "dev"]),
            scopes: [.init(name: "read", actions: ["list", "get"]), .init(name: "write", actions: nil)],
            limits: ["daily": 100, "monthly": 3000],
            matrix: [[1, 2], [], [3]]
        ))
    }

    @Test func reportsCodingPathOfNestedFailure() throws {
        let token = Fixture.token(payload: #"{"profile":{"id":7,"roles":["admin",5]},"scopes":[],"limits":{},"matrix":[]}"#)
        let error = try #require(thrownError(JWTDecodingError.self) { try decoder.decode(Account.self, from: token) })
        let underlying = try #require(error.underlyingDecodingError)
        #expect(underlying.isTypeMismatch)
        #expect(underlying.path == "profile.roles.Index 1")
    }

    @Test func decodesPayloadAsDictionary() throws {
        let token = Fixture.token(payload: #"{"a":"1","b":"2"}"#)
        #expect(try decoder.decode([String: String].self, from: token) == ["a": "1", "b": "2"])
    }

    // MARK: Unicode

    struct Greeting: Decodable, Equatable {
        let text: String
    }

    @Test(arguments: [
        (#"{"text":"José"}"#, "José"),
        (#"{"text":"日本語のテキスト"}"#, "日本語のテキスト"),
        (#"{"text":"🚀👩🏽‍💻"}"#, "🚀👩🏽‍💻"),
        (#"{"text":"\u00e9\ud83d\ude80"}"#, "é🚀"),
        (#"{"text":"Ελληνικά and עברית"}"#, "Ελληνικά and עברית"),
    ])
    func decodesUnicodePayload(payload: String, expected: String) throws {
        let token = Fixture.token(payload: payload)
        #expect(try decoder.decode(Greeting.self, from: token).text == expected)
    }

    @Test func decodesUnicodeMemberNames() throws {
        let token = Fixture.token(payload: #"{"名前":"テスト"}"#)
        #expect(try decoder.decode([String: String].self, from: token) == ["名前": "テスト"])
    }

    @Test func acceptsWhitespaceInsideJSON() throws {
        let token = Fixture.token(header: " \r\n{ \"alg\" : \"none\" }\n ", payload: "\t{\"text\":\"x\"}\r\n")
        #expect(try decoder.decode(Greeting.self, from: token).text == "x")
    }
}
