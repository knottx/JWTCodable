import Foundation
import JWTCodable
import Testing

@Suite("Headers")
struct HeaderTests {
    let decoder = JWTDecoder()

    func header(_ json: String) throws -> JWTHeader {
        try decoder.decodeHeader(JWTHeader.self, from: Fixture.token(header: json, payload: "{}"))
    }

    @Test func decodesAllRegisteredParameters() throws {
        let decoded = try header("""
            {"typ":"JWT","alg":"RS256","jku":"https://keys.example/jwks.json","kid":"key-1",
             "x5u":"https://keys.example/cert.pem","x5c":["MIIBszCCAVmgAwIBAgIJAP"],
             "x5t":"dGh1bWJwcmludA","x5t#S256":"c2hhMjU2LXRodW1icHJpbnQ","cty":"JWT","crit":["exp"],"exp":1}
            """)
        #expect(decoded == JWTHeader(
            typ: "JWT",
            alg: .rs256,
            jku: "https://keys.example/jwks.json",
            kid: "key-1",
            x5u: "https://keys.example/cert.pem",
            x5c: ["MIIBszCCAVmgAwIBAgIJAP"],
            x5t: "dGh1bWJwcmludA",
            x5tS256: "c2hhMjU2LXRodW1icHJpbnQ",
            cty: "JWT",
            crit: ["exp"]
        ))
    }

    @Test func onlyAlgorithmIsRequired() throws {
        #expect(try header(#"{"alg":"HS256"}"#) == JWTHeader(typ: nil, alg: .hs256))
    }

    @Test func missingAlgorithmFails() throws {
        let error = try #require(thrownError(JWTDecodingError.self) { try header(#"{"typ":"JWT"}"#) })
        #expect(error.failure == .decodingFailed(.header))
        #expect(error.underlyingDecodingError?.isKeyNotFound == true)
        #expect(error.underlyingDecodingError?.path == "alg")
    }

    @Test(arguments: ["1", "null", #"["HS256"]"#])
    func nonStringAlgorithmFails(json: String) throws {
        let error = try #require(thrownError(JWTDecodingError.self) { try header(#"{"alg":\#(json)}"#) })
        #expect(error.failure == .decodingFailed(.header))
    }

    @Test(arguments: [
        ("HS256", JWTAlgorithm.hs256), ("HS384", .hs384), ("HS512", .hs512),
        ("RS256", .rs256), ("RS384", .rs384), ("RS512", .rs512),
        ("ES256", .es256), ("ES384", .es384), ("ES512", .es512),
        ("PS256", .ps256), ("PS384", .ps384), ("PS512", .ps512),
        ("EdDSA", .edDSA),
    ])
    func decodesRegisteredAlgorithms(name: String, algorithm: JWTAlgorithm) throws {
        #expect(try header(#"{"alg":"\#(name)"}"#).alg == algorithm)
        #expect(algorithm.rawValue == name)
    }

    @Test(arguments: ["none", "ES256K", "dir", "RSA-OAEP", "hs256", ""])
    func preservesUnlistedAlgorithms(name: String) throws {
        let decoded = try header(#"{"alg":"\#(name)"}"#)
        #expect(decoded.alg == JWTAlgorithm(rawValue: name))
        #expect(decoded.alg.rawValue == name)
    }

    @Test func algorithmNamesAreCaseSensitive() throws {
        #expect(try header(#"{"alg":"hs256"}"#).alg != .hs256)
    }

    @Test func ignoresEmbeddedKeyAndPrivateParameters() throws {
        let decoded = try header(#"{"alg":"ES256","jwk":{"kty":"EC","crv":"P-256"},"b64":false,"custom":[1]}"#)
        #expect(decoded == JWTHeader(typ: nil, alg: .es256))
    }

    @Test(arguments: [
        #"{"alg":"HS256","kid":1}"#,
        #"{"alg":"HS256","x5c":"not an array"}"#,
        #"{"alg":"HS256","crit":[1]}"#,
        #"{"alg":"HS256","x5t#S256":true}"#,
    ])
    func incorrectParameterTypeFails(json: String) throws {
        let error = try #require(thrownError(JWTDecodingError.self) { try header(json) })
        #expect(error.failure == .decodingFailed(.header))
        #expect(error.underlyingDecodingError?.isTypeMismatch == true)
    }

    @Test func encodesThumbprintWithRegisteredName() throws {
        let json = try String(decoding: JSONEncoder().encode(JWTHeader(alg: .hs256, x5tS256: "abc")), as: UTF8.self)
        #expect(json.contains(#""x5t#S256":"abc""#))
        #expect(!json.contains("x5tS256"))
    }

    @Test func initializerDefaultsTypeToJWT() {
        #expect(JWTHeader(alg: .hs256).typ == "JWT")
    }

    // MARK: Custom headers

    struct CustomHeader: Decodable, Equatable {
        struct Key: Decodable, Equatable {
            let kty: String
            let crv: String
        }

        let alg: String
        let jwk: Key
        let b64: Bool
    }

    @Test func decodesCustomHeaderType() throws {
        let token = Fixture.token(header: #"{"alg":"ES256","jwk":{"kty":"EC","crv":"P-256"},"b64":false}"#, payload: "{}")
        let header = try decoder.decodeHeader(CustomHeader.self, from: token)
        #expect(header == CustomHeader(alg: "ES256", jwk: .init(kty: "EC", crv: "P-256"), b64: false))
    }

    @Test func decodesHeaderAsDictionary() throws {
        let token = Fixture.token(header: #"{"alg":"none","kid":"1"}"#, payload: "{}")
        #expect(try decoder.decodeHeader([String: String].self, from: token) == ["alg": "none", "kid": "1"])
    }

    @Test func headerErrorsDoNotDependOnPayloadType() throws {
        struct Strict: Decodable { let required: String }
        let token = Fixture.token(header: #"{"typ":"JWT"}"#, payload: #"{"other":1}"#)
        let error = try #require(thrownError(JWTDecodingError.self) {
            try decoder.decode(header: JWTHeader.self, payload: Strict.self, from: token)
        })
        // The header is decoded first.
        #expect(error.failure == .decodingFailed(.header))
    }
}

@Suite("Decoding strategies")
struct DecodingStrategyTests {
    struct Session: Decodable, Equatable {
        // convertFromSnakeCase maps "user_id" to "userId", not "userID".
        let userId: String
        let expiresAt: Date
    }

    @Test func convertsSnakeCaseKeys() throws {
        var decoder = JWTDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let token = Fixture.token(payload: #"{"user_id":"u1","expires_at":1700000000}"#)
        #expect(try decoder.decode(Session.self, from: token) == Session(
            userId: "u1",
            expiresAt: Date(timeIntervalSince1970: 1_700_000_000)
        ))
    }

    @Test func keyStrategyAppliesToHeader() throws {
        struct Header: Decodable { let keyId: String }
        var decoder = JWTDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let token = Fixture.token(header: #"{"alg":"none","key_id":"k1"}"#, payload: "{}")
        #expect(try decoder.decodeHeader(Header.self, from: token).keyId == "k1")
    }

    @Test func snakeCaseStrategyLeavesRegisteredNamesUnchanged() throws {
        var decoder = JWTDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let token = Fixture.token(header: #"{"alg":"HS256","x5t#S256":"t"}"#, payload: #"{"sub":"s","exp":1}"#)
        let jwt = try decoder.decode(header: JWTHeader.self, payload: JWTRegisteredClaims.self, from: token)
        #expect(jwt.header.x5tS256 == "t")
        #expect(jwt.payload == JWTRegisteredClaims(sub: "s", exp: Date(timeIntervalSince1970: 1)))
    }

    struct Dated: Decodable {
        let date: Date
    }

    @Test func defaultDateStrategyIsSecondsSince1970() throws {
        let token = Fixture.token(payload: #"{"date":1700000000.5}"#)
        #expect(try JWTDecoder().decode(Dated.self, from: token).date == Date(timeIntervalSince1970: 1_700_000_000.5))
    }

    @Test func decodesISO8601Dates() throws {
        var decoder = JWTDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let token = Fixture.token(payload: #"{"date":"2023-11-14T22:13:20Z"}"#)
        #expect(try decoder.decode(Dated.self, from: token).date == Date(timeIntervalSince1970: 1_700_000_000))
    }

    @Test func decodesMillisecondDates() throws {
        var decoder = JWTDecoder()
        decoder.dateDecodingStrategy = .millisecondsSince1970
        let token = Fixture.token(payload: #"{"date":1700000000123}"#)
        let date = try decoder.decode(Dated.self, from: token).date
        #expect(abs(date.timeIntervalSince1970 - 1_700_000_000.123) < 0.000_001)
    }

    @Test func customDateStrategy() throws {
        var decoder = JWTDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let days = try decoder.singleValueContainer().decode(Int.self)
            return Date(timeIntervalSince1970: TimeInterval(days * 86_400))
        }
        let token = Fixture.token(payload: #"{"date":2}"#)
        #expect(try decoder.decode(Dated.self, from: token).date == Date(timeIntervalSince1970: 172_800))
    }

    @Test func mismatchedDateFormatFails() throws {
        var decoder = JWTDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let token = Fixture.token(payload: #"{"date":1700000000}"#)
        let error = try #require(thrownError(JWTDecodingError.self) { try decoder.decode(Dated.self, from: token) })
        #expect(error.failure == .decodingFailed(.payload))
    }

    struct Blob: Decodable {
        let data: Data
    }

    @Test func decodesBase64DataByDefault() throws {
        let token = Fixture.token(payload: #"{"data":"AQID"}"#)
        #expect(try JWTDecoder().decode(Blob.self, from: token).data == Data([1, 2, 3]))
    }

    @Test func customDataStrategy() throws {
        var decoder = JWTDecoder()
        decoder.dataDecodingStrategy = .custom { decoder in
            let string = try decoder.singleValueContainer().decode(String.self)
            guard let data = Fixture.data(base64URL: string) else {
                throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Not base64url"))
            }
            return data
        }
        let token = Fixture.token(payload: #"{"data":"_-8"}"#)
        #expect(try decoder.decode(Blob.self, from: token).data == Data([0xFF, 0xEF]))
    }

    static let tenantKey = CodingUserInfoKey(rawValue: "tenant")!

    struct TenantClaims: Decodable {
        let tenant: String
        let role: String

        private enum CodingKeys: String, CodingKey {
            case role
        }

        init(from decoder: any Decoder) throws {
            tenant = decoder.userInfo[DecodingStrategyTests.tenantKey] as? String ?? "unknown"
            role = try decoder.container(keyedBy: CodingKeys.self).decode(String.self, forKey: .role)
        }
    }

    @Test func passesUserInfoToDecodable() throws {
        var decoder = JWTDecoder()
        decoder.userInfo[Self.tenantKey] = "acme"
        let claims = try decoder.decode(TenantClaims.self, from: Fixture.token(payload: #"{"role":"admin"}"#))
        #expect(claims.tenant == "acme")
        #expect(claims.role == "admin")
    }

    @Test func customErrorsFromInitializersAreWrapped() throws {
        struct Rejected: Error {}
        struct Picky: Decodable {
            init(from decoder: any Decoder) throws { throw Rejected() }
        }
        let error = try #require(thrownError(JWTDecodingError.self) {
            try JWTDecoder().decode(Picky.self, from: Fixture.token(payload: "{}"))
        })
        guard case .decodingFailed(.payload, let underlying) = error else {
            Issue.record("Unexpected error \(error)")
            return
        }
        #expect(underlying is Rejected)
    }

    @Test func decoderIsUsableConcurrently() async throws {
        let decoder = JWTDecoder()
        let token = Fixture.rfc7515HS256
        let subjects = await withTaskGroup(of: String?.self) { group in
            for _ in 0..<50 {
                group.addTask { try? decoder.decode(JWTRegisteredClaims.self, from: token).iss }
            }
            return await group.reduce(into: [String?]()) { $0.append($1) }
        }
        #expect(subjects == Array(repeating: "joe", count: 50))
    }
}
