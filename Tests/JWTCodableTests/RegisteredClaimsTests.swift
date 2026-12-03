import Foundation
import JWTCodable
import Testing

@Suite("Registered claims")
struct RegisteredClaimsTests {
    let decoder = JWTDecoder()

    func claims(_ payload: String, decoder: JWTDecoder = JWTDecoder()) throws -> JWTRegisteredClaims {
        try decoder.decode(JWTRegisteredClaims.self, from: Fixture.token(payload: payload))
    }

    func underlyingError(_ payload: String) throws -> DecodingError {
        let error = try #require(thrownError(JWTDecodingError.self) { try claims(payload) })
        #expect(error.failure == .decodingFailed(.payload))
        return try #require(error.underlyingDecodingError)
    }

    @Test func decodesAllRegisteredClaims() throws {
        let decoded = try claims("""
            {"iss":"https://issuer.example","sub":"user-1","aud":["app","api"],
             "exp":1700003600,"nbf":1700000000,"iat":1699999990,"jti":"id-1"}
            """)
        #expect(decoded == JWTRegisteredClaims(
            iss: "https://issuer.example",
            sub: "user-1",
            aud: ["app", "api"],
            exp: Date(timeIntervalSince1970: 1_700_003_600),
            nbf: Date(timeIntervalSince1970: 1_700_000_000),
            iat: Date(timeIntervalSince1970: 1_699_999_990),
            jti: "id-1"
        ))
    }

    @Test func allClaimsAreOptional() throws {
        #expect(try claims("{}") == JWTRegisteredClaims())
    }

    @Test func ignoresCustomClaims() throws {
        let decoded = try claims(#"{"sub":"user-1","role":"admin","nested":{"exp":"not a date"}}"#)
        #expect(decoded == JWTRegisteredClaims(sub: "user-1"))
    }

    @Test func decodesRFC7519Example() throws {
        let decoded = try decoder.decode(JWTRegisteredClaims.self, from: Fixture.rfc7515HS256)
        #expect(decoded.iss == "joe")
        #expect(decoded.exp == Date(timeIntervalSince1970: 1_300_819_380))
    }

    // MARK: NumericDate

    @Test(arguments: [
        ("0", 0.0),
        ("1700000000", 1_700_000_000),
        ("1700000000.5", 1_700_000_000.5),
        ("1.7e9", 1_700_000_000),
        ("-86400", -86400),
        ("4102444800", 4_102_444_800),  // 2100-01-01
    ] as [(String, TimeInterval)])
    func decodesNumericDate(json: String, seconds: TimeInterval) throws {
        let decoded = try claims(#"{"exp":\#(json),"nbf":\#(json),"iat":\#(json)}"#)
        let expected = Date(timeIntervalSince1970: seconds)
        #expect(decoded.exp == expected)
        #expect(decoded.nbf == expected)
        #expect(decoded.iat == expected)
    }

    @Test func numericDateIsSecondsSinceUnixEpoch() throws {
        // 2023-11-14T22:13:20Z. With JSONDecoder's default strategy this would be 2054.
        let exp = try #require(try claims(#"{"exp":1700000000}"#).exp)
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try #require(TimeZone(identifier: "UTC"))
        let components = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: exp)
        #expect(components == DateComponents(year: 2023, month: 11, day: 14, hour: 22, minute: 13, second: 20))
    }

    @Test(arguments: [
        JSONDecoder.DateDecodingStrategy.iso8601,
        .deferredToDate,
        .millisecondsSince1970,
    ])
    func numericDateIgnoresDateDecodingStrategy(strategy: JSONDecoder.DateDecodingStrategy) throws {
        var decoder = JWTDecoder()
        decoder.dateDecodingStrategy = strategy
        let decoded = try claims(#"{"exp":1700000000}"#, decoder: decoder)
        #expect(decoded.exp == Date(timeIntervalSince1970: 1_700_000_000))
    }

    @Test(arguments: ["exp", "nbf", "iat"], [#""1700000000""#, #""2023-11-14T22:13:20Z""#, "true", "[1700000000]", "{}"])
    func rejectsNonNumericDate(claim: String, value: String) throws {
        let error = try underlyingError(#"{"\#(claim)":\#(value)}"#)
        #expect(error.isTypeMismatch)
        #expect(error.path == claim)
    }

    // MARK: Audience

    @Test func decodesSingleStringAudience() throws {
        #expect(try claims(#"{"aud":"app"}"#).aud == ["app"])
    }

    @Test(arguments: [
        (#"[]"#, [String]()),
        (#"["app"]"#, ["app"]),
        (#"["app","api","https://api.example"]"#, ["app", "api", "https://api.example"]),
    ])
    func decodesArrayAudience(json: String, expected: [String]) throws {
        #expect(try claims(#"{"aud":\#(json)}"#).aud == expected)
    }

    @Test(arguments: ["1", "true", #"{"aud":"app"}"#, #"["app",1]"#, "[null]"])
    func rejectsInvalidAudience(json: String) throws {
        let error = try underlyingError(#"{"aud":\#(json)}"#)
        #expect(error.path.hasPrefix("aud"))
    }

    // MARK: Strictness

    @Test(arguments: ["iss", "sub", "jti"], ["1", "true", #"["a"]"#, "{}"])
    func rejectsNonStringClaim(claim: String, value: String) throws {
        let error = try underlyingError(#"{"\#(claim)":\#(value)}"#)
        #expect(error.isTypeMismatch)
        #expect(error.path == claim)
    }

    @Test(arguments: ["iss", "sub", "aud", "exp", "nbf", "iat", "jti"])
    func rejectsNullClaim(claim: String) throws {
        let error = try underlyingError(#"{"\#(claim)":null}"#)
        #expect(error.isValueNotFound || error.isTypeMismatch)
        #expect(error.path == claim)
    }

    // MARK: Encoding

    @Test func encodesNumericDatesAndOmitsMissingClaims() throws {
        let claims = JWTRegisteredClaims(
            sub: "user-1",
            exp: Date(timeIntervalSince1970: 1_700_000_000),
            iat: Date(timeIntervalSince1970: 1_699_999_999.5)
        )
        let json = try String(decoding: JSONEncoder().encode(claims), as: UTF8.self)
        let object = try #require(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])

        #expect(object.keys.sorted() == ["exp", "iat", "sub"])
        #expect(object["exp"] as? Double == 1_700_000_000)
        #expect(object["iat"] as? Double == 1_699_999_999.5)
        #expect(json.contains(#""exp":1700000000"#))
    }

    @Test(arguments: [
        (["app"], #""aud":"app""#),
        (["app", "api"], #""aud":["app","api"]"#),
        ([], #""aud":[]"#),
    ])
    func encodesAudience(aud: [String], expected: String) throws {
        let data = try JSONEncoder().encode(JWTRegisteredClaims(aud: aud))
        #expect(String(decoding: data, as: UTF8.self).contains(expected))
    }

    @Test(arguments: [
        JWTRegisteredClaims(),
        JWTRegisteredClaims(aud: ["app"]),
        JWTRegisteredClaims(
            iss: "issuer", sub: "subject", aud: ["a", "b"],
            exp: Date(timeIntervalSince1970: 1_700_000_000.25),
            nbf: Date(timeIntervalSince1970: 1_600_000_000),
            iat: Date(timeIntervalSince1970: 0),
            jti: "id"
        ),
    ])
    func roundTripsThroughEncoderAndDecoder(claims: JWTRegisteredClaims) throws {
        let token = try JWTEncoder().encode(header: JWTHeader(alg: JWTAlgorithm(rawValue: "none")), payload: claims)
        #expect(try JWTDecoder().decode(JWTRegisteredClaims.self, from: token) == claims)
    }

    // MARK: Composition

    struct Profile: Decodable {
        let registered: JWTRegisteredClaims
        let name: String

        private enum CodingKeys: String, CodingKey {
            case name
        }

        init(from decoder: any Decoder) throws {
            registered = try JWTRegisteredClaims(from: decoder)
            name = try decoder.container(keyedBy: CodingKeys.self).decode(String.self, forKey: .name)
        }
    }

    @Test func composesWithCustomClaims() throws {
        let token = Fixture.token(payload: #"{"sub":"user-1","aud":"app","name":"Jane"}"#)
        let profile = try decoder.decode(Profile.self, from: token)
        #expect(profile.registered == JWTRegisteredClaims(sub: "user-1", aud: ["app"]))
        #expect(profile.name == "Jane")
    }
}
