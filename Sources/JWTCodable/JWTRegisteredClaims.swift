//
//  JWTRegisteredClaims.swift
//  JWTCodable
//
//  Copyright © 2021 knottx. All rights reserved.
//

public import Foundation

/// The registered claims of RFC 7519 §4.1.
///
/// Every claim is optional. Decoding is strict: a claim that is present must have the
/// type the specification requires, and `null` is rejected rather than treated as absent.
///
/// - `exp`, `nbf`, and `iat` are NumericDate values: JSON numbers, possibly fractional,
///   counting seconds since 1970-01-01T00:00:00Z. They decode the same way regardless
///   of ``JWTDecoder/dateDecodingStrategy``.
/// - `aud` may be a single string or an array of strings. Both decode to an array.
///
/// Decoding these claims doesn't validate them. Check `exp`, `nbf`, `iss`, and `aud`
/// yourself, after verifying the signature.
///
/// To read registered and custom claims together, decode the payload twice:
///
/// ```swift
/// let claims = try decoder.decode(JWTRegisteredClaims.self, from: token)
/// let profile = try decoder.decode(Profile.self, from: token)
/// ```
public struct JWTRegisteredClaims: Codable, Hashable, Sendable {
    /// The `iss` (issuer) claim.
    public let iss: String?

    /// The `sub` (subject) claim.
    public let sub: String?

    /// The `aud` (audience) claim.
    ///
    /// A single string audience decodes to a one-element array. When encoding, a
    /// one-element array is written as a single string.
    public let aud: [String]?

    /// The `exp` (expiration time) claim.
    public let exp: Date?

    /// The `nbf` (not before) claim.
    public let nbf: Date?

    /// The `iat` (issued at) claim.
    public let iat: Date?

    /// The `jti` (JWT ID) claim.
    public let jti: String?

    /// Creates a set of registered claims.
    ///
    /// - Parameters:
    ///   - iss: The issuer.
    ///   - sub: The subject.
    ///   - aud: The intended audiences.
    ///   - exp: The expiration time.
    ///   - nbf: The time before which the token must not be accepted.
    ///   - iat: The time at which the token was issued.
    ///   - jti: A unique identifier for the token.
    public init(
        iss: String? = nil,
        sub: String? = nil,
        aud: [String]? = nil,
        exp: Date? = nil,
        nbf: Date? = nil,
        iat: Date? = nil,
        jti: String? = nil
    ) {
        self.iss = iss
        self.sub = sub
        self.aud = aud
        self.exp = exp
        self.nbf = nbf
        self.iat = iat
        self.jti = jti
    }

    private enum CodingKeys: String, CodingKey {
        case iss, sub, aud, exp, nbf, iat, jti
    }

    /// Decodes the registered claims and ignores all other claims.
    ///
    /// - Throws: `DecodingError` if a claim is present but `null` or of the wrong type.
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        iss = try container.decodeIfContained(String.self, forKey: .iss)
        sub = try container.decodeIfContained(String.self, forKey: .sub)
        aud = try container.decodeAudience(forKey: .aud)
        exp = try container.decodeNumericDate(forKey: .exp)
        nbf = try container.decodeNumericDate(forKey: .nbf)
        iat = try container.decodeNumericDate(forKey: .iat)
        jti = try container.decodeIfContained(String.self, forKey: .jti)
    }

    /// Encodes the claims that aren't `nil`.
    ///
    /// Dates are written as NumericDate values, and a one-element audience as a single string.
    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(iss, forKey: .iss)
        try container.encodeIfPresent(sub, forKey: .sub)
        if let aud {
            if aud.count == 1 {
                try container.encode(aud[0], forKey: .aud)
            } else {
                try container.encode(aud, forKey: .aud)
            }
        }
        try container.encodeIfPresent(exp?.timeIntervalSince1970, forKey: .exp)
        try container.encodeIfPresent(nbf?.timeIntervalSince1970, forKey: .nbf)
        try container.encodeIfPresent(iat?.timeIntervalSince1970, forKey: .iat)
        try container.encodeIfPresent(jti, forKey: .jti)
    }
}

extension KeyedDecodingContainer {
    /// Decodes the value for `key` if the key is present.
    ///
    /// Unlike `decodeIfPresent(_:forKey:)`, a `null` value throws instead of returning `nil`.
    fileprivate func decodeIfContained<T: Decodable>(_ type: T.Type, forKey key: Key) throws -> T? {
        contains(key) ? try decode(type, forKey: key) : nil
    }

    /// Decodes a NumericDate: a JSON number of seconds since the Unix epoch.
    fileprivate func decodeNumericDate(forKey key: Key) throws -> Date? {
        try decodeIfContained(Double.self, forKey: key).map(Date.init(timeIntervalSince1970:))
    }

    /// Decodes an audience given as either a single string or an array of strings.
    fileprivate func decodeAudience(forKey key: Key) throws -> [String]? {
        guard contains(key) else { return nil }
        if let audience = try? decode(String.self, forKey: key) {
            return [audience]
        }
        return try decode([String].self, forKey: key)
    }
}
