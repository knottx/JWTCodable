//
//  JWTHeader.swift
//  JWTCodable
//
//  Created by Visarut Tippun on 6/4/21.
//  Copyright © 2021 knottx. All rights reserved.
//

/// A JOSE header with the registered header parameters of RFC 7515 §4.1.
///
/// Properties use the registered parameter names. Parameters that aren't modeled here,
/// such as `jwk` (an embedded JSON Web Key) or private parameters, are ignored when
/// decoding. Decode a custom `Decodable` header type to read them.
///
/// - Important: A decoded header is untrusted input. Never use `alg`, `jku`, `x5u`,
///   or `x5c` to choose a verification key or algorithm without checking them against
///   values you already trust.
public struct JWTHeader: Codable, Hashable, Sendable {
    /// The `typ` (type) parameter: the media type of the complete token, usually `"JWT"`.
    public let typ: String?

    /// The `alg` (algorithm) parameter: the algorithm used to secure the token.
    ///
    /// RFC 7515 requires this parameter, so decoding a header without it fails.
    public let alg: JWTAlgorithm

    /// The `jku` (JWK Set URL) parameter.
    public let jku: String?

    /// The `kid` (key ID) parameter: a hint indicating which key secured the token.
    public let kid: String?

    /// The `x5u` (X.509 URL) parameter.
    public let x5u: String?

    /// The `x5c` (X.509 certificate chain) parameter.
    ///
    /// Each element is a standard base64 (not base64url) encoded DER certificate.
    public let x5c: [String]?

    /// The `x5t` (X.509 certificate SHA-1 thumbprint) parameter, base64url encoded.
    public let x5t: String?

    /// The `x5t#S256` (X.509 certificate SHA-256 thumbprint) parameter, base64url encoded.
    public let x5tS256: String?

    /// The `cty` (content type) parameter: the media type of the payload.
    public let cty: String?

    /// The `crit` (critical) parameter: the names of extension parameters that a
    /// recipient must understand and process.
    public let crit: [String]?

    /// Creates a header.
    ///
    /// - Parameters:
    ///   - typ: The media type of the token. Defaults to `"JWT"`.
    ///   - alg: The algorithm used to secure the token.
    ///   - jku: The JWK Set URL.
    ///   - kid: The key ID.
    ///   - x5u: The X.509 URL.
    ///   - x5c: The X.509 certificate chain.
    ///   - x5t: The X.509 certificate SHA-1 thumbprint.
    ///   - x5tS256: The X.509 certificate SHA-256 thumbprint.
    ///   - cty: The media type of the payload.
    ///   - crit: The names of critical extension parameters.
    public init(
        typ: String? = "JWT",
        alg: JWTAlgorithm,
        jku: String? = nil,
        kid: String? = nil,
        x5u: String? = nil,
        x5c: [String]? = nil,
        x5t: String? = nil,
        x5tS256: String? = nil,
        cty: String? = nil,
        crit: [String]? = nil
    ) {
        self.typ = typ
        self.alg = alg
        self.jku = jku
        self.kid = kid
        self.x5u = x5u
        self.x5c = x5c
        self.x5t = x5t
        self.x5tS256 = x5tS256
        self.cty = cty
        self.crit = crit
    }

    private enum CodingKeys: String, CodingKey {
        case typ, alg, jku, kid, x5u, x5c, x5t, cty, crit
        case x5tS256 = "x5t#S256"
    }
}
