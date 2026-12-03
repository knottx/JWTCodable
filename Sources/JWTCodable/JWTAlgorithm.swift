//
//  JWTAlgorithm.swift
//  JWTCodable
//
//  Created by Visarut Tippun on 6/4/21.
//  Copyright © 2021 knottx. All rights reserved.
//

/// The value of the `alg` (algorithm) header parameter.
///
/// Any string is a valid value, so headers that use algorithms not listed here
/// still decode. The static properties cover the JWS algorithms registered in
/// RFC 7518 §3.1 and RFC 8037.
///
/// - Important: The `alg` value comes from the token itself, so an attacker controls it.
///   Never choose a verification algorithm or key based on this value alone; compare
///   it against the algorithm you expect for the key you trust.
public struct JWTAlgorithm: RawRepresentable, Hashable, Sendable, Codable {
    /// The algorithm name as it appears in the header, for example `"HS256"`.
    public let rawValue: String

    /// Creates an algorithm from its registered name, for example `"ES256K"`.
    public init(rawValue: String) {
        self.rawValue = rawValue
    }
}

extension JWTAlgorithm {
    /// HMAC using SHA-256.
    public static let hs256 = JWTAlgorithm(rawValue: "HS256")
    /// HMAC using SHA-384.
    public static let hs384 = JWTAlgorithm(rawValue: "HS384")
    /// HMAC using SHA-512.
    public static let hs512 = JWTAlgorithm(rawValue: "HS512")
    /// RSASSA-PKCS1-v1_5 using SHA-256.
    public static let rs256 = JWTAlgorithm(rawValue: "RS256")
    /// RSASSA-PKCS1-v1_5 using SHA-384.
    public static let rs384 = JWTAlgorithm(rawValue: "RS384")
    /// RSASSA-PKCS1-v1_5 using SHA-512.
    public static let rs512 = JWTAlgorithm(rawValue: "RS512")
    /// ECDSA using P-256 and SHA-256.
    public static let es256 = JWTAlgorithm(rawValue: "ES256")
    /// ECDSA using P-384 and SHA-384.
    public static let es384 = JWTAlgorithm(rawValue: "ES384")
    /// ECDSA using P-521 and SHA-512.
    public static let es512 = JWTAlgorithm(rawValue: "ES512")
    /// RSASSA-PSS using SHA-256 and MGF1 with SHA-256.
    public static let ps256 = JWTAlgorithm(rawValue: "PS256")
    /// RSASSA-PSS using SHA-384 and MGF1 with SHA-384.
    public static let ps384 = JWTAlgorithm(rawValue: "PS384")
    /// RSASSA-PSS using SHA-512 and MGF1 with SHA-512.
    public static let ps512 = JWTAlgorithm(rawValue: "PS512")
    /// Edwards-curve Digital Signature Algorithm (RFC 8037).
    public static let edDSA = JWTAlgorithm(rawValue: "EdDSA")
}
