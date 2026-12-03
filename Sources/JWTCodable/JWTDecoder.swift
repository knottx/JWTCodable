//
//  JWTDecoder.swift
//  JWTCodable
//
//  Created by Visarut Tippun on 6/4/21.
//  Copyright © 2021 knottx. All rights reserved.
//

public import Foundation

/// Decodes the header and payload of a JWT into `Decodable` types.
///
/// ```swift
/// struct Claims: Decodable {
///     let sub: String
///     let exp: Date
/// }
///
/// let claims = try JWTDecoder().decode(Claims.self, from: token)
/// ```
///
/// The decoder accepts JWS compact serializations: three base64url segments separated by
/// periods (RFC 7515 §7.1). Every decoding method validates the whole token first, so
/// they all accept and reject the same tokens:
///
/// - The token has exactly three segments.
/// - Each segment is unpadded base64url (RFC 7515 §2). Padding, whitespace, and the
///   standard base64 characters `+` and `/` are rejected.
/// - The header and payload are UTF-8 encoded JSON objects without duplicate member names.
/// - The signature may be empty, as in an Unsecured JWT (RFC 7519 §6).
///
/// - Important: The decoder doesn't verify the signature or validate any claims, such as
///   `exp`. A token that decodes successfully isn't authentic. Verify the signature with a
///   trusted key, using ``decode(header:payload:from:)`` to get the signing input and
///   signature, before you rely on its contents.
public struct JWTDecoder: Sendable {
    /// The strategy for decoding JSON keys in the header and payload.
    ///
    /// The default is `.useDefaultKeys`.
    public var keyDecodingStrategy: JSONDecoder.KeyDecodingStrategy = .useDefaultKeys

    /// The strategy for decoding `Date` values in the header and payload.
    ///
    /// The default is `.secondsSince1970`, which matches the NumericDate format of the
    /// `exp`, `nbf`, and `iat` claims. ``JWTRegisteredClaims`` always decodes those claims
    /// as NumericDate values, whatever this strategy is.
    public var dateDecodingStrategy: JSONDecoder.DateDecodingStrategy = .secondsSince1970

    /// The strategy for decoding `Data` values in the header and payload.
    ///
    /// The default is `.base64`.
    public var dataDecodingStrategy: JSONDecoder.DataDecodingStrategy = .base64

    /// Contextual information that `init(from:)` implementations can read from the decoder.
    public var userInfo: [CodingUserInfoKey: any Sendable] = [:]

    /// Creates a decoder with the default strategies.
    public init() {}

    /// Decodes the payload of a JWT as the given type.
    ///
    /// - Parameters:
    ///   - type: The type of the payload.
    ///   - token: A JWS compact serialization, without a `Bearer ` prefix or whitespace.
    /// - Returns: The decoded payload. It's untrusted until you verify the token's signature.
    /// - Throws: ``JWTDecodingError`` if the token is malformed or the payload doesn't
    ///   match `type`.
    public func decode<Payload: Decodable>(
        _ type: Payload.Type,
        from token: String
    ) throws(JWTDecodingError) -> Payload {
        let segments = try Segments(token)
        return try decode(type, from: segments.payload, segment: .payload)
    }

    /// Decodes the header of a JWT as the given type.
    ///
    /// Use this to read header parameters such as `kid` before you verify the token.
    ///
    /// ```swift
    /// let header = try JWTDecoder().decodeHeader(JWTHeader.self, from: token)
    /// ```
    ///
    /// - Parameters:
    ///   - type: The type of the header, such as ``JWTHeader``.
    ///   - token: A JWS compact serialization, without a `Bearer ` prefix or whitespace.
    /// - Returns: The decoded header. It's untrusted until you verify the token's signature.
    /// - Throws: ``JWTDecodingError`` if the token is malformed or the header doesn't
    ///   match `type`.
    public func decodeHeader<Header: Decodable>(
        _ type: Header.Type,
        from token: String
    ) throws(JWTDecodingError) -> Header {
        let segments = try Segments(token)
        return try decode(type, from: segments.header, segment: .header)
    }

    /// Decodes the header and payload of a JWT, and extracts the signature and signing input.
    ///
    /// ```swift
    /// let jwt = try JWTDecoder().decode(header: JWTHeader.self, payload: Claims.self, from: token)
    /// ```
    ///
    /// - Parameters:
    ///   - header: The type of the header, such as ``JWTHeader``.
    ///   - payload: The type of the payload.
    ///   - token: A JWS compact serialization, without a `Bearer ` prefix or whitespace.
    /// - Returns: The decoded token. Its contents are untrusted until you verify
    ///   ``JWT/signature`` over ``JWT/signingInput``.
    /// - Throws: ``JWTDecodingError`` if the token is malformed or the header or payload
    ///   doesn't match its type.
    public func decode<Header: Decodable, Payload: Decodable>(
        header: Header.Type,
        payload: Payload.Type,
        from token: String
    ) throws(JWTDecodingError) -> JWT<Header, Payload> {
        let segments = try Segments(token)
        return JWT(
            header: try decode(header, from: segments.header, segment: .header),
            payload: try decode(payload, from: segments.payload, segment: .payload),
            signature: segments.signature,
            signingInput: segments.signingInput
        )
    }

    private func decode<Value: Decodable>(
        _ type: Value.Type,
        from json: Data,
        segment: JWTDecodingError.Segment
    ) throws(JWTDecodingError) -> Value {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = keyDecodingStrategy
        decoder.dateDecodingStrategy = dateDecodingStrategy
        decoder.dataDecodingStrategy = dataDecodingStrategy
        decoder.userInfo = userInfo
        do {
            return try decoder.decode(type, from: json)
        } catch {
            throw .decodingFailed(segment, underlyingError: error)
        }
    }
}

/// The validated, base64url decoded segments of a JWS compact serialization.
private struct Segments {
    let header: Data
    let payload: Data
    let signature: Data
    let signingInput: Data

    init(_ token: String) throws(JWTDecodingError) {
        let parts = token.utf8.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false)
        guard parts.count == 3 else { throw .malformedToken }

        guard let header = Base64URL.decode(parts[0]) else { throw .invalidBase64URL(.header) }
        guard let payload = Base64URL.decode(parts[1]) else { throw .invalidBase64URL(.payload) }
        guard let signature = Base64URL.decode(parts[2]) else { throw .invalidBase64URL(.signature) }
        guard JSONObject.isValid(header) else { throw .invalidJSON(.header) }
        guard JSONObject.isValid(payload) else { throw .invalidJSON(.payload) }

        self.header = header
        self.payload = payload
        self.signature = signature
        signingInput = Data(token.utf8[..<parts[1].endIndex])
    }
}
