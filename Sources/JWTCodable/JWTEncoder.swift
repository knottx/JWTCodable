//
//  JWTEncoder.swift
//  JWTCodable
//
//  Created by Visarut Tippun on 6/4/21.
//  Copyright © 2021 knottx. All rights reserved.
//

public import Foundation

/// Encodes a header and payload as a JWS compact serialization.
///
/// The encoder doesn't implement any cryptography. To sign a token, pass a closure that
/// computes the signature over the signing input, for example with CryptoKit:
///
/// ```swift
/// let token = try JWTEncoder().encode(header: JWTHeader(alg: .hs256), payload: claims) { signingInput in
///     Data(HMAC<SHA256>.authenticationCode(for: signingInput, using: key))
/// }
/// ```
///
/// JSON keys are sorted and slashes aren't escaped, so the same header and payload
/// always produce the same token.
public struct JWTEncoder: Sendable {
    /// The strategy for encoding JSON keys in the header and payload.
    ///
    /// The default is `.useDefaultKeys`.
    public var keyEncodingStrategy: JSONEncoder.KeyEncodingStrategy = .useDefaultKeys

    /// The strategy for encoding `Date` values in the header and payload.
    ///
    /// The default is `.secondsSince1970`, which matches the NumericDate format of the
    /// `exp`, `nbf`, and `iat` claims. ``JWTRegisteredClaims`` always encodes those claims
    /// as NumericDate values, whatever this strategy is.
    public var dateEncodingStrategy: JSONEncoder.DateEncodingStrategy = .secondsSince1970

    /// The strategy for encoding `Data` values in the header and payload.
    ///
    /// The default is `.base64`.
    public var dataEncodingStrategy: JSONEncoder.DataEncodingStrategy = .base64

    /// Contextual information that `encode(to:)` implementations can read from the encoder.
    public var userInfo: [CodingUserInfoKey: any Sendable] = [:]

    /// Creates an encoder with the default strategies.
    public init() {}

    /// Encodes a header and payload, and appends the signature computed by a closure.
    ///
    /// The header and payload must encode as JSON objects.
    ///
    /// - Parameters:
    ///   - header: The JOSE header, such as a ``JWTHeader``.
    ///   - payload: The claims set.
    ///   - signature: A closure that returns the signature of its argument, the signing
    ///     input: `BASE64URL(header) || '.' || BASE64URL(payload)` as ASCII bytes.
    ///     Return the raw signature bytes; the encoder base64url encodes them. For ECDSA,
    ///     return the fixed-size `R || S` form (RFC 7518 §3.4), such as CryptoKit's
    ///     `rawRepresentation`, not DER. The default returns no bytes, which produces
    ///     an Unsecured JWT (RFC 7519 §6); its header's `alg` should be `"none"`.
    /// - Returns: The token: `BASE64URL(header) || '.' || BASE64URL(payload) || '.' || BASE64URL(signature)`.
    /// - Throws: ``JWTEncodingError`` if the header or payload can't be encoded as a JSON
    ///   object, or if `signature` throws.
    public func encode<Header: Encodable, Payload: Encodable>(
        header: Header,
        payload: Payload,
        signature: (_ signingInput: Data) throws -> Data = { _ in Data() }
    ) throws(JWTEncodingError) -> String {
        let headerJSON: Data
        do {
            headerJSON = try encodeObject(header)
        } catch {
            throw .invalidHeader(underlyingError: error)
        }

        let payloadJSON: Data
        do {
            payloadJSON = try encodeObject(payload)
        } catch {
            throw .invalidPayload(underlyingError: error)
        }

        let signingInput = Base64URL.encode(headerJSON) + "." + Base64URL.encode(payloadJSON)
        let signatureBytes: Data
        do {
            signatureBytes = try signature(Data(signingInput.utf8))
        } catch {
            throw .signingFailed(underlyingError: error)
        }
        return signingInput + "." + Base64URL.encode(signatureBytes)
    }

    private func encodeObject(_ value: some Encodable) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        encoder.keyEncodingStrategy = keyEncodingStrategy
        encoder.dateEncodingStrategy = dateEncodingStrategy
        encoder.dataEncodingStrategy = dataEncodingStrategy
        encoder.userInfo = userInfo

        let json = try encoder.encode(value)
        guard json.first == UInt8(ascii: "{") else {
            throw EncodingError.invalidValue(
                value,
                EncodingError.Context(codingPath: [], debugDescription: "The value didn't encode as a JSON object.")
            )
        }
        return json
    }
}
