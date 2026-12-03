//
//  JWTDecodingError.swift
//  JWTCodable
//
//  Created by Visarut Tippun on 6/4/21.
//  Copyright © 2021 knottx. All rights reserved.
//

public import Foundation

/// An error that occurs while decoding a JWT.
///
/// Descriptions name the failing segment and, for decoding failures, the coding path.
/// They never include the token or values from it, so they're safe to log. The
/// underlying error of ``decodingFailed(_:underlyingError:)`` can include decoded values;
/// treat it as sensitive.
public enum JWTDecodingError: Error, Sendable {
    /// A segment of a JWS compact serialization.
    public enum Segment: Hashable, Sendable {
        /// The first segment: the JOSE header.
        case header
        /// The second segment: the payload (the JWT claims set).
        case payload
        /// The third segment: the signature.
        case signature
    }

    /// The token doesn't consist of exactly three segments separated by periods.
    ///
    /// Encrypted tokens (JWE, five segments) and strings with a `Bearer ` prefix fail
    /// here or with ``invalidBase64URL(_:)``.
    case malformedToken

    /// The segment isn't valid unpadded base64url (RFC 7515 §2).
    case invalidBase64URL(Segment)

    /// The header or payload isn't a UTF-8 encoded JSON object.
    case invalidJSON(Segment)

    /// The header or payload is a JSON object, but it couldn't be decoded as the requested type.
    ///
    /// The underlying error is usually a `DecodingError`, or an error thrown by the type's
    /// `init(from:)`.
    case decodingFailed(Segment, underlyingError: any Error)
}

extension JWTDecodingError: CustomStringConvertible, LocalizedError {
    /// A description of the error that doesn't include the token or values from it.
    public var description: String {
        switch self {
        case .malformedToken:
            "The token isn't a JWS compact serialization: three base64url segments separated by periods."
        case .invalidBase64URL(let segment):
            "The JWT \(segment.name) isn't valid unpadded base64url."
        case .invalidJSON(let segment):
            "The JWT \(segment.name) isn't a UTF-8 encoded JSON object."
        case .decodingFailed(let segment, let error):
            "The JWT \(segment.name) couldn't be decoded: \(redactedDescription(of: error))."
        }
    }

    /// The same text as ``description``.
    public var errorDescription: String? { description }
}

extension JWTDecodingError.Segment {
    var name: String {
        switch self {
        case .header: "header"
        case .payload: "payload"
        case .signature: "signature"
        }
    }
}

/// Describes a coding error by its kind and coding path, without values from the data.
func redactedDescription(of error: any Error) -> String {
    switch error {
    case let error as DecodingError:
        switch error {
        case .keyNotFound(let key, let context):
            "no value for key \(path(context.codingPath + [key]))"
        case .valueNotFound(let type, let context):
            "expected \(type) but found null or no value at \(path(context.codingPath))"
        case .typeMismatch(let type, let context):
            "expected \(type) at \(path(context.codingPath))"
        case .dataCorrupted(let context):
            "invalid value at \(path(context.codingPath))"
        @unknown default:
            "decoding error"
        }
    case let error as EncodingError:
        switch error {
        case .invalidValue(_, let context):
            "invalid value at \(path(context.codingPath))"
        @unknown default:
            "encoding error"
        }
    default:
        "\(type(of: error)) was thrown"
    }
}

private func path(_ codingPath: [any CodingKey]) -> String {
    codingPath.isEmpty ? "the top level" : "'\(codingPath.map(\.stringValue).joined(separator: "."))'"
}
