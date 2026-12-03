//
//  JWTEncodingError.swift
//  JWTCodable
//
//  Copyright © 2021 knottx. All rights reserved.
//

public import Foundation

/// An error that occurs while encoding a JWT.
///
/// Descriptions never include header or payload values, so they're safe to log.
public enum JWTEncodingError: Error, Sendable {
    /// The header couldn't be encoded as a JSON object.
    ///
    /// The underlying error is an `EncodingError`, or an error thrown by the
    /// header's `encode(to:)`.
    case invalidHeader(underlyingError: any Error)

    /// The payload couldn't be encoded as a JSON object.
    ///
    /// The underlying error is an `EncodingError`, or an error thrown by the
    /// payload's `encode(to:)`.
    case invalidPayload(underlyingError: any Error)

    /// The closure that computes the signature threw an error.
    case signingFailed(underlyingError: any Error)
}

extension JWTEncodingError: CustomStringConvertible, LocalizedError {
    /// A description of the error that doesn't include header or payload values.
    public var description: String {
        switch self {
        case .invalidHeader(let error):
            "The JWT header couldn't be encoded as a JSON object: \(redactedDescription(of: error))."
        case .invalidPayload(let error):
            "The JWT payload couldn't be encoded as a JSON object: \(redactedDescription(of: error))."
        case .signingFailed(let error):
            "The JWT couldn't be signed: \(redactedDescription(of: error))."
        }
    }

    /// The same text as ``description``.
    public var errorDescription: String? { description }
}
