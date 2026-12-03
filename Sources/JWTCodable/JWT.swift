//
//  JWT.swift
//  JWTCodable
//
//  Created by Visarut Tippun on 6/4/21.
//  Copyright © 2021 knottx. All rights reserved.
//

public import Foundation

/// A decoded JWT: its header, payload, and the raw material needed to verify its signature.
///
/// Get one from ``JWTDecoder/decode(header:payload:from:)``.
///
/// - Important: Decoding doesn't verify the signature. Until you verify ``signature``
///   over ``signingInput`` with a key you trust, ``header`` and ``payload`` are untrusted.
public struct JWT<Header, Payload> {
    /// The decoded JOSE header.
    public let header: Header

    /// The decoded payload (the JWT claims set).
    public let payload: Payload

    /// The signature bytes, base64url decoded. Empty for an Unsecured JWT.
    public let signature: Data

    /// The bytes the signature covers: the ASCII encoded header and payload segments,
    /// exactly as they appear in the token, joined by a period (RFC 7515 §5.2).
    public let signingInput: Data
}

extension JWT: Sendable where Header: Sendable, Payload: Sendable {}
extension JWT: Equatable where Header: Equatable, Payload: Equatable {}
extension JWT: Hashable where Header: Hashable, Payload: Hashable {}
