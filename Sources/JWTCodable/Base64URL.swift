//
//  Base64URL.swift
//  JWTCodable
//
//  Copyright © 2021 knottx. All rights reserved.
//

import Foundation

/// Base64url encoding without padding, as required by RFC 7515 §2 and RFC 4648 §5.
enum Base64URL {
    /// Returns the unpadded base64url encoding of `data`.
    static func encode(_ data: Data) -> String {
        let bytes = data.base64EncodedData().compactMap { byte -> UInt8? in
            switch byte {
            case UInt8(ascii: "+"): UInt8(ascii: "-")
            case UInt8(ascii: "/"): UInt8(ascii: "_")
            case UInt8(ascii: "="): nil
            default: byte
            }
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    /// Decodes an unpadded base64url string.
    ///
    /// Returns `nil` unless `encoded` is the canonical encoding of some bytes. Characters
    /// outside the base64url alphabet are rejected, including `=` padding, whitespace,
    /// and the standard base64 characters `+` and `/`. Encodings with non-zero padding
    /// bits are rejected as well (RFC 4648 §3.5), so a byte sequence has exactly one
    /// accepted encoding.
    static func decode(_ encoded: some Collection<UInt8>) -> Data? {
        var base64 = [UInt8]()
        base64.reserveCapacity(encoded.count + 3)
        for byte in encoded {
            switch byte {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"),
                 UInt8(ascii: "a")...UInt8(ascii: "z"),
                 UInt8(ascii: "0")...UInt8(ascii: "9"):
                base64.append(byte)
            case UInt8(ascii: "-"):
                base64.append(UInt8(ascii: "+"))
            case UInt8(ascii: "_"):
                base64.append(UInt8(ascii: "/"))
            default:
                return nil
            }
        }
        base64.append(contentsOf: repeatElement(UInt8(ascii: "="), count: (4 - base64.count % 4) % 4))

        guard let data = Data(base64Encoded: Data(base64)),
              encode(data).utf8.elementsEqual(encoded)
        else { return nil }
        return data
    }
}
