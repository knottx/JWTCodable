//
//  JSONObject.swift
//  JWTCodable
//
//  Copyright © 2021 knottx. All rights reserved.
//

import Foundation

/// Validation of the JSON objects in a JWT's header and payload segments.
enum JSONObject {
    /// Returns whether `data` is a UTF-8 encoded JSON object without duplicate member names.
    ///
    /// RFC 7519 §7.2 requires the header and payload to be "a completely valid JSON object".
    /// `JSONDecoder` can't check that: it skips values that the decoded type doesn't read,
    /// and accepts other encodings than UTF-8. This validator follows the RFC 8259 grammar
    /// exactly, with no extensions.
    ///
    /// RFC 7515 §4 and RFC 7519 §4 require rejecting duplicate header parameter and claim
    /// names, or keeping the last one. `JSONDecoder` keeps the first, so duplicate member
    /// names of the top-level object are rejected. Names count as duplicates when they're
    /// equal as Swift strings, which is how `JSONDecoder` matches keys.
    static func isValid(_ data: Data) -> Bool {
        let bytes = Array(data)
        guard isValidUTF8(bytes) else { return false }
        var parser = Parser(bytes: bytes)
        return parser.parseDocument()
    }

    private static func isValidUTF8(_ bytes: [UInt8]) -> Bool {
        var iterator = bytes.makeIterator()
        var codec = UTF8()
        while true {
            switch codec.decode(&iterator) {
            case .scalarValue: continue
            case .emptyInput: return true
            case .error: return false
            }
        }
    }

    /// A recursive descent parser for the RFC 8259 grammar over validated UTF-8 bytes.
    private struct Parser {
        /// The maximum nesting depth of objects and arrays.
        static let maximumDepth = 512

        let bytes: [UInt8]
        var index = 0

        init(bytes: [UInt8]) {
            self.bytes = bytes
        }

        mutating func parseDocument() -> Bool {
            skipWhitespace()
            guard peek() == UInt8(ascii: "{"), parseObject(depth: 1, checksDuplicateNames: true) else {
                return false
            }
            skipWhitespace()
            return index == bytes.count
        }

        private mutating func parseValue(depth: Int) -> Bool {
            guard let byte = peek() else { return false }
            return switch byte {
            case UInt8(ascii: "{"):
                parseObject(depth: depth, checksDuplicateNames: false)
            case UInt8(ascii: "["):
                parseArray(depth: depth)
            case UInt8(ascii: "\""):
                parseString(decoding: false) != nil
            case UInt8(ascii: "-"), UInt8(ascii: "0")...UInt8(ascii: "9"):
                parseNumber()
            case UInt8(ascii: "t"):
                parseLiteral("true")
            case UInt8(ascii: "f"):
                parseLiteral("false")
            case UInt8(ascii: "n"):
                parseLiteral("null")
            default:
                false
            }
        }

        private mutating func parseObject(depth: Int, checksDuplicateNames: Bool) -> Bool {
            guard depth <= Self.maximumDepth else { return false }
            index += 1
            skipWhitespace()
            if consume(UInt8(ascii: "}")) { return true }

            var names = Set<String>()
            while true {
                skipWhitespace()
                guard peek() == UInt8(ascii: "\""), let name = parseString(decoding: checksDuplicateNames) else {
                    return false
                }
                if checksDuplicateNames, !names.insert(name).inserted { return false }
                skipWhitespace()
                guard consume(UInt8(ascii: ":")) else { return false }
                skipWhitespace()
                guard parseValue(depth: depth + 1) else { return false }
                skipWhitespace()
                if consume(UInt8(ascii: ",")) { continue }
                return consume(UInt8(ascii: "}"))
            }
        }

        private mutating func parseArray(depth: Int) -> Bool {
            guard depth <= Self.maximumDepth else { return false }
            index += 1
            skipWhitespace()
            if consume(UInt8(ascii: "]")) { return true }

            while true {
                skipWhitespace()
                guard parseValue(depth: depth + 1) else { return false }
                skipWhitespace()
                if consume(UInt8(ascii: ",")) { continue }
                return consume(UInt8(ascii: "]"))
            }
        }

        /// Parses a string literal and, if `decoding` is true, returns its value.
        ///
        /// Returns `nil` if the literal is invalid, and an empty string if it's valid
        /// but `decoding` is false.
        private mutating func parseString(decoding: Bool) -> String? {
            index += 1
            var value = [UInt8]()
            while let byte = next() {
                switch byte {
                case UInt8(ascii: "\""):
                    return decoding ? String(decoding: value, as: UTF8.self) : ""
                case UInt8(ascii: "\\"):
                    guard let scalar = parseEscapeSequence() else { return nil }
                    if decoding { value.append(contentsOf: scalar.utf8) }
                case 0x00..<0x20:
                    return nil
                default:
                    if decoding { value.append(byte) }
                }
            }
            return nil
        }

        /// Parses the escape sequence after a backslash.
        private mutating func parseEscapeSequence() -> Unicode.Scalar? {
            switch next() {
            case UInt8(ascii: "\""): "\""
            case UInt8(ascii: "\\"): "\\"
            case UInt8(ascii: "/"): "/"
            case UInt8(ascii: "b"): "\u{08}"
            case UInt8(ascii: "f"): "\u{0C}"
            case UInt8(ascii: "n"): "\n"
            case UInt8(ascii: "r"): "\r"
            case UInt8(ascii: "t"): "\t"
            case UInt8(ascii: "u"): parseUnicodeEscape()
            default: nil
            }
        }

        /// Parses `XXXX` after `\u`, and the low surrogate escape that must follow a high one.
        ///
        /// Unpaired surrogates are rejected because they don't represent a Unicode scalar.
        private mutating func parseUnicodeEscape() -> Unicode.Scalar? {
            guard let unit = parseHexCodeUnit() else { return nil }
            switch unit {
            case 0xD800...0xDBFF:
                guard consume(UInt8(ascii: "\\")), consume(UInt8(ascii: "u")),
                      let low = parseHexCodeUnit(), (0xDC00...0xDFFF).contains(low)
                else { return nil }
                return Unicode.Scalar(0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00))
            case 0xDC00...0xDFFF:
                return nil
            default:
                return Unicode.Scalar(unit)
            }
        }

        private mutating func parseHexCodeUnit() -> UInt32? {
            var unit: UInt32 = 0
            for _ in 0..<4 {
                guard let byte = next() else { return nil }
                let digit: UInt8
                switch byte {
                case UInt8(ascii: "0")...UInt8(ascii: "9"): digit = byte - UInt8(ascii: "0")
                case UInt8(ascii: "a")...UInt8(ascii: "f"): digit = byte - UInt8(ascii: "a") + 10
                case UInt8(ascii: "A")...UInt8(ascii: "F"): digit = byte - UInt8(ascii: "A") + 10
                default: return nil
                }
                unit = unit << 4 | UInt32(digit)
            }
            return unit
        }

        /// Parses `-? (0 | [1-9][0-9]*) (\.[0-9]+)? ([eE][+-]?[0-9]+)?`.
        private mutating func parseNumber() -> Bool {
            _ = consume(UInt8(ascii: "-"))
            if !consume(UInt8(ascii: "0")) {
                guard let first = peek(), (UInt8(ascii: "1")...UInt8(ascii: "9")).contains(first) else { return false }
                skipDigits()
            }
            if consume(UInt8(ascii: ".")) {
                guard skipDigits() else { return false }
            }
            if consume(UInt8(ascii: "e")) || consume(UInt8(ascii: "E")) {
                if !consume(UInt8(ascii: "+")) { _ = consume(UInt8(ascii: "-")) }
                guard skipDigits() else { return false }
            }
            return true
        }

        /// Skips decimal digits and returns whether there was at least one.
        @discardableResult
        private mutating func skipDigits() -> Bool {
            let start = index
            while let byte = peek(), (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte) {
                index += 1
            }
            return index > start
        }

        private mutating func parseLiteral(_ literal: StaticString) -> Bool {
            let count = literal.utf8CodeUnitCount
            guard index + count <= bytes.count else { return false }
            let matches = literal.withUTF8Buffer { bytes[index..<(index + count)].elementsEqual($0) }
            if matches { index += count }
            return matches
        }

        private mutating func skipWhitespace() {
            while let byte = peek(), byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D {
                index += 1
            }
        }

        private func peek() -> UInt8? {
            index < bytes.count ? bytes[index] : nil
        }

        private mutating func next() -> UInt8? {
            guard index < bytes.count else { return nil }
            defer { index += 1 }
            return bytes[index]
        }

        private mutating func consume(_ byte: UInt8) -> Bool {
            guard peek() == byte else { return false }
            index += 1
            return true
        }
    }
}
