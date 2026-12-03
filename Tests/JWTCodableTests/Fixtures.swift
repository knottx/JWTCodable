import Foundation
import JWTCodable

/// Synthetic tokens and helpers shared by the test suites.
///
/// Every token here is either built from literal JSON in the tests or taken from the
/// examples in RFC 7515 and RFC 7519. None of them are real credentials.
enum Fixture {
    /// The HS256 example from RFC 7515 Appendix A.1, also used in RFC 7519 §3.1.
    ///
    /// Header: `{"typ":"JWT",\r\n "alg":"HS256"}`.
    /// Payload: `{"iss":"joe",\r\n "exp":1300819380,\r\n "http://example.com/is_root":true}`.
    static let rfc7515HS256 = """
        eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9\
        .eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ\
        .dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
        """

    /// The symmetric key from RFC 7515 Appendix A.1, base64url encoded.
    static let rfc7515HS256Key = "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"

    /// The Unsecured JWT example from RFC 7519 §6.1: `alg` is `none` and the signature is empty.
    static let rfc7519Unsecured = """
        eyJhbGciOiJub25lIn0\
        .eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ\
        .
        """

    /// A minimal valid header segment: `{"alg":"none"}`.
    static let header = base64URL(#"{"alg":"none"}"#)

    /// A minimal valid payload segment: `{"sub":"1"}`.
    static let payload = base64URL(#"{"sub":"1"}"#)

    /// Builds a token from literal JSON. The signature segment is used as is.
    static func token(header: String = #"{"alg":"none"}"#, payload: String, signature: String = "") -> String {
        "\(base64URL(header)).\(base64URL(payload)).\(signature)"
    }

    /// Builds a token from raw segment bytes.
    static func token(headerBytes: [UInt8], payloadBytes: [UInt8]) -> String {
        "\(base64URL(Data(headerBytes))).\(base64URL(Data(payloadBytes)))."
    }

    /// Unpadded base64url, implemented independently of the library.
    static func base64URL(_ string: String) -> String {
        base64URL(Data(string.utf8))
    }

    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Decodes unpadded base64url, implemented independently of the library.
    static func data(base64URL string: some StringProtocol) -> Data? {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        return Data(base64Encoded: base64)
    }

    /// The segments of a token.
    static func segments(_ token: String) -> [Substring] {
        token.split(separator: ".", omittingEmptySubsequences: false)
    }
}

/// An equatable summary of ``JWTDecodingError``, for comparing expected failures.
enum DecodingFailure: Hashable, Sendable {
    case malformedToken
    case invalidBase64URL(JWTDecodingError.Segment)
    case invalidJSON(JWTDecodingError.Segment)
    case decodingFailed(JWTDecodingError.Segment)
}

extension JWTDecodingError {
    var failure: DecodingFailure {
        switch self {
        case .malformedToken: .malformedToken
        case .invalidBase64URL(let segment): .invalidBase64URL(segment)
        case .invalidJSON(let segment): .invalidJSON(segment)
        case .decodingFailed(let segment, _): .decodingFailed(segment)
        }
    }

    var underlyingDecodingError: DecodingError? {
        guard case .decodingFailed(_, let error) = self else { return nil }
        return error as? DecodingError
    }
}

/// Returns the error of type `E` that `body` throws, or `nil` if it doesn't throw one.
///
/// Use with `#require` to inspect an error. `#require(throws:)` returns the error only
/// since Swift 6.1, and the package supports Swift 6.0.
func thrownError<E: Error, T>(_ type: E.Type, _ body: () throws -> T) -> E? {
    do {
        _ = try body()
        return nil
    } catch let error as E {
        return error
    } catch {
        return nil
    }
}

extension DecodingError {
    /// The coding path of the error, including the missing key for `keyNotFound`.
    var path: String {
        switch self {
        case .keyNotFound(let key, let context):
            (context.codingPath + [key]).map(\.stringValue).joined(separator: ".")
        case .valueNotFound(_, let context), .typeMismatch(_, let context), .dataCorrupted(let context):
            context.codingPath.map(\.stringValue).joined(separator: ".")
        @unknown default:
            ""
        }
    }

    var isKeyNotFound: Bool {
        if case .keyNotFound = self { true } else { false }
    }

    var isTypeMismatch: Bool {
        if case .typeMismatch = self { true } else { false }
    }

    var isValueNotFound: Bool {
        if case .valueNotFound = self { true } else { false }
    }
}
