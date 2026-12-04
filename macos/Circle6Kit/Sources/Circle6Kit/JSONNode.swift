import Foundation

/// A row of the generic tree for config and status: label, optional scalar text, optional children.
/// `id` is the path from the root, so expansion state survives a refresh.
public struct JSONNode: Identifiable, Sendable, Equatable {
    public enum Kind: String, Sendable {
        case object, array, string, number, bool, null
    }

    public let id: String
    public let label: String
    public let kind: Kind
    /// Scalar text (strings unquoted); nil for containers.
    public let text: String?
    /// nil for scalars; empty array for an empty container.
    public let children: [JSONNode]?

    /// Short text shown next to the label: the scalar, or a size note for a container.
    public var summary: String {
        if let text { return text }
        let count = children?.count ?? 0
        switch kind {
        case .array: return count == 1 ? "[1 item]" : "[\(count) items]"
        default: return count == 1 ? "{1 key}" : "{\(count) keys}"
        }
    }

    /// Top-level rows of a document: the members of an object, the items of an array, or one row
    /// for a bare scalar.
    public static func roots(of value: JSONValue) -> [JSONNode] {
        switch value {
        case .object, .array:
            return make(value, label: "", path: "").children ?? []
        default:
            return [make(value, label: "value", path: "value")]
        }
    }

    static func make(_ value: JSONValue, label: String, path: String) -> JSONNode {
        switch value {
        case .object(let members):
            var seen: [String: Int] = [:]
            let kids = members.map { member -> JSONNode in
                let n = seen[member.key, default: 0]
                seen[member.key] = n + 1
                let segment = n == 0 ? member.key : "\(member.key)#\(n)"
                return make(member.value, label: member.key, path: path + "/" + segment)
            }
            return JSONNode(id: path, label: label, kind: .object, text: nil, children: kids)
        case .array(let items):
            let kids = items.enumerated().map { index, item in
                make(item, label: "[\(index)]", path: path + "/\(index)")
            }
            return JSONNode(id: path, label: label, kind: .array, text: nil, children: kids)
        case .string(let s):
            return JSONNode(id: path, label: label, kind: .string, text: s, children: nil)
        case .number(let n):
            return JSONNode(id: path, label: label, kind: .number, text: n, children: nil)
        case .bool(let b):
            return JSONNode(id: path, label: label, kind: .bool, text: b ? "true" : "false", children: nil)
        case .null:
            return JSONNode(id: path, label: label, kind: .null, text: "null", children: nil)
        }
    }
}
