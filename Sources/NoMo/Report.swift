import Foundation

enum Status: String, Encodable {
    case found
    case clear
    case limited
    case info

    var mark: String {
        switch self {
        case .found: return "[FOUND]"
        case .clear: return "[clear]"
        case .limited: return "[can't see]"
        case .info: return "[info]"
        }
    }
}

struct Item: Encodable, Identifiable {
    let id = UUID()
    let title: String
    var details: [String] = []

    enum CodingKeys: String, CodingKey {
        case title, details
    }
}

struct ReportSection: Encodable, Identifiable {
    let id = UUID()
    let title: String
    var status: Status
    var summary: String
    var items: [Item] = []
    var note: String?

    enum CodingKeys: String, CodingKey {
        case title, status, summary, items, note
    }
}

struct Report: Encodable {
    let generated: Date
    let machine: String
    let vendor: String
    let found: Bool
    let managed: Bool
    let headline: String
    let explanation: String
    let sections: [ReportSection]

    var text: String {
        var lines = [
            "No-Mo report",
            "\(machine), \(generated.formatted(date: .abbreviated, time: .shortened))",
            "",
            headline,
            explanation,
        ]
        for section in sections {
            lines.append("")
            lines.append("\(section.status.mark) \(section.title): \(section.summary)")
            for item in section.items {
                lines.append("  - \(item.title)")
                lines.append(contentsOf: item.details.map { "      \($0)" })
            }
            if let note = section.note {
                lines.append("  Note: \(note)")
            }
        }
        return lines.joined(separator: "\n")
    }

    var json: String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(self) else { return "{}" }
        return String(decoding: data, as: UTF8.self)
    }
}
