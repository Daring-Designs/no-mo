import AppKit
import SwiftUI

@main
enum Launcher {
    static func main() {
        let arguments = CommandLine.arguments
        var vendor = Vendor.mosyle
        if let flag = arguments.firstIndex(of: "--match"), arguments.count > flag + 1 {
            vendor = Vendor.custom(arguments[flag + 1])
        }

        if arguments.contains("--help") {
            print("No-Mo: shows whether Mosyle manages this Mac and what its software is doing. Read-only.\n\n  (no options)     open the window\n  --text           print the report and exit\n  --json           print the report as JSON and exit\n  --match <word>   scan for other software by name, to test the scanner")
            return
        }
        if arguments.contains("--json") {
            print(Scanner(vendor: vendor).scan().json)
            return
        }
        if arguments.contains("--text") {
            print(Scanner(vendor: vendor).scan().text)
            return
        }

        ScanModel.vendor = vendor
        NoMoApp.main()
    }
}

@MainActor
final class ScanModel: ObservableObject {
    static var vendor = Vendor.mosyle

    @Published var report: Report?
    @Published var scanning = false

    func scan() {
        guard !scanning else { return }
        scanning = true
        let vendor = Self.vendor
        Task.detached(priority: .userInitiated) {
            let report = Scanner(vendor: vendor).scan()
            await MainActor.run {
                self.report = report
                self.scanning = false
            }
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

struct NoMoApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = ScanModel()

    var body: some Scene {
        WindowGroup("No-Mo") {
            ContentView(model: model)
                .frame(minWidth: 560, idealWidth: 680, minHeight: 520, idealHeight: 760)
                .onAppear { model.scan() }
        }
        .commands {
            CommandGroup(replacing: .newItem) {}
        }
    }
}

struct ContentView: View {
    @ObservedObject var model: ScanModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if let report = model.report {
                    VerdictView(report: report)
                    ForEach(report.sections) { section in
                        SectionView(section: section)
                    }
                    Text("No-Mo only reads. It does not stop, change or remove anything, and it sends nothing anywhere.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ProgressView("Looking around this Mac…")
                        .frame(maxWidth: .infinity, minHeight: 300)
                }
            }
            .padding(20)
        }
        .toolbar {
            ToolbarItemGroup {
                if model.scanning {
                    ProgressView().controlSize(.small)
                }
                Button("Copy report") {
                    guard let report = model.report else { return }
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(report.text, forType: .string)
                }
                .disabled(model.report == nil)
                Button("Scan again") { model.scan() }
                    .disabled(model.scanning)
            }
        }
    }
}

struct VerdictView: View {
    let report: Report

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: report.found ? "eye.trianglebadge.exclamationmark.fill" : report.managed ? "questionmark.circle.fill" : "checkmark.seal.fill")
                .font(.system(size: 40))
                .foregroundStyle(report.found ? Color.orange : report.managed ? Color.gray : Color.green)
            VStack(alignment: .leading, spacing: 6) {
                Text(report.headline)
                    .font(.title2.weight(.semibold))
                Text(report.explanation)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Text("\(report.machine), \(report.generated.formatted(date: .abbreviated, time: .shortened))")
                    .font(.footnote)
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(.bottom, 4)
    }
}

struct SectionView: View {
    let section: ReportSection

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Image(systemName: symbol)
                        .foregroundStyle(tint)
                    Text(section.title)
                        .font(.headline)
                    Spacer()
                }
                Text(section.summary)
                    .fixedSize(horizontal: false, vertical: true)
                ForEach(section.items) { item in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.title)
                            .font(.system(.callout, design: .monospaced))
                            .textSelection(.enabled)
                        ForEach(item.details, id: \.self) { detail in
                            Text(detail)
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                    }
                    .padding(.top, 2)
                }
                if let note = section.note {
                    Text(note)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
    }

    private var symbol: String {
        switch section.status {
        case .found: return "exclamationmark.circle.fill"
        case .clear: return "checkmark.circle.fill"
        case .limited: return "lock.circle.fill"
        case .info: return "info.circle.fill"
        }
    }

    private var tint: Color {
        switch section.status {
        case .found: return .orange
        case .clear: return .green
        case .limited: return .gray
        case .info: return .blue
        }
    }
}
