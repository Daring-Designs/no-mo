import Foundation

struct RunningProcess {
    let pid: Int32
    let user: String
    let cpu: String
    let memoryMegabytes: Int
    let elapsed: String
    let command: String
    let executable: String

    var name: String {
        URL(fileURLWithPath: executable).lastPathComponent
    }
}

struct SystemExtension {
    let category: String
    let teamID: String
    let bundleID: String
    let name: String
    let state: String

    var isEndpointSecurity: Bool {
        category.contains("endpoint_security")
    }

    var plainCategory: String {
        if isEndpointSecurity {
            return "Endpoint Security: is told about every program that starts and every file that is opened"
        }
        if category.contains("network_extension") {
            return "Network Extension: can see or filter this Mac's network traffic"
        }
        if category.contains("driver_extension") {
            return "Driver extension"
        }
        return category.replacingOccurrences(of: "com.apple.system_extension.", with: "")
    }
}

/// Read-only. Nothing here changes, stops or removes anything.
struct Scanner {
    let vendor: Vendor

    func scan() -> Report {
        let enrollment = enrollmentSection()
        let launchd = launchdSection()
        let installed = installedSection()
        let processes = runningProcesses(programs: launchd.programs)
        let signatures = signatureSection(paths: installed.signable + launchd.programs + processes.map(\.executable))
        let extensions = extensionSection(teamIDs: signatures.teamIDs)
        let profiles = profileSection(enrolled: enrollment.enrolled)
        let privacy = privacySection()
        let matchedAnything = enrollment.vendorServer
            || !launchd.section.items.isEmpty
            || !installed.section.items.isEmpty
            || !processes.isEmpty
            || !extensions.matched.isEmpty
            || profiles.status == .found
            || privacy.status == .found

        var sections = [enrollment.section, profiles, installed.section, launchd.section, extensions.section]
        sections.append(processSection(processes))
        sections.append(networkSection(processes))
        sections.append(privacy)
        sections.append(activitySection(enabled: matchedAnything))
        if matchedAnything {
            sections.append(signatures.section)
        }
        if vendor.name == Vendor.mosyle.name {
            sections.append(leerySection(found: matchedAnything, enrolled: enrollment.enrolled, serverHost: enrollment.serverHost, extensions: extensions.matched))
        }

        let headline: String
        let explanation: String
        if matchedAnything {
            headline = "\(vendor.name) software is on this Mac"
            explanation = "The sections below show what was found, what is running, what it is allowed to do and where it connects."
        } else if enrollment.enrolled, let serverHost = enrollment.serverHost {
            headline = "This Mac is managed, but not by \(vendor.name)"
            explanation = "Its management server is \(serverHost), and nothing with \(vendor.name)'s name on it is installed or running."
        } else if enrollment.enrolled {
            headline = "This Mac is managed, and it isn't clear by whom"
            explanation = "An organisation manages this Mac through MDM. Nothing with \(vendor.name)'s name on it turned up, but that is not proof. To settle it, run sudo profiles show -type enrollment in Terminal and read the ServerURL line."
        } else {
            headline = "No \(vendor.name) software found on this Mac"
            explanation = "This Mac is not enrolled in device management and nothing with \(vendor.name)'s name on it is installed or running."
        }

        return Report(
            generated: Date(),
            machine: Host.current().localizedName ?? "This Mac",
            vendor: vendor.name,
            found: matchedAnything,
            managed: enrollment.enrolled,
            headline: headline,
            explanation: explanation + " Matching is by name and by the developer team that signed the software.",
            sections: sections
        )
    }

    // MARK: Device management

    private func enrollmentSection() -> (section: ReportSection, enrolled: Bool, serverHost: String?, vendorServer: Bool) {
        let result = Shell.run("/usr/bin/profiles", ["status", "-type", "enrollment"])
        let enrollmentLine = result.lines.first { $0.contains("MDM enrollment") } ?? ""
        let enrolled = enrollmentLine.lowercased().contains("yes")

        // The server address ends in a query with a token in it. Only the host goes in the
        // report, so the report is safer to share.
        let serverPrefix = "MDM server:"
        var serverHost: String?
        var items: [Item] = []
        for line in result.lines.map({ $0.trimmingCharacters(in: .whitespaces) }) where !line.isEmpty {
            guard line.hasPrefix(serverPrefix) else {
                items.append(Item(title: line))
                continue
            }
            let address = line.dropFirst(serverPrefix.count).trimmingCharacters(in: .whitespaces)
            serverHost = URLComponents(string: address)?.host
            items.append(Item(title: "\(serverPrefix) \(serverHost ?? "listed, but unreadable")"))
        }
        let vendorServer = serverHost.map(vendor.matches) ?? false

        if result.status != 0 || enrollmentLine.isEmpty {
            return (ReportSection(
                title: "Device management",
                status: .limited,
                summary: "macOS would not say whether this Mac is managed.",
                items: items
            ), false, nil, false)
        }
        if enrolled, vendorServer {
            return (ReportSection(
                title: "Device management",
                status: .found,
                summary: "This Mac is managed by \(vendor.name). Its management server is a \(vendor.name) address, so the organisation can install software and settings on it through \(vendor.name).",
                items: items,
                note: "Only the server's host name is shown. The rest of the address is left out because it carries a token. The host name can still identify the organisation's account, so look it over before sharing this report."
            ), true, serverHost, true)
        }
        if enrolled, serverHost != nil {
            return (ReportSection(
                title: "Device management",
                status: .info,
                summary: "This Mac is enrolled in MDM, so an organisation can install software and settings on it. The management server is not a \(vendor.name) address.",
                items: items
            ), true, serverHost, false)
        }
        if enrolled {
            return (ReportSection(
                title: "Device management",
                status: .info,
                summary: "This Mac is enrolled in MDM, so an organisation can install software and settings on it.",
                items: items,
                note: "This version of macOS did not say which company's server manages the Mac. An administrator can read it in Terminal: sudo profiles show -type enrollment, then the ServerURL line."
            ), true, nil, false)
        }
        return (ReportSection(
            title: "Device management",
            status: .clear,
            summary: "Not enrolled in MDM. \(vendor.name) is installed through MDM enrolment.",
            items: items
        ), false, nil, false)
    }

    // MARK: Configuration profiles

    private func profileSection(enrolled: Bool) -> ReportSection {
        let result = Shell.run("/usr/bin/profiles", ["list"])
        let identifiers = result.lines
            .filter { $0.contains("profileIdentifier:") }
            .compactMap { $0.components(separatedBy: "profileIdentifier:").last?.trimmingCharacters(in: .whitespaces) }
        let matched = identifiers.filter(vendor.matches)
        let adminNote = "Only this user's profiles are visible here. Profiles installed for the whole Mac need an administrator: run sudo profiles list in Terminal, or open System Settings > General > Device Management."

        if !matched.isEmpty {
            return ReportSection(
                title: "Configuration profiles",
                status: .found,
                summary: "\(matched.count) settings profile(s) from \(vendor.name). Profiles are how an organisation enforces settings.",
                items: matched.map { Item(title: $0) },
                note: adminNote
            )
        }
        return ReportSection(
            title: "Configuration profiles",
            status: enrolled ? .limited : .clear,
            summary: identifiers.isEmpty
                ? "No settings profiles are installed for this user."
                : "\(identifiers.count) profile(s) installed for this user, none from \(vendor.name).",
            note: adminNote
        )
    }

    // MARK: Installed files

    private func installedSection() -> (section: ReportSection, signable: [String]) {
        var items: [Item] = []
        var signable: [String] = []
        let files = FileManager.default

        for folder in Places.installed {
            guard let names = try? files.contentsOfDirectory(atPath: folder) else { continue }
            for name in names.sorted() {
                let path = folder + "/" + name
                var bundleID = ""
                if name.hasSuffix(".app"),
                   let info = NSDictionary(contentsOfFile: path + "/Contents/Info.plist") {
                    bundleID = info["CFBundleIdentifier"] as? String ?? ""
                }
                guard vendor.matches(name) || vendor.matches(bundleID) else { continue }
                var details = bundleID.isEmpty ? [] : ["Bundle ID: \(bundleID)"]
                if name.hasSuffix(".plist"),
                   let checkIn = NSDictionary(contentsOfFile: path)?["MacCommandsReplyResultsSuccessDate"] {
                    details.append("Last successful check-in with the management server: \(checkIn)")
                }
                if name.hasSuffix(".plist") {
                    details.append(contentsOf: settingLines(path: path))
                }
                items.append(Item(title: path, details: details))
                if name.hasSuffix(".app") || folder.hasSuffix("PrivilegedHelperTools") || folder.hasSuffix("/bin") {
                    signable.append(path)
                }
            }
        }

        let section = ReportSection(
            title: "Installed files",
            status: items.isEmpty ? .clear : .found,
            summary: items.isEmpty
                ? "Nothing named \(vendor.name) in Applications, Application Support, helper tools, preferences or managed settings."
                : "\(items.count) item(s) with \(vendor.name)'s name.",
            items: items
        )
        return (section, signable)
    }

    /// The setting names in a preferences file. Switches and dates are shown; numbers, text and
    /// nested values are not, because they can hold account or device identifiers.
    private func settingLines(path: String) -> [String] {
        guard var settings = NSDictionary(contentsOfFile: path) as? [String: Any], !settings.isEmpty else { return [] }

        // Mosyle's managed files wrap the real settings as JSON text under "Configuration".
        // Unwrap it so the setting names inside are listed; the wrapper's own keys say nothing.
        if let wrapped = settings["Configuration"] as? String {
            let wrapperKeys: Set<String> = ["Configuration", "CreationDate", "Hash", "PayloadUUID"]
            if let inner = Self.jsonObject(from: wrapped) {
                settings = inner
            } else if wrapperKeys.isSuperset(of: settings.keys) {
                // Seen on a Mosyle-managed Mac: a 16-byte base64 value, "::", then base64 data,
                // which is the shape of an encryption nonce followed by ciphertext.
                let parts = wrapped.components(separatedBy: "::")
                let looksEncrypted = parts.count == 2 && Data(base64Encoded: parts[0])?.count == 16
                return [looksEncrypted
                    ? "Settings are encrypted, so they can't be read here"
                    : "Settings are stored in a form that can't be read here"]
            }
        }
        // Window positions and the like, not settings anyone chose.
        settings = settings.filter { !$0.key.hasPrefix("NS") }
        guard !settings.isEmpty else { return [] }

        let limit = 30
        var lines = settings.keys.sorted().prefix(limit).map { key -> String in
            let value = settings[key]
            if let number = value as? NSNumber {
                if CFGetTypeID(number) == CFBooleanGetTypeID() {
                    return "Setting: \(key) = \(number.boolValue ? "on" : "off")"
                }
                return "Setting: \(key) = (a number, not shown)"
            }
            if let date = value as? Date {
                return "Setting: \(key) = \(date.formatted(date: .abbreviated, time: .shortened))"
            }
            if value is String { return "Setting: \(key) = (text, not shown)" }
            if value is [Any] { return "Setting: \(key) = (a list, not shown)" }
            return "Setting: \(key) = (a group of settings, not shown)"
        }
        if settings.count > limit {
            lines.append("and \(settings.count - limit) more setting(s)")
        }
        return lines
    }

    /// Reads text as a JSON object, either directly or after base64 decoding.
    private static func jsonObject(from text: String) -> [String: Any]? {
        var candidates = [Data(text.utf8)]
        if let decoded = Data(base64Encoded: text.trimmingCharacters(in: .whitespacesAndNewlines)) {
            candidates.append(decoded)
        }
        for candidate in candidates {
            if let object = try? JSONSerialization.jsonObject(with: candidate) as? [String: Any] {
                return object
            }
        }
        return nil
    }

    // MARK: Background items

    private func launchdSection() -> (section: ReportSection, programs: [String]) {
        var items: [Item] = []
        var programs: [String] = []
        let files = FileManager.default

        for folder in Places.launchd {
            guard let names = try? files.contentsOfDirectory(atPath: folder) else { continue }
            for name in names.sorted() where name.hasSuffix(".plist") {
                let path = folder + "/" + name
                let job = NSDictionary(contentsOfFile: path)
                let label = job?["Label"] as? String ?? ""
                let arguments = job?["ProgramArguments"] as? [String] ?? []
                let program = job?["Program"] as? String ?? arguments.first ?? ""
                guard vendor.matches(name) || vendor.matches(label) || vendor.matches(program) else { continue }

                var details = ["File: \(path)"]
                if !program.isEmpty {
                    details.append("Runs: \(program)")
                    programs.append(program)
                }
                if folder == "/Library/LaunchDaemons" {
                    details.append("Runs as root, for every user")
                }
                if job?["RunAtLoad"] as? Bool == true {
                    details.append("Starts by itself at boot or login")
                }
                if job?["KeepAlive"] != nil {
                    details.append("macOS restarts it if it quits")
                }
                items.append(Item(title: label.isEmpty ? name : label, details: details))
            }
        }

        let section = ReportSection(
            title: "Background items",
            status: items.isEmpty ? .clear : .found,
            summary: items.isEmpty
                ? "No \(vendor.name) launch daemons or agents."
                : "\(items.count) background item(s) set to run without being opened.",
            items: items
        )
        return (section, programs)
    }

    // MARK: System extensions

    private func allExtensions() -> [SystemExtension] {
        var category = ""
        var found: [SystemExtension] = []
        for line in Shell.run("/usr/bin/systemextensionsctl", ["list"]).lines {
            if line.hasPrefix("--- ") {
                category = line.dropFirst(4).components(separatedBy: " (").first ?? ""
                continue
            }
            let fields = line.components(separatedBy: "\t")
            guard fields.count >= 6, fields[2] != "teamID" else { continue }
            found.append(SystemExtension(
                category: category,
                teamID: fields[2],
                bundleID: fields[3].components(separatedBy: " (").first ?? fields[3],
                name: fields[4],
                state: fields[5].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            ))
        }
        return found
    }

    private func extensionSection(teamIDs: Set<String>) -> (section: ReportSection, matched: [SystemExtension]) {
        let knownTeams = teamIDs.union(vendor.teamIDs)
        let matched = allExtensions().filter { candidate in
            vendor.matches(candidate.bundleID) || vendor.matches(candidate.name) || knownTeams.contains(candidate.teamID)
        }
        let items = matched.map { found in
            Item(title: found.name, details: [
                found.plainCategory,
                "Bundle ID: \(found.bundleID), team \(found.teamID)",
                "State: \(found.state)",
            ])
        }
        let section = ReportSection(
            title: "System extensions",
            status: matched.isEmpty ? .clear : .found,
            summary: matched.isEmpty
                ? "No \(vendor.name) system extensions."
                : "\(matched.count) system extension(s). These get deeper access than a normal app.",
            items: items
        )
        return (section, matched)
    }

    // MARK: Running processes

    private func runningProcesses(programs: [String]) -> [RunningProcess] {
        let ownPID = ProcessInfo.processInfo.processIdentifier
        let parentPID = getppid()
        var found: [RunningProcess] = []

        for line in Shell.run("/bin/ps", ["axww", "-o", "pid=,user=,pcpu=,rss=,etime=,command="]).lines {
            let fields = line.split(separator: " ", maxSplits: 5, omittingEmptySubsequences: true).map(String.init)
            guard fields.count == 6, let pid = Int32(fields[0]), pid != ownPID, pid != parentPID else { continue }
            let command = fields[5]
            let launchedByMatch = programs.contains { !$0.isEmpty && command.hasPrefix($0) }
            guard vendor.matches(command) || launchedByMatch else { continue }

            let executable = Shell.run("/bin/ps", ["-p", String(pid), "-o", "comm="]).output
                .trimmingCharacters(in: .whitespacesAndNewlines)
            found.append(RunningProcess(
                pid: pid,
                user: fields[1],
                cpu: fields[2],
                memoryMegabytes: (Int(fields[3]) ?? 0) / 1024,
                elapsed: fields[4],
                command: command,
                executable: executable.isEmpty ? command : executable
            ))
        }
        return found
    }

    private func processSection(_ processes: [RunningProcess]) -> ReportSection {
        let items = processes.map { process in
            Item(title: "\(process.name) (pid \(process.pid), user \(process.user))", details: [
                "CPU \(process.cpu)%, memory \(process.memoryMegabytes) MB, running for \(process.elapsed)",
                process.executable,
            ])
        }
        return ReportSection(
            title: "Running right now",
            status: processes.isEmpty ? .clear : .found,
            summary: processes.isEmpty
                ? "No \(vendor.name) processes are running."
                : "\(processes.count) process(es) running.",
            items: items
        )
    }

    // MARK: Network

    private func networkSection(_ processes: [RunningProcess]) -> ReportSection {
        guard !processes.isEmpty else {
            return ReportSection(title: "Network", status: .clear, summary: "Nothing running, so nothing is connecting.")
        }

        // nettop prints a "name.pid,in,out," row per process, then one row per connection under it.
        var traffic: [Int32: (received: Int64, sent: Int64)] = [:]
        var remotes: [Int32: [String]] = [:]
        var currentPID: Int32?
        let usage = Shell.run("/usr/bin/nettop", ["-L", "1", "-x", "-n", "-J", "bytes_in,bytes_out"], timeout: 20)
        for line in usage.lines {
            let fields = line.components(separatedBy: ",")
            guard fields.count >= 3 else { continue }
            if fields[0].contains("<->") {
                guard let pid = currentPID else { continue }
                let remote = fields[0].components(separatedBy: "<->").last ?? ""
                let listening = remote.hasPrefix("*")
                if !listening, !(remotes[pid] ?? []).contains(remote) {
                    remotes[pid, default: []].append(remote)
                }
            } else if let pid = Int32(fields[0].components(separatedBy: ".").last ?? "") {
                currentPID = pid
                traffic[pid] = (Int64(fields[1]) ?? 0, Int64(fields[2]) ?? 0)
            }
        }

        let formatter = ByteCountFormatter()
        formatter.countStyle = .file

        let items = processes.map { process in
            var details: [String] = []
            if let bytes = traffic[process.pid] {
                details.append("Received \(formatter.string(fromByteCount: bytes.received)), sent \(formatter.string(fromByteCount: bytes.sent)) on its current connections")
            } else {
                details.append("No open network connections")
            }
            details.append(contentsOf: (remotes[process.pid] ?? []).prefix(12).map { "Connected to \($0)" })
            return Item(title: "\(process.name) (pid \(process.pid))", details: details)
        }

        return ReportSection(
            title: "Network",
            status: .found,
            summary: "How much data each process has moved and where it is connected.",
            items: items,
            note: usage.status != 0 || usage.timedOut
                ? "macOS did not return network statistics this time."
                : "Addresses are shown as numbers. This shows where data goes, never what is in it."
        )
    }

    // MARK: Privacy permissions

    private func privacySection() -> ReportSection {
        var items: [Item] = []
        var blocked = false

        // What the organisation's profile grants, by app. These override macOS's own records.
        var organisationGrants: [String: [String]] = [:]
        if let managed = NSDictionary(contentsOfFile: Places.managedPrivacyGrants) as? [String: Any] {
            for (client, grants) in managed where vendor.matches(client) {
                guard let grants = grants as? [String: Any] else { continue }
                organisationGrants[client] = grants.keys.sorted().filter { service in
                    guard let entry = grants[service] as? [String: Any] else { return true }
                    if let allowed = entry["Allowed"] as? Bool, !allowed { return false }
                    if let authorization = entry["Authorization"] as? String, authorization.lowercased() == "deny" { return false }
                    return true
                }
            }
        }
        var sawUnapproved = false
        let conditions = vendor.needles.map { "lower(client) like '%\($0)%'" }.joined(separator: " or ")
        let query = "select service || '|' || client || '|' || auth_value from access where \(conditions)"

        for database in Places.privacyDatabases {
            let result = Shell.run("/usr/bin/sqlite3", ["-readonly", database, query])
            if result.status != 0 {
                blocked = true
                continue
            }
            for line in result.lines {
                let fields = line.components(separatedBy: "|")
                guard fields.count == 3 else { continue }
                let allowed = fields[2] != "0"
                // The organisation's grant wins over a "not approved" record for the same permission.
                if !allowed, organisationGrants[fields[1]]?.contains(fields[0]) == true { continue }
                if !allowed { sawUnapproved = true }
                let verdict = allowed ? "allowed" : "not approved in macOS's own records"
                items.append(Item(title: "\(PrivacyService.name(fields[0])): \(verdict)", details: [fields[1]]))
            }
        }

        for client in organisationGrants.keys.sorted() {
            let services = organisationGrants[client, default: []].map(PrivacyService.name)
            guard !services.isEmpty else { continue }
            items.append(Item(
                title: "Granted by the organisation: \(services.joined(separator: ", "))",
                details: [client, "You cannot switch these off in System Settings"]
            ))
        }

        if !items.isEmpty {
            return ReportSection(
                title: "Privacy permissions",
                status: .found,
                summary: "\(items.count) permission record(s) for \(vendor.name).",
                items: items,
                note: sawUnapproved
                    ? "\"Not approved in macOS's own records\" means no user approved it on this Mac. It is not proof the software lacks that access: an organisation's profile can grant it another way."
                    : nil
            )
        }
        if blocked {
            return ReportSection(
                title: "Privacy permissions",
                status: .limited,
                summary: "macOS keeps its permission records from apps that lack Full Disk Access.",
                note: "To fill this in, add No-Mo under System Settings > Privacy & Security > Full Disk Access and scan again. You can also read the Screen Recording, Accessibility, Input Monitoring and Full Disk Access lists in the same place, though permissions granted by a management profile may not be listed there."
            )
        }
        return ReportSection(
            title: "Privacy permissions",
            status: .clear,
            summary: "No Screen Recording, Accessibility, Full Disk Access or other grants for \(vendor.name)."
        )
    }

    // MARK: Recent activity

    private func activitySection(enabled: Bool) -> ReportSection {
        guard enabled else {
            return ReportSection(title: "Recent activity", status: .clear, summary: "Nothing to watch.")
        }
        let predicate = vendor.needles
            .map { "processImagePath CONTAINS[c] \"\($0)\" OR senderImagePath CONTAINS[c] \"\($0)\"" }
            .joined(separator: " OR ")
        // A file-system error macOS logs on behalf of any busy process. It says nothing about what
        // the software is doing and drowned out everything else on a real Mosyle-managed Mac.
        let filtered = "(\(predicate)) AND NOT eventMessage CONTAINS \"FileIDTreeGetVRefNumForDevice\""
        let result = Shell.run(
            "/usr/bin/log",
            ["show", "--last", "3m", "--style", "compact", "--predicate", filtered],
            timeout: 45
        )
        let entries = result.lines.filter { !$0.hasPrefix("Timestamp") && !$0.hasPrefix("Filtering") }

        if result.status != 0 || result.timedOut {
            return ReportSection(
                title: "Recent activity",
                status: .limited,
                summary: "The system log could not be read.",
                note: "Reading the system log needs an administrator account."
            )
        }
        let items = entries.suffix(10).map { Item(title: String($0.prefix(220))) }
        return ReportSection(
            title: "Recent activity",
            status: entries.isEmpty ? .info : .found,
            summary: entries.isEmpty
                ? "Nothing written to the system log in the last 3 minutes."
                : "\(entries.count) system log line(s) in the last 3 minutes. The newest are below.",
            items: items,
            note: "These are the notes the software leaves in the macOS log. They hint at what it is busy with; they are not a record of what it collected."
        )
    }

    // MARK: Code signatures

    private func signatureSection(paths: [String]) -> (section: ReportSection, teamIDs: Set<String>) {
        var items: [Item] = []
        var teamIDs: Set<String> = []
        var seen: Set<String> = []

        for path in paths where !path.isEmpty && FileManager.default.fileExists(atPath: path) && seen.insert(path).inserted {
            let lines = Shell.run("/usr/bin/codesign", ["-dv", "--verbose=2", path]).lines
            func value(_ key: String) -> String? {
                lines.first { $0.hasPrefix(key + "=") }.map { String($0.dropFirst(key.count + 1)) }
            }
            var details: [String] = []
            if let authority = value("Authority") {
                details.append("Signed by: \(authority)")
            } else {
                details.append("Not signed, or the signature could not be read")
            }
            if let team = value("TeamIdentifier"), team != "not set" {
                details.append("Team ID: \(team)")
                teamIDs.insert(team)
            }
            if let identifier = value("Identifier") {
                details.append("Identifier: \(identifier)")
            }
            items.append(Item(title: path, details: details))
        }

        let section = ReportSection(
            title: "Who signed it",
            status: .info,
            summary: "The developer identity Apple has on file for each program found.",
            items: items
        )
        return (section, teamIDs)
    }

    // MARK: LeeryAI

    private func leerySection(found: Bool, enrolled: Bool, serverHost: String?, extensions: [SystemExtension]) -> ReportSection {
        let background = "Mosyle describes LeeryAI as the engine behind its Automated Zero Trust feature, which tracks every program that runs on a managed Mac to decide what to trust. The public coverage does not say whether the engine runs on the Mac or in Mosyle's cloud."

        if !found, enrolled, let serverHost {
            return ReportSection(
                title: "So, is LeeryAI watching?",
                status: .clear,
                summary: "No sign of it. This Mac is managed through \(serverHost), not Mosyle, and LeeryAI works through Mosyle's software.",
                note: background
            )
        }
        if !found, enrolled {
            return ReportSection(
                title: "So, is LeeryAI watching?",
                status: .limited,
                summary: "Can't tell from here. This Mac is managed, and the check for Mosyle goes by name only.",
                note: background + " If the ServerURL from sudo profiles show -type enrollment mentions mosyle, this Mac is managed by Mosyle."
            )
        }
        guard found else {
            return ReportSection(
                title: "So, is LeeryAI watching?",
                status: .clear,
                summary: "No sign of it. It works through Mosyle's software, and none of that was found.",
                note: background
            )
        }
        let consoleNote = " Which rules it applies and what it reports back are set in the organisation's Mosyle console and cannot be read from the Mac. Your IT team can tell you."
        let zeroTrust = extensions.first { $0.isEndpointSecurity && $0.bundleID.lowercased().contains("zerotrust") }
        if let zeroTrust {
            return ReportSection(
                title: "So, is LeeryAI watching?",
                status: .found,
                summary: "Mosyle's Zero Trust extension (\(zeroTrust.bundleID)) is installed here with Endpoint Security access, so it is told about every program that starts. Mosyle says LeeryAI is the engine behind its Automated Zero Trust feature. Whether that feature is switched on can't be read from the Mac.",
                items: [Item(title: "State: \(zeroTrust.state)")],
                note: background + consoleNote
            )
        }
        if extensions.contains(where: \.isEndpointSecurity) {
            return ReportSection(
                title: "So, is LeeryAI watching?",
                status: .found,
                summary: "It can be. Mosyle has an Endpoint Security extension here, which is the access needed to track every program that runs.",
                note: background + " Whether Automated Zero Trust is switched on is set in the organisation's Mosyle console and cannot be read from the Mac. Your IT team can tell you."
            )
        }
        return ReportSection(
            title: "So, is LeeryAI watching?",
            status: .info,
            summary: "Mosyle is here, but without an active Endpoint Security extension, so it is not being told about every program that runs.",
            note: background + " Whether Automated Zero Trust is switched on is set in the organisation's Mosyle console and cannot be read from the Mac. Your IT team can tell you."
        )
    }
}
