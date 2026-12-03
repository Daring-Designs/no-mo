import Foundation

/// What the scanner looks for. Everything here is data, not logic.
///
/// The needles are matched case-insensitively against bundle identifiers, launchd labels,
/// file names and process paths. Public admin scripts confirm Mosyle's identifiers start with
/// `com.mosyle.` (for example `com.mosyle.macos.manager.mdm`), which the `mosyle` needle covers.
/// Confirmed against a report from a Mosyle-managed Mac: `MosyleSecurity.app`,
/// `MosyleZeroTrust.app`, `Self-Service.app`, `/Library/Application Support/Mosyle`, launchd labels
/// such as `com.mosyle.macos.mdm.agent` and `com.mosyle.macos.mdm.msnotificationd`, and the system
/// extensions `com.mosyle.macos.zerotrust.extension` and `com.mosyle.macos.security.detection`.
/// All were signed by Mosyle Corporation, team `K956F76N8S`. The scanner also learns team IDs at
/// run time from whatever it matches by name.
struct Vendor {
    let name: String
    let needles: [String]
    let teamIDs: [String]

    func matches(_ text: String) -> Bool {
        let lowered = text.lowercased()
        return needles.contains { lowered.contains($0) }
    }

    static let mosyle = Vendor(name: "Mosyle", needles: ["mosyle", "leeryai"], teamIDs: ["K956F76N8S"])

    /// Used by `--match <word>` to run the same scan against other software, for testing.
    static func custom(_ word: String) -> Vendor {
        let allowed = word.lowercased().filter { $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" }
        return Vendor(name: word, needles: [allowed], teamIDs: [])
    }
}

enum Places {
    static let launchd = [
        "/Library/LaunchDaemons",
        "/Library/LaunchAgents",
        NSHomeDirectory() + "/Library/LaunchAgents",
    ]

    static let installed = [
        "/Applications",
        "/Applications/Utilities",
        NSHomeDirectory() + "/Applications",
        "/Library/Application Support",
        "/Library/PrivilegedHelperTools",
        "/Library/Managed Preferences",
        "/Library/Preferences",
        NSHomeDirectory() + "/Library/Preferences",
        "/usr/local/bin",
    ]

    static let privacyDatabases = [
        "/Library/Application Support/com.apple.TCC/TCC.db",
        NSHomeDirectory() + "/Library/Application Support/com.apple.TCC/TCC.db",
    ]

    static let managedPrivacyGrants = "/Library/Application Support/com.apple.TCC/MDMOverrides.plist"
}

enum PrivacyService {
    static let names = [
        "kTCCServiceScreenCapture": "Screen Recording",
        "kTCCServiceAccessibility": "Accessibility (control the computer)",
        "kTCCServiceSystemPolicyAllFiles": "Full Disk Access",
        "kTCCServiceListenEvent": "Input Monitoring (keystrokes)",
        "kTCCServicePostEvent": "Send keystrokes",
        "kTCCServiceCamera": "Camera",
        "kTCCServiceMicrophone": "Microphone",
        "kTCCServiceSystemPolicySysAdminFiles": "Administer files",
        "kTCCServiceAppleEvents": "Automation (control other apps)",
        "kTCCServiceEndpointSecurityClient": "Endpoint Security client",
        "kTCCServiceSystemPolicyAppBundles": "Change other apps",
        "kTCCServiceSystemPolicyAppData": "Other apps' data",
        "kTCCServiceSystemPolicyDesktopFolder": "Desktop folder",
        "kTCCServiceSystemPolicyDocumentsFolder": "Documents folder",
        "kTCCServiceSystemPolicyDownloadsFolder": "Downloads folder",
        "kTCCServiceSystemPolicyNetworkVolumes": "Network drives",
        "kTCCServiceSystemPolicyRemovableVolumes": "External drives",
        "kTCCServiceBluetoothAlways": "Bluetooth",
    ]

    static func name(_ service: String) -> String {
        names[service] ?? service.replacingOccurrences(of: "kTCCService", with: "")
    }
}
