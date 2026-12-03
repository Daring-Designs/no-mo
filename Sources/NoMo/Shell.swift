import Foundation

struct CommandResult {
    let status: Int32
    let output: String
    let timedOut: Bool

    var lines: [String] {
        output.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
    }
}

enum Shell {
    private final class Flag: @unchecked Sendable {
        var raised = false
    }

    /// Runs a read-only system tool and returns stdout and stderr together.
    static func run(_ launchPath: String, _ arguments: [String], timeout: TimeInterval = 15) -> CommandResult {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: launchPath)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        process.standardInput = FileHandle.nullDevice

        do {
            try process.run()
        } catch {
            return CommandResult(status: -1, output: "", timedOut: false)
        }

        let timedOut = Flag()
        let killer = DispatchWorkItem {
            timedOut.raised = true
            process.terminate()
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: killer)

        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        killer.cancel()

        return CommandResult(
            status: process.terminationStatus,
            output: String(decoding: data, as: UTF8.self),
            timedOut: timedOut.raised
        )
    }
}
