import AppKit
import Darwin
import Foundation
import UniformTypeIdentifiers

/// Only the bundled helper can write to the inherited end of the socket.
/// Nothing from the enrollment screen goes to a file, argv or a log.
struct WorkerOffer: Decodable {
    let name: String
    let origin: String
    let fingerprint: String
    let pin: String

    static func decode(_ data: Data) -> Self? {
        guard data.count <= 1024, let offer = try? JSONDecoder().decode(Self.self, from: data),
              offer.pin.utf8.count == 6, offer.pin.utf8.allSatisfy({
                  (48 ... 57).contains($0)
              }),
              !offer.name.isEmpty, offer.fingerprint.utf8.count == 16,
              let url = URLComponents(string: offer.origin), url.host != nil,
              url.user == nil, url.password == nil, url.query == nil, url.fragment == nil, url.path.isEmpty,
              url.scheme == "https" || ["http://localhost:38444", "http://127.0.0.1:38444"].contains(offer.origin)
        else { return nil }
        return offer
    }
}

@MainActor
final class DashboardWorker: ObservableObject {
    static let shared = DashboardWorker()
    static var executable: URL {
        Bundle.app.bundleURL.appendingPathComponent("Contents/Helpers/roamrunctl")
    }

    @Published private(set) var offer: WorkerOffer?
    @Published private(set) var status = "Stopped"
    @Published private(set) var busy = false
    @Published private(set) var enrolling = false
    @Published private(set) var stopping = false
    private var channel: FileHandle?
    private var child: Process?
    private let preference = "dashboardWorkerEnabled"

    func resumeIfEnabled() {
        if UserDefaults.standard.bool(forKey: preference) {
            start()
        }
    }

    func chooseProfile() {
        let picker = NSOpenPanel()
        picker.allowedContentTypes = [.json]
        picker.message = "Select roamrun.json from your own private dashboard download."
        picker.prompt = "Request PIN"
        if picker.runModal() == .OK, let url = picker.url {
            start(profile: url)
        }
    }

    func start(profile: URL? = nil, join: String? = nil) {
        guard child == nil else { return }
        var ends = [Int32](repeating: -1, count: 2)
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0 else {
            status = "Could not open the worker channel."
            return
        }
        let parent = FileHandle(fileDescriptor: ends[0], closeOnDealloc: true)
        let helper = FileHandle(fileDescriptor: ends[1], closeOnDealloc: true)
        defer { try? helper.close() }
        guard fcntl(ends[0], F_SETFD, FD_CLOEXEC) != -1,
              fcntl(ends[1], F_SETFD, FD_CLOEXEC) != -1
        else {
            status = "Could not protect the worker channel."
            return
        }
        let process = Process()
        process.executableURL = Self.executable
        process.arguments = ["worker", "dashboard"] + (profile.map {
            ["--profile", $0.path]
        } ?? [])
        if let join {
            guard let url = URLComponents(string: join), url.scheme == "https", url.host != nil,
                  url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
                  url.path.isEmpty || url.path == "/"
            else {
                status = "Enter only your trusted HTTPS dashboard address."
                return
            }
            process.arguments = ["worker", "dashboard", "--join", join]
        }
        process.standardInput = helper
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            status = "Could not start the bundled worker."
            return
        }
        channel = parent
        child = process
        busy = true
        enrolling = profile != nil || join != nil
        status = enrolling ? "Requesting a PIN…" : "Running · Check the dashboard for connection status"
        if !enrolling {
            UserDefaults.standard.set(true, forKey: preference)
        }
        Task {
            await monitor(process)
        }
    }

    /// The child checks the socket before accepting work. Closing it also
    /// stops the worker if the app exits unexpectedly.
    func stop() {
        guard busy, !stopping else { return }
        stopping = true
        status = "Stopping…"
        offer = nil
        UserDefaults.standard.set(false, forKey: preference)
        try? channel?.close()
        channel = nil
    }

    private func monitor(_ process: Process) async {
        var pending = Data()
        while process.isRunning {
            if enrolling, offer == nil, let channel {
                var chunk = [UInt8](repeating: 0, count: 1024)
                let count = recv(channel.fileDescriptor, &chunk, 1024, MSG_DONTWAIT)
                if count > 0 {
                    pending.append(contentsOf: chunk.prefix(count))
                    if pending.count > 1024 {
                        stop()
                    } else if pending.last == 10 {
                        offer = WorkerOffer.decode(pending)
                        pending.removeAll()
                        if offer == nil {
                            stop()
                        } else {
                            status = "Compare the fingerprint before approving."
                        }
                    }
                }
            }
            try? await Task.sleep(for: .milliseconds(enrolling ? 200 : 1000))
        }
        guard child === process else { return }
        let approved = enrolling && !stopping && process.terminationStatus == 0
        if stopping {
            status = "Stopped"
        } else {
            status = enrolling
                ? "Check the address, VPN and enrollment. If approved, select Start."
                : "Worker stopped. Check enrollment and close any other running worker."
            UserDefaults.standard.set(false, forKey: preference)
        }
        try? channel?.close()
        channel = nil
        child = nil
        offer = nil
        busy = false
        enrolling = false
        stopping = false
        if approved {
            start()
        }
    }
}
