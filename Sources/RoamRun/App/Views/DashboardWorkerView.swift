import CoreImage
import SwiftUI

struct DashboardWorkerView: View {
    @ObservedObject private var worker = DashboardWorker.shared
    @State private var address = ""
    @State private var confirmStop = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("Dashboard Worker", systemImage: "desktopcomputer")
                .font(.title2)
            Text(worker.status)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let offer = worker.offer {
                GroupBox(offer.name) {
                    VStack(spacing: 10) {
                        if offer.origin.hasPrefix("https://"), let image = Self.qr(offer) {
                            Image(decorative: image, scale: 1)
                                .interpolation(.none)
                                .resizable()
                                .frame(width: 188, height: 188)
                                .padding(16)
                                .background(.white)
                        }
                        Text(offer.origin).font(.callout)
                        Text(offer.pin).font(.largeTitle.monospacedDigit()).tracking(4)
                        Text("Fingerprint  " + offer.fingerprint).font(.body.monospaced())
                        Text("Use + in your dashboard to review this PIN within five minutes.")
                            .font(.caption)
                    }
                    .privacySensitive()
                    .padding(8)
                    .frame(maxWidth: .infinity)
                }
            } else if !worker.busy {
                Text("Join with your trusted dashboard address. If already enrolled, select Start.")
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    TextField("https://dashboard.example", text: $address)
                        .textFieldStyle(.roundedBorder)
                    Button("Join") {
                        worker.start(join: address.trimmingCharacters(in: .whitespacesAndNewlines))
                    }
                    .disabled(address.isEmpty)
                }
            }
            Divider()
            HStack {
                if worker.busy {
                    Button(worker.enrolling ? "Cancel" : "Stop Worker") {
                        if worker.enrolling {
                            worker.stop()
                        } else {
                            confirmStop = true
                        }
                    }
                    .disabled(worker.stopping)
                    .confirmationDialog("Stopping disconnects this Mac from the dashboard. Finish active work first.",
                                        isPresented: $confirmStop)
                    {
                        Button("Stop Worker", role: .destructive) {
                            worker.stop()
                        }
                    }
                } else {
                    Button("Choose Profile…") {
                        worker.chooseProfile()
                    }
                    Spacer()
                    Button("Start") {
                        worker.start()
                    }
                }
            }
            Text("The worker runs while RoamRun is open and resumes on launch until stopped.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(20)
        .frame(width: 400)
        .onDisappear {
            if worker.enrolling {
                worker.stop()
            }
        }
    }

    private static func qr(_ offer: WorkerOffer) -> CGImage? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data((offer.origin + "/#enroll=" + offer.pin).utf8), forKey: "inputMessage")
        guard let image = filter.outputImage else { return nil }
        return CIContext().createCGImage(image, from: image.extent)
    }
}
