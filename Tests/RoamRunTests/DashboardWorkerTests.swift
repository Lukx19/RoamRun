import Foundation
import Testing
@testable import RoamRun

@Test func workerOfferKeepsLeadingZeroesAndRejectsBadOrigins() {
    func offer(_ origin: String, pin: String = "000123") -> WorkerOffer? {
        let payload = ["name": "desk", "origin": origin, "fingerprint": "abcdefghijklmnop", "pin": pin]
        return WorkerOffer.decode((try? JSONEncoder().encode(payload)) ?? Data())
    }
    #expect(offer("https://dashboard.example:38444")?.pin == "000123")
    #expect(offer("http://127.0.0.1:38444") != nil)
    #expect(offer("http://dashboard.example") == nil)
    #expect(offer("https://user@dashboard.example") == nil)
    #expect(offer("https://dashboard.example/path") == nil)
    #expect(offer("https://dashboard.example", pin: "12345x") == nil)
    #expect(WorkerOffer.decode(Data(repeating: 65, count: 1025)) == nil)
}
