// The Swift API end to end: a real aza node, the aza app's device, and Coach as a client.
import Foundation
import Testing
@testable import AzaKit

/// Starts `aza-node` (built by `cargo build --release -p aza-node`) on a free port.
func startNode() async throws -> (url: String, process: Process) {
    let root = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "../../..").standardized
    let port = Int.random(in: 20000..<40000)
    let url = "http://127.0.0.1:\(port)"
    let p = Process()
    p.executableURL = root.appending(path: "target/release/aza-node")
    p.arguments = ["--url", url, "--listen", "127.0.0.1:\(port)", "--db", NSTemporaryDirectory() + "aza-\(port).db"]
    p.standardError = FileHandle.nullDevice
    try p.run()
    for _ in 0..<50 {
        if (try? await URLSession.shared.data(from: URL(string: "\(url)/healthz")!)) != nil { break }
        try await Task.sleep(for: .milliseconds(100))
    }
    return (url, p)
}

@Test func coachSignsInSyncsAndSurvivesARestart() async throws {
    let (node, process) = try await startNode()
    defer { process.terminate() }

    // The aza app creates an identity and names it.
    let phone = try await AzaDevice.create(node: node, label: "iPhone")
    try await phone.setName(name: "aiden")
    let picture = Data("not really a png".utf8)
    try await phone.setPicture(image: picture, imageType: "image/png")
    #expect(try await phone.picture() == picture)

    // Coach asks for sign-in, read and write; the aza app shows what it asks and approves.
    let coach = try AzaClient(app: "coach.aza.network", scopes: ["sign-in", "read", "write"],
                                returnUrl: "https://coach.aza.network/aza")
    let request = try #require(coach.approveUrl())
    #expect(request.hasPrefix("aza:approve#req="))
    let asked = try phone.describeRequest(url: request)
    #expect(asked.app == "coach.aza.network")
    #expect(asked.scopes == ["sign-in", "read", "write"])
    let returned = try await phone.approveUrl(url: request)
    #expect(returned.hasPrefix("https://coach.aza.network/aza#aza="))
    try await coach.receive(url: returned)
    #expect(await coach.identity() == (await phone.identity()))
    #expect(try await coach.profile().name == "aiden")

    // Sync: store a batch, send it again, and read it as another device would.
    let first = AzaAppend(n: 1, time: 1, data: Data("bench 3x5".utf8))
    let stored = try await coach.sync(cursor: nil, append: first)
    guard case .stored(let seq) = stored.append else { Issue.record("not stored"); return }
    guard case .stored(seq) = try await coach.sync(cursor: nil, append: first).append else {
        Issue.record("stored twice"); return
    }
    let clash = AzaAppend(n: 1, time: 1, data: Data("rows".utf8))
    guard case .position(last: 1) = try await coach.sync(cursor: nil, append: clash).append else {
        Issue.record("took another's number"); return
    }
    let page = try await coach.sync(cursor: nil, append: nil)
    guard case .batch(_, _, 1, _, let data) = try #require(page.entries.first) else { Issue.record("no batch"); return }
    #expect(data == Data("bench 3x5".utf8))

    // A watch tells of the next one while it is open.
    let watch = try await coach.watch(cursor: page.cursor)
    async let news = watch.next()
    _ = try await coach.sync(cursor: page.cursor, append: AzaAppend(n: 2, time: 2, data: Data("rows".utf8)))
    #expect(try await news > seq)
    let old = try await coach.oldItems()
    #expect(old.items.isEmpty && old.unreadable.isEmpty)
    #expect(try await coach.snapshot(cursor: page.cursor, base: page.base, parts: [data]))
    #expect(try await coach.sync(cursor: nil, append: nil).snapshot == [data])

    // Files go apart, and an error reads as a sentence, for an app to show as it is.
    let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: folder) }
    let (from, to) = (folder.appending(path: "from"), folder.appending(path: "to"))
    try Data("a book".utf8).write(to: from)
    let file = try await coach.putFile(path: from.path)
    try await coach.getFile(file: file, path: to.path)
    #expect(try Data(contentsOf: to) == Data("a book".utf8))
    #expect(try await coach.readFile(file: file, offset: 2, length: 4) == Data("book".utf8))
    let missing = await #expect(throws: AzaError.self) { try await coach.putFile(path: "/nowhere") }
    #expect(missing?.localizedDescription.hasPrefix("file: ") == true)

    // Restart: both come back from their saved bytes (the Keychain, in the apps).
    let coachAgain = try AzaClient.load(saved: await coach.save())
    let phoneAgain = try AzaDevice.load(saved: await phone.save())
    #expect(coachAgain.approveUrl() == nil)
    #expect(try await coachAgain.sync(cursor: nil, append: nil).lastN == 2)
    #expect(try await phoneAgain.approvals().map(\.app) == ["coach.aza.network"])

    // Signing in to an app's server: a proof over its challenge.
    let signIn = try await coachAgain.signIn(challenge: Data(repeating: 7, count: 32))
    #expect(!signIn.certificate.isEmpty && !signIn.proof.isEmpty)
}

@Test func aNodeThatIsGoneSaysSo() async throws {
    let (node, process) = try await startNode()
    let phone = try await AzaDevice.create(node: node, label: "iPhone")
    process.terminate()
    process.waitUntilExit()
    let error = await #expect(throws: AzaError.self) { try await phone.setName(name: "aiden") }
    #expect(error?.localizedDescription.hasPrefix("can't reach the node: ") == true)
}
