// swift-tools-version: 6.4
// AzaKit: the aza client library for iOS and macOS apps, from swift/. scripts/build-swift.sh
// builds the XCFramework into swift/Generated and the bindings into swift/Sources/AzaKit, and
// this package uses that local build when there is one. Everyone else gets the XCFramework
// released with this version (scripts/release-swift.sh).
import Foundation
import PackageDescription

let local = "swift/Generated/AzaKitFFI.xcframework"
let ffi: Target = FileManager.default.fileExists(atPath: "\(Context.packageDirectory)/\(local)")
    ? .binaryTarget(name: "AzaKitFFI", path: local)
    : .binaryTarget(
        name: "AzaKitFFI",
        url: "https://github.com/plarza/protocol/releases/download/0.5.3/AzaKitFFI.xcframework.zip",
        checksum: "aaf49ebd4586e0eeea30cfb854b4b5deb59866777bf6c55d1d2f372a10dbfdb7"
    )

let package = Package(
    name: "AzaKit",
    platforms: [.iOS(.v27), .macOS(.v27)],
    products: [.library(name: "AzaKit", targets: ["AzaKit"])],
    targets: [
        ffi,
        .target(
            name: "AzaKit",
            dependencies: ["AzaKitFFI"],
            path: "swift/Sources/AzaKit",
            linkerSettings: [.linkedFramework("Security"), .linkedFramework("SystemConfiguration")]
        ),
        .testTarget(name: "AzaKitTests", dependencies: ["AzaKit"], path: "swift/Tests/AzaKitTests"),
    ]
)
