// swift-tools-version: 5.10
// SPDX-License-Identifier: AGPL-3.0-only
//
// Application iOS (tâche 22). La bibliothèque Rust est liée sous forme de xcframework sur iOS
// (`scripts/ios-build.sh`), et comme bibliothèque de l'hôte pour les tests sur Linux ou macOS
// (`scripts/swift-test.sh`). Les liaisons Swift et l'en-tête C sont générés, jamais versionnés.
import Foundation
import PackageDescription

let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let hasXCFramework = FileManager.default.fileExists(atPath: root + "/build/PmFFI.xcframework")

// Le module C `pm_ffiFFI` (en-tête UniFFI) vient du xcframework sur iOS, de la cible C ailleurs.
var ffiDependencies: [Target.Dependency] = []
var targets: [Target] = []
if hasXCFramework {
    ffiDependencies.append("PmFFIBinary")
    targets.append(.binaryTarget(name: "PmFFIBinary", path: "build/PmFFI.xcframework"))
} else {
    ffiDependencies.append("pm_ffiFFI")
    targets.append(.target(name: "pm_ffiFFI", path: "Sources/pm_ffiFFI"))
}

targets += [
    .target(
        name: "PmFFI",
        dependencies: ffiDependencies,
        path: "Sources/PmFFI",
        linkerSettings: [
            .linkedLibrary("pm_ffi", .when(platforms: [.linux, .macOS])),
            .linkedFramework("Security", .when(platforms: [.iOS])),
            .linkedFramework("SystemConfiguration", .when(platforms: [.iOS])),
            .linkedLibrary("c++", .when(platforms: [.iOS])),
            .linkedLibrary("resolv", .when(platforms: [.iOS])),
        ]
    ),
    .target(name: "PMKit", dependencies: ["PmFFI"], path: "Sources/PMKit"),
    .testTarget(name: "PMKitTests", dependencies: ["PMKit"], path: "Tests/PMKitTests"),
]

let package = Package(
    name: "PrivateMessenger",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "PMKit", targets: ["PMKit"])],
    targets: targets,
    swiftLanguageVersions: [.v5]
)
