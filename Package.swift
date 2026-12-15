// swift-tools-version: 5.9

import Foundation
import PackageDescription

// Swift package for iOS apps: the `vck-ios` Gradle module, built as `VckIos.xcframework`, bundling all VC-K modules.
// The "Publish Swift Package" workflow uploads the XCFramework to the GitHub release and sets both values below.
let releaseVersion = "10.0.0-RC1"
let releaseChecksum = "7ac175a636a61335597f34b0af3aec52ca6ab34fe96617abbf369f399e1c9c6a"

// Local development: after `./gradlew :vck-ios:assembleVckIosDebugXCFramework`, an app that adds this checkout as a
// local package uses that build instead of the release. Packages resolved from Git never contain `build/`.
let localXCFramework = "vck-ios/build/XCFrameworks/debug/VckIos.xcframework"
let useLocalXCFramework = FileManager.default.fileExists(atPath: "\(Context.packageDirectory)/\(localXCFramework)")

let package = Package(
    name: "vck",
    platforms: [
        .iOS(.v14)
    ],
    products: [
        // `import VckIosSwift` for the Swift adapters, which re-export the Kotlin API of `VckIos`
        .library(
            name: "VckIos",
            targets: ["VckIos", "VckIosSwift"]
        )
    ],
    targets: [
        useLocalXCFramework
            ? .binaryTarget(
                name: "VckIos",
                path: localXCFramework
            )
            : .binaryTarget(
                name: "VckIos",
                url: "https://github.com/a-sit-plus/vck/releases/download/\(releaseVersion)/VckIos.xcframework.zip",
                checksum: releaseChecksum
            ),
        // Swift adapters for what the Objective-C export of Kotlin can not express, e.g. default arguments
        .target(
            name: "VckIosSwift",
            dependencies: ["VckIos"]
        ),
        // Run on an iOS simulator, e.g. with .github/scripts/test-swift-package.sh
        .testTarget(
            name: "VckIosSwiftTests",
            dependencies: ["VckIosSwift"]
        ),
    ]
)
