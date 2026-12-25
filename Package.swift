// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Oddjob",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .library(name: "OddjobCore", targets: ["OddjobCore"]),
        .executable(name: "OddjobApp", targets: ["OddjobApp"]),
        .executable(name: "oddjob", targets: ["OddjobCLI"]),
    ],
    targets: [
        .target(
            name: "OddjobCore",
            path: "Sources/OddjobCore"
        ),
        .executableTarget(
            name: "OddjobApp",
            dependencies: ["OddjobCore"],
            path: "Sources/Oddjob"
        ),
        .executableTarget(
            name: "OddjobCLI",
            dependencies: ["OddjobCore"]
        ),
        .executableTarget(
            name: "OddjobChecks",
            dependencies: ["OddjobCore"],
            path: "Tests/OddjobChecks"
        ),
    ]
)
