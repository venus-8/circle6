// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Circle6Kit",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "Circle6Kit", targets: ["Circle6Kit"]),
    ],
    targets: [
        .target(name: "Circle6Kit"),
        .testTarget(name: "Circle6KitTests", dependencies: ["Circle6Kit"]),
    ]
)
