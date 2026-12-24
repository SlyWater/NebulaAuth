// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "NebulaDevice",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "NebulaDevice", targets: ["NebulaMobile"])],
    dependencies: [.package(url: "https://github.com/apple/swift-crypto.git", from: "3.15.0"),
        .package(url: "https://github.com/weichsel/ZIPFoundation.git", exact: "0.9.21")],
    targets: [
        .target(name: "NebulaCore", dependencies: [.product(name: "ZIPFoundation", package: "ZIPFoundation"), .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux]))]),
        .target(name: "NebulaMobile", dependencies: ["NebulaCore"]),
        .testTarget(name: "NebulaCoreTests", dependencies: ["NebulaCore"], resources: [.copy("Fixtures")])
    ],
    swiftLanguageModes: [.v5]
)
