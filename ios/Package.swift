// swift-tools-version: 6.0
import PackageDescription

#if os(Linux)
let nebulaDependencies: [Package.Dependency] = [
    .package(url: "https://github.com/apple/swift-crypto.git", from: "3.15.0"),
    .package(url: "https://github.com/weichsel/ZIPFoundation.git", exact: "0.9.21")
]
let nebulaCoreDependencies: [Target.Dependency] = [
    .product(name: "ZIPFoundation", package: "ZIPFoundation"),
    .product(name: "Crypto", package: "swift-crypto")
]
#else
// Apple platforms provide CryptoKit. Keeping swift-crypto out of this graph prevents xtool from
// looking for the CryptoBoringWrapper resource bundle in an unsigned iOS app.
let nebulaDependencies: [Package.Dependency] = [
    .package(url: "https://github.com/weichsel/ZIPFoundation.git", exact: "0.9.21")
]
let nebulaCoreDependencies: [Target.Dependency] = [
    .product(name: "ZIPFoundation", package: "ZIPFoundation")
]
#endif

let package = Package(
    name: "NebulaDevice",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "NebulaDevice", targets: ["NebulaMobile"])],
    dependencies: nebulaDependencies,
    targets: [
        .target(name: "NebulaCore", dependencies: nebulaCoreDependencies),
        .target(name: "NebulaMobile", dependencies: ["NebulaCore"], resources: [.copy("AppIcon-1024.png")]),
        .testTarget(name: "NebulaCoreTests", dependencies: ["NebulaCore"], resources: [.copy("Fixtures")])
    ],
    swiftLanguageModes: [.v5]
)
