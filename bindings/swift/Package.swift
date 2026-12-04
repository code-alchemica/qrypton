// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "Qrypton",
    products: [
        .library(name: "Qrypton", targets: ["Qrypton"]),
    ],
    targets: [
        .systemLibrary(name: "CQrypton"),
        .target(
            name: "Qrypton",
            dependencies: ["CQrypton"]
        ),
        .executableTarget(
            name: "QryptonCheck",
            dependencies: ["Qrypton", "CQrypton"],
            linkerSettings: [
                .unsafeFlags([
                    "-L../../target/release",
                    "-lqrypton_ffi",
                    "-Xlinker", "-rpath", "-Xlinker", "@executable_path/../../target/release",
                ])
            ]
        ),
    ]
)
