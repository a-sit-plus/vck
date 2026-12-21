import at.asitplus.gradle.AspVersions
import at.asitplus.gradle.VcLibVersions
import at.asitplus.gradle.envExtra
import at.asitplus.gradle.kotest
import at.asitplus.gradle.napier
import co.touchlab.skie.configuration.EnumInterop
import co.touchlab.skie.configuration.SealedInterop
import org.jetbrains.kotlin.gradle.plugin.mpp.apple.XCFramework

/*
 * Swift-facing bridge for iOS apps: Apple-specific adapters (SecKey, SecCertificate), Swift-friendly builders, defaults,
 * serializers, and bridges for HTTP exchanges and suspend functions, bundled together with all VC-K modules into one XCFramework, which `Package.swift` in the repository root
 * ships as a Swift package. Not published to Maven.
 */
plugins {
    id("at.asitplus.gradle.vclib-conventions")
    alias(libs.plugins.skie)
}

val artifactVersion: String by extra
group = "at.asitplus.wallet"
version = artifactVersion

/** Name of the XCFramework and Swift module, i.e. `import VckIos`, must match `Package.swift`. */
val xcframeworkName = "VckIos"

val disableAppleTargets by envExtra
if ("true" != disableAppleTargets) {
    val exportedDependencies = listOf(
        project(":openid-data-classes"),
        project(":csc-data-classes"),
        project(":etsi-data-classes"),
        project(":vck"),
        project(":vck-openid"),
        project(":vck-openid-ktor"),
        project(":rfc3986-uri-syntax"),
        project(":sd-jwt-type-metadata"),
        project(":vck-longfellow"),
        "at.asitplus.signum:indispensable:${VcLibVersions.signum}",
        "at.asitplus.signum:indispensable-josef:${VcLibVersions.signum}",
        "at.asitplus.signum:indispensable-cosef:${VcLibVersions.signum}",
        "at.asitplus.signum:supreme:${VcLibVersions.supreme}",
        "at.asitplus:kmmresult:${AspVersions.versions["kmmresult"]}",
        napier(),
    )
    val xcf = XCFramework(xcframeworkName)

    kotlin {
        listOf(
            iosArm64(),
            iosSimulatorArm64(),
        ).forEach { iosTarget ->
            iosTarget.binaries.framework {
                baseName = xcframeworkName
                binaryOption("bundleId", "at.asitplus.wallet.$xcframeworkName")
                isStatic = true
                xcf.add(this)
                exportedDependencies.forEach { export(it) }
            }
        }

        sourceSets {
            iosMain {
                dependencies {
                    exportedDependencies.forEach { api(it) }
                }
            }
            iosTest {
                dependencies {
                    implementation(kotest("assertions-core"))
                }
            }
        }
    }

    skie {
        features {
            defaultArgumentsInExternalLibraries.set(false)
            group {
                SealedInterop.ExportEntireHierarchy(true)
            }
            group("at.asitplus.signum.indispensable.HMAC") {
                EnumInterop.Enabled(false)
            }
        }
    }
}

/*
 * The Swift package's tests, also the manual's Swift examples (docs/examples/swift), run with the iOS simulator tests:
 * `iosSimulatorArm64Test`, and so `allTests`, runs them on an arm64 iPhone simulator. macOS with Xcode only.
 */
if ("true" != disableAppleTargets) {
    val swiftPackageTest = tasks.register<Exec>("swiftPackageTest") {
        group = "verification"
        description = "Runs the tests of the Swift package (Package.swift), with the debug XCFramework."
        dependsOn("assembleVckIosDebugXCFramework")
        onlyIf("macOS with Xcode only") { System.getProperty("os.name").startsWith("Mac") }
        workingDir(rootDir)
        // This task has built the XCFramework already: a nested Gradle build would wait for this one's locks.
        environment("VCK_XCFRAMEWORK_BUILT", "true")
        commandLine(rootDir.resolve(".github/scripts/test-swift-package.sh").absolutePath)
    }
    tasks.matching { it.name == "iosSimulatorArm64Test" }.configureEach { dependsOn(swiftPackageTest) }
}

// Ships through Swift Package Manager only, see Package.swift
tasks.withType<AbstractPublishToMaven>().configureEach { enabled = false }
