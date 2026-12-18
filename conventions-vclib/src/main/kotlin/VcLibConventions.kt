@file:Suppress("NOTHING_TO_INLINE", "PackageDirectoryMismatch")

package at.asitplus.gradle

import VcLibVersions
import at.asitplus.gradle.at.asitplus.gradle.addTestExtensions
import com.android.build.api.dsl.KotlinMultiplatformAndroidLibraryTarget
import com.android.build.api.variant.KotlinMultiplatformAndroidComponentsExtension
import org.gradle.api.Project
import org.gradle.api.artifacts.VersionCatalog
import org.gradle.api.artifacts.VersionCatalogsExtension
import org.gradle.api.tasks.testing.Test
import org.gradle.kotlin.dsl.getByType
import org.gradle.kotlin.dsl.invoke
import org.gradle.kotlin.dsl.withType
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinMultiplatformExtension
import org.jetbrains.kotlin.gradle.dsl.kotlinExtension
import org.jetbrains.kotlin.gradle.plugin.KotlinDependencyHandler
import java.io.File
import java.util.*

val Project.signumVersionCatalog: VersionCatalog
    get() = extensions.getByType<VersionCatalogsExtension>().named("signum")

val Project.VcLibVersions get() = VcLibVersions(this)

inline fun Project.commonApiDependencies(): List<String> {
    project.AspVersions.versions["signum"] = VcLibVersions.signum
    project.AspVersions.versions["supreme"] = VcLibVersions.supreme
    project.AspVersions.versions["mldsa"] = VcLibVersions.mldsa
    project.AspVersions.versions["awesn1"] = VcLibVersions.awesn1

    return listOf(
        coroutines(),
        datetime(),
        // ML-DSA for holder keys: these pull in Supreme, Indispensable Josef and Indispensable Cosef, but not PKIX
        addDependency("at.asitplus.signum:supreme-mldsa", "mldsa"),
        addDependency("at.asitplus.signum:cosef-mldsa", "mldsa"),
        addDependency("at.asitplus.signum:josef-mldsa", "mldsa"),
        addDependency("at.asitplus.signum:indispensable-pkix", "signum"),
        addDependency("at.asitplus.awesn1:core", "awesn1"),
        addDependency("at.asitplus.awesn1:crypto", "awesn1"),
        addDependency("at.asitplus.awesn1:oids", "awesn1"),
    )
}

inline fun KotlinDependencyHandler.commonImplementationAndApiDependencies() {
    project.commonApiDependencies().forEach { dep -> api(dep) }
    commonImplementationDependencies()
}


inline fun KotlinDependencyHandler.commonImplementationDependencies() {
    implementation(project.ktor("http"))
    implementation(project.napier())
    implementation(project.ktor("utils"))
}

class VcLibConventions : K2Conventions() {
    override fun apply(target: Project) {
        target.keepAndroidJvmTarget = true // keep androidJvmMain wiring even if no AGP is applied

        if (target.rootProject != target) {
            target.pluginManager.apply("org.jetbrains.kotlin.multiplatform")
            target.pluginManager.apply("org.jetbrains.kotlin.plugin.serialization")
            if (target.hasAndroidSdk() && !target.skipsAndroid()) {
                target.pluginManager.apply("com.android.kotlin.multiplatform.library")
                // Adds lintAndroidMain, configured in vckAndroid()
                target.pluginManager.apply("com.android.lint")
            }
            target.pluginManager.apply("signing")
            target.pluginManager.apply("org.jetbrains.dokka")
            target.pluginManager.apply("de.infix.testBalloon")
            // Reads test resources (`src/*Test/resources`) on every target, see DEVELOPMENT.md
            target.pluginManager.apply("com.goncalossilva.resources")
            super.apply(target)
            //if we do this properly, cinterop (swift-klib) blows up, so we hack!
            target.afterEvaluate {
                val sourceSets = (project.kotlinExtension as KotlinMultiplatformExtension).sourceSets
                sourceSets
                    .filter { it.name.endsWith("Test") }
                    .forEach { it.dependencies { addTestExtensions() } }
                sourceSets.findByName("commonTest")?.dependencies {
                    implementation("com.goncalossilva:resources:${project.VcLibVersions.kotlinxResources}")
                }

                tasks.withType<Test>().configureEach {
                    maxHeapSize = "8G"
                }
            }
        }
    }
}

fun KotlinMultiplatformExtension.vckAndroid(minSdkOverride: Int? = null) {
    if (!project.hasAndroidSdk()) {
        project.logger.lifecycle("  \u001b[7m\u001b[1mAndroid SDK not found; skipping Android artifact.\u001b[0m")
        return
    }
    val compat = project.androidJvmTarget
    targets.withType<KotlinMultiplatformAndroidLibraryTarget>().configureEach {
        compilations.configureEach {
            if (name.contains("test", ignoreCase = true)) {
                if (project.raiseAndroidTestToJdkTarget) compileTaskProvider.configure {
                    compilerOptions.jvmTarget.set(JvmTarget.fromTarget(project.jvmTarget))
                }
            } else compileTaskProvider.configure {
                compilerOptions.jvmTarget.set(JvmTarget.fromTarget(compat!!))
            }
        }

        namespace = "${project.group}.${project.name.replace('-', '.')}"
        minSdk = project.androidMinSdk
        minSdkOverride?.let {
            project.logger.lifecycle("  \u001b[7m\u001b[1m" + "Overriding Android defaultConfig minSDK to $minSdkOverride for project ${project.name}" + "\u001b[0m")
            minSdk = it
        }
        compileSdk = project.androidCompileSdk
        lint {
            // Fails on calls that need a newer API than minSdk, also in commonMain, e.g. MutableList.removeFirst()
            // since compileSdk 35: https://youtrack.jetbrains.com/issue/KT-71375
            checkOnly += "NewApi"
        }

        withDeviceTestBuilder {
            sourceSetTreeName = "test"
        }.configure {
            instrumentationRunnerArguments["timeout_msec"] = "2400000"
            instrumentationRunnerArguments["TESTBALLOON_REPORTING_PATH_LIMIT"] = "400"
            managedDevices {
                localDevices {
                    create("pixelAVD").apply {
                        device = "Pixel 4"
                        apiLevel = 35
                        systemImageSource = "aosp-atd"
                    }
                }
            }
        }
        packaging {
            listOf(
                "org/bouncycastle/pqc/crypto/picnic/lowmcL5.bin.properties",
                "org/bouncycastle/pqc/crypto/picnic/lowmcL3.bin.properties",
                "org/bouncycastle/pqc/crypto/picnic/lowmcL1.bin.properties",
                "org/bouncycastle/x509/CertPathReviewerMessages_de.properties",
                "org/bouncycastle/x509/CertPathReviewerMessages.properties",
                "org/bouncycastle/pkix/CertPathReviewerMessages_de.properties",
                "org/bouncycastle/pkix/CertPathReviewerMessages.properties",
                "/META-INF/{AL2.0,LGPL2.1}",
                "win32-x86-64/attach_hotspot_windows.dll",
                "win32-x86/attach_hotspot_windows.dll",
                "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
                "META-INF/licenses/*",
                "META-INF/LICENSE.*",
                //noinspection WrongGradleMethod
            ).forEach { resources.excludes.add(it) }
        }
    }
    sourceSets.whenObjectAdded {
        if (this.name == "androidDeviceTest") {
            dependencies {
                implementation("de.infix.testBalloon:testBalloon-framework-core:${project.AspVersions.testballoon}")
                implementation("androidx.test:runner:${project.AspVersions.androidTestRunner}")
            }
        }
    }
    sourceSets.findByName("androidDeviceTest")?.dependencies {
        implementation("de.infix.testBalloon:testBalloon-framework-core:${project.AspVersions.testballoon}")
        implementation("androidx.test:runner:${project.AspVersions.androidTestRunner}")
    }
    project.extensions.getByType<KotlinMultiplatformAndroidComponentsExtension>().apply {
        onVariants { v ->
            // Configure the instrumented-test APK only
            v.androidTest?.manifestPlaceholders?.put("testLargeHeap", "true")
        }
    }
}

/**
 * Whether the project opts out of Android with `vck.skipAndroid=true` in its own `gradle.properties`, e.g. iOS-only
 * modules: the Android plugin would otherwise create an Android target without a namespace.
 */
fun Project.skipsAndroid() = findProperty("vck.skipAndroid")?.toString()?.toBoolean() == true

fun Project.hasAndroidSdk() = resolveAndroidSdk(this)?.let { it -> isValidAndroidSdk(it) } == true

private fun resolveAndroidSdk(project: Project): File? {
    // Highest precedence: ANDROID_SDK_ROOT (preferred), then ANDROID_HOME (legacy)
    val env = System.getenv()
    val fromEnv = listOf("ANDROID_SDK_ROOT", "ANDROID_HOME")
        .asSequence()
        .mapNotNull { env[it]?.takeIf { it.isNotBlank() } }
        .map(::File)
        .firstOrNull { it.exists() }

    if (fromEnv != null) return fromEnv

    // Fallback: local.properties (common on dev machines)
    val localProps = File(project.rootDir, "local.properties")
    if (localProps.exists()) {
        Properties().apply {
            localProps.inputStream().use(::load)
            (getProperty("sdk.dir") ?: getProperty("android.sdk.path"))?.let {
                val f = File(it)
                if (f.exists()) return f
            }
        }
    }
    return null
}

private fun isValidAndroidSdk(sdk: File): Boolean {
    val platformsOk = File(sdk, "platforms").listFiles()?.any { it.isDirectory } == true
    val buildToolsOk = File(sdk, "build-tools").listFiles()?.any { it.isDirectory } == true
    return platformsOk && buildToolsOk
}
