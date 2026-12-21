import at.asitplus.gradle.VcLibVersions
import at.asitplus.gradle.commonImplementationAndApiDependencies
import at.asitplus.gradle.envExtra
import at.asitplus.gradle.exportXCFramework
import at.asitplus.gradle.setupDokka
import at.asitplus.gradle.vckAndroid

plugins {
    id("at.asitplus.gradle.vclib-conventions")
}

/* required for maven publication */
val artifactVersion: String by extra
group = "at.asitplus.wallet"
version = artifactVersion


val disableAppleTargets by envExtra
kotlin {
    jvm()
    vckAndroid()
    if ("true" != disableAppleTargets) {
        iosArm64()
        iosSimulatorArm64()

    }
    sourceSets {
        commonMain {
            dependencies {
                api(project(":vck"))
                implementation("org.multipaz:multipaz:${VcLibVersions.multipaz}")
                implementation("org.multipaz:multipaz-longfellow:${VcLibVersions.multipaz}")
                commonImplementationAndApiDependencies()
            }
        }
        commonTest {
            // The manual's examples, see "Documentation Examples" in DEVELOPMENT.md
            kotlin.srcDir(layout.projectDirectory.dir("../docs/examples/vck-longfellow/commonTest/kotlin"))
        }
    }
}

/*
 * multipaz-longfellow accesses its Rust backend through the JNA .aar on Android. Kotest's engine pulls in JVM-only
 * terminal (mordant) and coroutines-debug dependencies, which bring the plain JNA .jar and cause duplicate classes
 * in the Android device test.
 */
configurations.matching { it.name.contains("AndroidDeviceTest", ignoreCase = true) }.configureEach {
    exclude(group = "com.github.ajalt.mordant")
    exclude(group = "org.jetbrains.kotlinx", module = "kotlinx-coroutines-debug")
}

if ("true" != disableAppleTargets) exportXCFramework(
    "VckLongfellowKmm",
    transitiveExports = true,
    static = false,
    project(":vck"),
)

val javadocJar = setupDokka(baseUrl = "https://github.com/a-sit-plus/vck/tree/main/")

publishing {
    publications {
        withType<MavenPublication> {
            if (this.name != "relocation") artifact(javadocJar)
            pom {
                name.set("VC-K Longfellow")
                description.set("Kotlin Multiplatform library implementing longfellow-zk backend for VCK")
                url.set("https://github.com/a-sit-plus/vck")
                licenses {
                    license {
                        name.set("The Apache License, Version 2.0")
                        url.set("http://www.apache.org/licenses/LICENSE-2.0.txt")
                    }
                }
                developers {
                    developer {
                        id.set("nodh")
                        name.set("Christian Kollmann")
                        email.set("christian.kollmann@a-sit.at")
                    }
                    developer {
                        id.set("opsiv")
                        name.set("Henrik Zant")
                        email.set("henrik.zant@a-sit.at")
                    }
                }
                scm {
                    connection.set("scm:git:git@github.com:a-sit-plus/vck.git")
                    developerConnection.set("scm:git:git@github.com:a-sit-plus/vck.git")
                    url.set("https://github.com/a-sit-plus/vck")
                }
            }
        }
    }
    repositories {
        mavenLocal {
            signing.isRequired = false
        }
    }
}

signing {
    val signingKeyId: String? by project
    val signingKey: String? by project
    val signingPassword: String? by project
    useInMemoryPgpKeys(signingKeyId, signingKey, signingPassword)
    sign(publishing.publications)
}