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

val generatedVersionDirectory = layout.buildDirectory.dir("generated/sources/version/commonMain/kotlin")
val generateVckVersion by tasks.registering {
    inputs.property("artifactVersion", artifactVersion)
    outputs.dir(generatedVersionDirectory)
    doLast {
        generatedVersionDirectory.get().file("at/asitplus/wallet/lib/BuildProperties.kt").asFile.apply {
            parentFile.mkdirs()
            writeText(
                """
                package at.asitplus.wallet.lib

                /** Build information for the VC-K core library. */
                object BuildProperties {
                    const val vckVersion: String = "${inputs.properties.getValue("artifactVersion")}"
                }
                """.trimIndent() + "\n"
            )
        }
    }
}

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
            kotlin.srcDir(generateVckVersion)
            dependencies {
                api(project(":openid-data-classes"))
                api(project(":etsi-data-classes"))
                api(project(":sd-jwt-type-metadata"))
                api("io.github.z4kn4fein:semver:${VcLibVersions.semver}")
                commonImplementationAndApiDependencies()
            }
        }
        commonTest {
            // The manual's examples, see "Documentation Examples" in DEVELOPMENT.md
            kotlin.srcDir(layout.projectDirectory.dir("../docs/examples/vck/commonTest/kotlin"))
            // Shares the lists of trusted entities in `etsi-data-classes/src/commonTest/resources/lote`
            resources.srcDir(layout.projectDirectory.dir("../etsi-data-classes/src/commonTest/resources"))
            dependencies {
                implementation("com.squareup.okio:okio:3.15.0")
            }
        }
        jvmTest {
            dependencies {
                implementation("at.asitplus.signum:indispensable-josef:${VcLibVersions.signum}")
                implementation("com.nimbusds:nimbus-jose-jwt:9.31")
                implementation(kotlin("reflect"))
                implementation("org.json:json:${VcLibVersions.Jvm.json}")
                implementation("com.authlete:cbor:${VcLibVersions.Jvm.`authlete-cbor`}")
            }
        }
    }
}
if ("true" != disableAppleTargets) exportXCFramework(
    name = "VckKmm",
    transitiveExports = true,
    static = false,
    project(":openid-data-classes"),
    project(":sd-jwt-type-metadata"),
    "io.github.z4kn4fein:semver:${VcLibVersions.semver}"
)

val javadocJar = setupDokka(baseUrl = "https://github.com/a-sit-plus/vck/tree/main/")

publishing {
    publications {
        withType<MavenPublication> {
            if (this.name != "relocation") artifact(javadocJar)
            pom {
                name.set("VC-K")
                description.set("Kotlin Multiplatform library implementing the W3C VC Data Model")
                url.set("https://github.com/a-sit-plus/vck")
                licenses {
                    license {
                        name.set("The Apache License, Version 2.0")
                        url.set("http://www.apache.org/licenses/LICENSE-2.0.txt")
                    }
                }
                developers {
                    developer {
                        id.set("JesusMcCloud")
                        name.set("Bernd Prünster")
                        email.set("bernd.pruenster@a-sit.at")
                    }
                    developer {
                        id.set("nodh")
                        name.set("Christian Kollmann")
                        email.set("christian.kollmann@a-sit.at")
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
