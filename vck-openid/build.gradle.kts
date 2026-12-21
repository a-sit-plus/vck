import at.asitplus.gradle.VcLibVersions
import at.asitplus.gradle.commonImplementationDependencies
import at.asitplus.gradle.envExtra
import at.asitplus.gradle.exportXCFramework
import at.asitplus.gradle.ktor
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
                api(project(":openid-data-classes"))
                api("io.github.z4kn4fein:semver:${VcLibVersions.semver}")
                commonImplementationDependencies()
            }
        }

        commonTest {
            // The manual's examples, see "Documentation Examples" in DEVELOPMENT.md
            kotlin.srcDir(layout.projectDirectory.dir("../docs/examples/vck-openid/commonTest/kotlin"))
        }

        jvmTest {
            kotlin.srcDir(layout.projectDirectory.dir("../docs/examples/vck-openid/jvmTest/kotlin"))
            dependencies {
                implementation("at.asitplus.signum:indispensable-josef:${VcLibVersions.signum}")
                implementation("org.json:json:${VcLibVersions.Jvm.json}")
                // HTTP stacks of the manual's examples (docs/examples/vck-openid/jvmTest), not used by the library
                implementation("com.squareup.okhttp3:okhttp:${VcLibVersions.Docs.okhttp}")
                implementation("org.springframework:spring-web:${VcLibVersions.Docs.springWeb}")
                implementation("org.http4k:http4k-core:${VcLibVersions.Docs.http4k}")
                implementation(ktor("server-core"))
                implementation(ktor("server-test-host"))
            }
        }
    }
}

if ("true" != disableAppleTargets) exportXCFramework(
    "VckOpenIdKmm",
    transitiveExports = true,
    static = false,
    project(":vck"),
    project(":openid-data-classes"),
    "io.github.z4kn4fein:semver:${VcLibVersions.semver}",
)

val javadocJar = setupDokka(baseUrl = "https://github.com/a-sit-plus/vck/tree/main/")

publishing {
    publications {
        withType<MavenPublication> {
            if (this.name != "relocation") artifact(javadocJar)
            pom {
                name.set("VC-K OpenID")
                description.set("Kotlin Multiplatform library implementing the W3C VC Data Model, with OpenId protocol implementations")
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

