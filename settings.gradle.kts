pluginManagement {
    includeBuild("conventions-vclib")
    repositories {
        google()
        gradlePluginPortal()
        mavenCentral()
        maven {
            url = uri("https://raw.githubusercontent.com/a-sit-plus/gradle-conventions-plugin/mvn/repo")
            name = "aspConventions"
        }
    }
}

plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}


rootProject.name = "vc-k"
include(":openid-data-classes")
include(":csc-data-classes")
include(":etsi-data-classes")
include(":vck")
include(":vck-openid")
include(":vck-openid-ktor")
include(":rfc3986-uri-syntax")
include(":sd-jwt-type-metadata")
include(":vck-longfellow")
// The XCFramework bundle has only Apple targets; without them it has none, and Gradle refuses to configure it.
val disableAppleTargets = providers.environmentVariable("disableAppleTargets")
    .orElse(providers.gradleProperty("disableAppleTargets")).orNull
if (disableAppleTargets != "true") include(":vck-ios")


// A Signum checkout beside this one replaces the published Signum, unless disableSignumCompositeBuild=true (for example,
// while that checkout is on a Signum version VC-K has not migrated to yet).
val disableSignumCompositeBuild = providers.environmentVariable("disableSignumCompositeBuild")
    .orElse(providers.gradleProperty("disableSignumCompositeBuild")).orNull
val signumFile = file("../signum/build.gradle.kts")
if (signumFile.exists() && disableSignumCompositeBuild == "true") {
    logger.warn("Detected signum in ${signumFile.absolutePath}, not included: disableSignumCompositeBuild=true.")
} else if (signumFile.exists()) {
    logger.warn("Detected signum in ${signumFile.absolutePath}.")
    logger.warn("Including signum as composite build.")
    includeBuild("../signum")
}

dependencyResolutionManagement {
    repositories {
        mavenLocal()
        mavenCentral()
    }
}
