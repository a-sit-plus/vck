// Standalone build for the VC-K 9.0 side of the migration guide (docs/docs/migration.md).
// It must never include the root build or ../signum, so that the released 9.0.0 artefacts are used.
pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}
dependencyResolutionManagement {
    repositories {
        // No mavenLocal(): locally published VC-K builds must not shadow the released version.
        mavenCentral()
    }
}
rootProject.name = "vck-migration-legacy"
