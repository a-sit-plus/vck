import at.asitplus.gradle.dokka
import at.asitplus.gradle.html
import org.jetbrains.dokka.gradle.tasks.DokkaBaseTask
import java.time.Duration

plugins {
    val kotlinVer = System.getenv("KOTLIN_VERSION_ENV")?.ifBlank { null } ?: libs.versions.kotlin.get()
    val testballoonVer =
        System.getenv("TESTBALLOON_VERSION_OVERRIDE")?.ifBlank { null } ?: libs.versions.testballoon.get()
    id("de.infix.testBalloon") version testballoonVer apply false
    kotlin("multiplatform") version kotlinVer apply false
    kotlin("plugin.serialization") version kotlinVer apply false
    id("com.android.kotlin.multiplatform.library") version libs.versions.agp.get() apply (false)
    alias(libs.plugins.asp)
    alias(libs.plugins.skie) apply false
}

val dokkaDir = rootProject.layout.buildDirectory.dir("docs")
dokka {
    dokkaPublications.html {
        outputDirectory.set(dokkaDir)
        includes.from("README.md")
    }
    // The manual's look: the VC-K logo on a bright header (docs/dokka-theme/logo-styles.css replaces Dokka's own).
    pluginsConfiguration.html {
        customStyleSheets.from("docs/dokka-theme/logo-styles.css")
        customAssets.from("vck-dark.png")
    }
}


tasks.getByName("dokkaGenerate") {
    this as DokkaBaseTask
    doLast {
        files(
            "vck-dark.png",
            "vck-light.png",
            "eu.svg",
        ).files.forEach { it.copyTo(File("${dokkaDir.get()}/${it.name}"), overwrite = true) }
    }
}


subprojects {
    rootProject.dependencies.add("dokka", this)
}

val artifactVersion: String by extra
group = "at.asitplus.wallet"
version = artifactVersion

//massive timeouts for nexus publishing to cope with the sheer number and size of artefacts
nexusPublishing {
    transitionCheckOptions {
        maxRetries.set(200)
        delayBetween.set(Duration.ofSeconds(20))
    }
    connectTimeout.set(Duration.ofMinutes(15))
    clientTimeout.set(Duration.ofMinutes(15))
}

// The manual in docs/: Zensical, with the API docs and the changelog copied in. See DEVELOPMENT.md.

/**
 * Compiles and runs the old half of the migration guide against the released VC-K 9.0.0 from Maven Central.
 * A build of its own, because the old and the current artefacts share coordinates and packages.
 */
val migrationLegacyExamples = tasks.register<Exec>("migrationLegacyExamples") {
    group = "documentation"
    description = "Runs the migration guide's examples for the released VC-K 9.0."
    workingDir(rootDir)
    commandLine("./gradlew", "-p", "docs/migration-legacy", "--console=plain", "test")
}

val checkDocsSnippets = tasks.register<Exec>("checkDocsSnippets") {
    group = "documentation"
    description = "Fails on verbatim code in the manual and on unused, missing or misplaced example regions."
    workingDir(rootDir)
    commandLine("python3", "-I", "docs/tools/check_docs_snippets.py")
}

val copyChangelog = tasks.register("copyChangelog") {
    group = "documentation"
    description = "Copies CHANGELOG.md into the manual."
    // One file, not a Copy into docs/docs, which would claim the whole folder as this task's output.
    val source = rootDir.resolve("CHANGELOG.md")
    val target = rootDir.resolve("docs/docs/CHANGELOG.md")
    inputs.file(source)
    outputs.file(target)
    doLast { source.copyTo(target, overwrite = true) }
}

/** The test tasks running the manual's compiled examples (package `examples.*`). */
val docsExampleTests = listOf(":vck-openid:jvmTest")

// A docs build runs only the examples of those test tasks. Never combine it with a full test run in one invocation.
if (gradle.startParameter.taskNames.any { it.substringAfterLast(':').startsWith("docs") }) {
    docsExampleTests.forEach { path ->
        project(path.substringBeforeLast(':')).tasks.withType<Test>().matching { it.name == path.substringAfterLast(':') }
            .configureEach { filter.setIncludePatterns("examples.*") }
    }
}

val docsPrepare = tasks.register<Sync>("docsPrepare") {
    group = "documentation"
    description = "Generates everything the manual includes: API docs, changelog copy, and the example tests."
    dependsOn(checkDocsSnippets, copyChangelog, migrationLegacyExamples)
    dependsOn(docsExampleTests)
    from(tasks.named("dokkaGenerate").map { dokkaDir })
    into(rootDir.resolve("docs/docs/dokka"))
    // One bright scheme, as in the manual: drop Dokka's dark mode, which a script in each page switches on.
    filesMatching("**/*.html") {
        filter { line ->
            line.replace("classList.add(\"theme-dark\")", "classList.remove(\"theme-dark\")")
                .replace("class=\"navigation theme-dark\"", "class=\"navigation\"")
                // The README's logo for GitHub's dark mode would be white on white.
                .replace("<source media=\"(prefers-color-scheme: dark)\" srcset=\"vck-light.png\">", "")
        }
    }
}

tasks.register<Exec>("docsBuild") {
    group = "documentation"
    description = "Builds the manual into docs/site."
    dependsOn(docsPrepare)
    workingDir(rootDir.resolve("docs"))
    commandLine("zensical", "build", "--clean", "--strict")
}
