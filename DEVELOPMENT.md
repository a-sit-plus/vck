# Development

Setup, build, test, and publishing for VC-K. For what the code does see [README.md](README.md); for how it is
organized and where to make changes see [ARCHITECTURE.md](ARCHITECTURE.md).

## Prerequisites

* JDK 21 (the JVM target; Android targets stay on Java 17).
* Set the path to an Android SDK in `local.properties`, or the project will fail to load.

Build conventions (source sets, targets, publishing) come from the composite build under `conventions-vclib/`
(plugin id `at.asitplus.gradle.vclib-conventions`). Dependency versions are centralized in
`gradle/libs.versions.toml` — **do not** add `kotlinx-serialization` or crypto dependencies manually; they are
provided transitively via [Signum](https://github.com/a-sit-plus/signum) and the conventions plugin.

## Dev Container

The [Dev Container](.devcontainer/devcontainer.json) provides JDK 17, the Android build SDK, Python 3, Codex CLI,
and Claude Code, for JVM tests and Android library builds. It has no Apple targets and no Android emulator, and
Android tasks need an x86-64 host. Building the image accepts the Android SDK license.

The container is the execution boundary: both agents run in it without their own sandbox and without permission
prompts. They can change everything in the mounted checkout, so give them a dedicated clone, for example
`~/agents/vck`, and treat it as untrusted: never build, sync Gradle, or run Git in it on the host.

Use separate containers for the agents and for IDEA. Both mount the same clone, so do not run Gradle in both at
the same time.

| | CLI container | IDEA container (optional) |
|---|---|---|
| Purpose | Run the agents | Edit, sync Gradle, review |
| Created by | Dev Container CLI | IDEA |
| Configuration | `.devcontainer/` of the primary checkout | `.devcontainer/` of the agent clone |
| SSH agent and Git identity | Not forwarded | Forwarded or copied by IDEA |

### Running the agents

With Docker and Node.js on the host, run from the root of the **primary checkout**:

```sh
npx --yes @devcontainers/cli@0.90.0 up --workspace-folder ~/agents/vck --config .devcontainer/devcontainer.json
npx --yes @devcontainers/cli@0.90.0 exec --workspace-folder ~/agents/vck --config .devcontainer/devcontainer.json bash
```

Never use the configuration of the clone here: the agents can change it, and its `initializeCommand` and mounts
apply to the host.

In the container, sign in once with `codex login --device-auth` or `claude`, then start `codex` or `claude`.

To take over agent work, run `git fetch ~/agents/vck <branch>` in the primary checkout and review the diff there
before you build, especially `*.gradle.kts`, `gradle/`, `gradle.properties`, `gradlew`, and `conventions-vclib/`.

### Updating the agents

The agents cannot update themselves.

1. Bump `CODEX_VERSION` or `CLAUDE_CODE_VERSION` in the [Dockerfile](.devcontainer/Dockerfile) of the primary
   checkout.
2. Run the `up` command above with `--remove-existing-container`; without it, the old container is reused. This
   ends running agent sessions, but keeps sign-ins and caches.
3. Bring the same change into the agent clone. The IDEA container needs no rebuild.

Rebuild in the same way after any other change to the image, for example to add a missing Android SDK package to
the `sdkmanager` command. In that case, rebuild the IDEA container too.

### Using IntelliJ IDEA

1. In **Settings | Advanced Settings | Dev Containers**, clear **Open devcontainer projects natively**: native mode
   runs the IDE and its plugins on the host.
2. Run `diff -r .devcontainer ~/agents/vck/.devcontainer` in the primary checkout. Continue only if both match,
   because IDEA uses the configuration of the clone.
3. Open the `devcontainer.json` of the clone with **File | Remote Development | Dev Containers** and mount the local
   sources. Do not connect to the CLI container.

IDEA forwards your SSH agent into its container. So do not start agents there, cancel every key prompt that you did
not trigger, and never let IDEA remember a key choice.

| Problem | Solution |
|---|---|
| `sdk.dir` in `local.properties` points to the host, or the Gradle JVM breaks after every rebuild | IDEA runs in native mode or is connected to an existing container. Remove the `sdk.dir` line and open the clone as described above. |
| Gradle JVM is invalid in a new container | Select `/usr/lib/jvm/java-17-openjdk-amd64` (`arm64` on ARM64 hosts) in the Gradle settings. |
| `copy-gradle-distribution: not found`, or wrong agent versions | Most likely an outdated image. Find it with `docker inspect --format '{{.Image}}' <container>`, remove the container (`docker rm -f`) and the image (`docker rmi`), and open the clone again. |
| IDE backend is broken | While no Dev Container runs, run `docker volume rm jb_devcontainers_shared_volume`. |

In Emacs, open the files through TRAMP, for example `/docker:node@<container>:/workspaces/vck/`, so that Magit runs
Git in the container.

### Volumes and caches

Each container keeps its Gradle cache and the agents' configuration, including sign-ins, in its own volumes
`vck-gradle-*`, `vck-codex-*`, and `vck-claude-*`, which outlive a rebuild. To reset an agent, remove its volumes
while no Dev Container runs, for example with
`docker volume ls --quiet --filter name=vck-claude- | xargs docker volume rm`.

All containers share the read-only volume `gradle-ro-cache`, a copy of the dependencies and wrapper distributions
in your host's Gradle User Home. The agents can read everything in it, including dependencies from private
repositories. To seed or refresh it, stop every Dev Container and run this from the root of the primary checkout:

```sh
.devcontainer/seed-gradle-cache.sh
```

The container also mounts the directory `signum` beside the clone, with write access, for the
[Signum composite build](#signum-composite-build). Keep the agents' Signum clone there, for example in
`~/agents/signum`, never beside your primary checkouts, and take over changes by fetching, as for VC-K.

## Signum composite build

To develop against [Signum](https://github.com/a-sit-plus/signum) — e.g. to test changes there against VC-K
without publishing — clone it into a directory called `signum` beside this repository; `settings.gradle.kts`
then picks it up as a composite build automatically and it takes precedence over the published `signum` artifact
pinned in `gradle/libs.versions.toml`. Remove `../signum` to go back to the published version.

## Building & testing

Tests run on **TestBalloon** (`val Name by testSuite { "..." { ... } }`) with **Kotest** matchers and property
testing (`shouldBe`, `Arb`, `checkAll`). Put credential/serialization tests in `commonTest` so they exercise all
platforms; use `jvmTest` for fast local feedback and JVM-only dependencies.

Keep captured artifacts — published trust lists, signed objects, certificates, spec examples — as files in
`src/commonTest/resources/<topic>/` and read them with `Resource("<topic>/<file>").readText()` (or `readBytes()`) from
[kotlinx-resources](https://github.com/goncalossilva/kotlinx-resources), which the conventions plugin applies to every
module. It works on JVM, Android device tests, and the iOS simulator. To share files between modules, add the owning
module's directory with `resources.srcDir(...)` (see `vck/build.gradle.kts`, which reads the LoTE lists of
`etsi-data-classes`). Keep small JSON written for a single test inline, next to its assertions.

Prefer module-scoped tasks — the root `compileKotlin` task is **ambiguous** in this multiplatform build (candidates
`compileKotlinJvm`, `compileKotlinIosArm64`, …) and fails on name resolution before showing any source error.
Start narrow, then widen to `:module:check` or `build` once the focused surface is clean.

```bash
./gradlew :vck:jvmTest                       # fastest feedback loop (also :vck-openid:jvmTest, :vck-openid-ktor:jvmTest)
./gradlew :vck:compileKotlinJvm              # quick JVM compile for one module
./gradlew :vck-openid:jvmTest --tests '*OpenId4VpSdJwtProtocolTest*'   # --tests filtering works with TestBalloon
./gradlew :csc-data-classes:check            # full checks for a single module
./gradlew lintAndroidMain                    # Android Lint, NewApi only (also run by CI on Android)
./gradlew build                              # build everything
```

IDE run configs live under `.run/` (Test VCK / OpenID / KTOR). Set the environment variable
`disableAppleTargets=true` to skip iOS targets for faster local builds on non-Mac machines.

## Publishing

Create a GPG key with `gpg --gen-key`, and export it with `gpg --keyring secring.gpg --export-secret-keys > ~/.gnupg/secring.gpg`. Be sure to publish it with `gpg --keyserver keyserver.ubuntu.com --send-keys <your-key-id>`. See also the information in the [Gradle docs](https://docs.gradle.org/current/userguide/signing_plugin.html).

Create a user token for your Nexus account on <https://s01.oss.sonatype.org/> (in your profile) to use as `sonatypeUsername` and `sonatypePassword`.

Configure your `~/.gradle/gradle.properties`:

```properties
signing.keyId=<last-8-chars>
signing.password=<private-key-password>
signing.secretKeyRingFile=<path-of-your-secring>
sonatypeUsername=<user-token-name>
sonatypePassword=<user-token-password>
```

To run the pipeline from GitHub, export your GPG key with `gpg --export-secret-keys --armor <keyid> | tee <keyid>.asc` and set the following environment variables:

```shell
ORG_GRADLE_PROJECT_signingKeyId=<last-8-chars>
ORG_GRADLE_PROJECT_signingKey=<ascii-armored-key>
ORG_GRADLE_PROJECT_signingPassword=<private-key-password>
ORG_GRADLE_PROJECT_sonatypeUsername=<user-token-name>
ORG_GRADLE_PROJECT_sonatypePassword=<user-token-password>
```

Actually, these environment variables are read from the repository secrets configured on Github.

Publish with:

```shell
./gradlew clean publishToSonatype
```

To also release the artifacts to Maven Central run:

```shell
./gradlew clean publishToSonatype closeAndReleaseSonatypeStagingRepository
```

## Swift package

The `vck-ios` module is not published to Maven, but as `VckIos.xcframework` attached to the GitHub release, referenced
by the root `Package.swift`. Swift Package Manager reads `Package.swift` at the version tag, so the tag has to contain
the checksum of the released XCFramework. Hence, do not push the release tag manually: run the workflow
"Publish Swift Package" on the release commit with the version, which builds the XCFramework, updates `Package.swift`,
commits and tags that version, pushes both to the branch it ran on, and uploads the XCFramework to the GitHub release.

To test the Swift package in an iOS app with a local build of `vck-ios`:

```shell
./gradlew :vck-ios:assembleVckIosDebugXCFramework
```

Then add this checkout to the app as a local package (in Xcode: *Add Package Dependencies…* → *Add Local…*), and
link the product `VckIos`. As long as `vck-ios/build/XCFrameworks/debug/VckIos.xcframework` exists, `Package.swift`
uses it instead of the release; delete it, e.g. with `./gradlew :vck-ios:clean`, to test the released XCFramework.
After rebuilding it, use *File* → *Packages* → *Reset Package Caches* in Xcode.

To test the published package end to end before a release, run "Publish Swift Package" on the branch with a
pre-release version, e.g. `10.0.0-alpha.1`: it pushes the commit updating `Package.swift` and the tag to that branch,
and creates a pre-release on GitHub. Then depend on it with `.package(url: "https://github.com/a-sit-plus/vck",
exact: "10.0.0-alpha.1")`. Swift Package Manager only resolves pre-releases for requirements that name one.
GitHub runs a manually dispatched workflow only if it exists on the default branch too.

The Swift adapters in `Sources/VckIosSwift` are the target `VckIosSwift` of `Package.swift`, compiled by Swift
Package Manager against the XCFramework. `.github/scripts/test-swift-package.sh` builds the debug XCFramework and
runs their tests in `Tests/VckIosSwiftTests` on an arm64 iPhone simulator, as the `swiftRunner` of the test matrix
does in CI. The XCFramework has no x86_64 simulator slice, so build the package for a concrete simulator (Xcode's
scheme is `vck`), not for "Any iOS Simulator Device". Linking frameworks and running iOS tests
(`./gradlew :vck-ios:iosSimulatorArm64Test`) requires macOS with Xcode.
