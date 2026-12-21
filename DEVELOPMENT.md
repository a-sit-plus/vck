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

The [Dev Container configuration](.devcontainer/devcontainer.json) provides JDK 17, the Android build SDK,
Python 3, Zensical with the mike fork for the manual, Codex CLI, and Claude Code. Building the image automatically accepts the Android SDK license. You
can run JVM tests and build the Android library in the container. The image disables Apple targets and does not
include an Android emulator. Android tasks need an x86-64 host: on ARM64 hosts, such as Apple silicon Macs,
the container runs ARM64 Linux, for which Google ships no Android build tools, so Android tasks fail while
JVM tests still work.

The agents work in a dedicated clone, described below, and can change every file in it, including its
`.devcontainer/`. The Dev Container tools read that configuration on the host: they run its
`initializeCommand` there on every start and apply its mounts. So always start the container of an agent
clone with the configuration of your primary checkout. From the root of the primary checkout, with Docker
running and Node.js and npm installed on the host, run the following commands for an agent clone in
`~/agents/vck`. The second command opens a shell in the container at `/workspaces/vck`.

```sh
npx --yes @devcontainers/cli@0.90.0 up --workspace-folder ~/agents/vck --config .devcontainer/devcontainer.json
npx --yes @devcontainers/cli@0.90.0 exec --workspace-folder ~/agents/vck --config .devcontainer/devcontainer.json bash
```

In that shell, run `./gradlew :vck:jvmTest` or launch either coding agent. The container is the execution
boundary: the image configures both agents to run without their own sandbox and without permission prompts.
Root owns these settings in `/etc/claude-code/managed-settings.json` and `/etc/codex/config.toml`, so the
agents cannot change them. Root also owns both agent installations, so neither agent can update itself. To
update an agent, bump `CODEX_VERSION` or `CLAUDE_CODE_VERSION` in the
[Dockerfile](.devcontainer/Dockerfile) and rebuild the container.

- **Codex**. Run `codex login --device-auth` once and follow the browser instructions. Start a session with
  `codex`.
- **Claude Code**. Run `claude` and follow the first-run sign-in prompt. To skip that sign-in, run
  `claude setup-token` once on the host and keep the token in your password manager, not in a shell profile.
  `devcontainer.json` passes `CLAUDE_CODE_OAUTH_TOKEN` from the host into each process that the `exec` command
  starts, and only there: the container's configuration never holds it, and `up` does not need it. So set it
  for that one command, for example with the 1Password CLI:

  ```sh
  CLAUDE_CODE_OAUTH_TOKEN="$(op read 'op://<vault>/<item>/<field>')" \
    npx --yes @devcontainers/cli@0.90.0 exec --workspace-folder ~/agents/vck --config .devcontainer/devcontainer.json bash
  ```

  Without it, `claude` falls back to its sign-in prompt. The agents run without permission prompts and can
  read the token, like the sign-in in their volume, but it is valid for a year and not tied to one container,
  so do not pass it to clones you trust less.

The manual's tools are pinned in [docs-requirements.in](.devcontainer/docs-requirements.in) and locked in
[docs-requirements.txt](.devcontainer/docs-requirements.txt). The image installs them with a pinned Python in
`/opt/zensical`, owned by root, and puts `zensical` and `mike` on the `PATH`. For the live preview, run
`zensical serve -a 0.0.0.0:8000` in `docs/` inside the container: the default address listens only inside it.
The container publishes port 8000 to a free port on the host's loopback interface, so that the CLI and IDEA
containers can run side by side. Find it with `docker port <container> 8000` and open that address.

The container mounts the entire checkout with write access, including untracked and ignored files. Use a
dedicated clone for the agents and treat it as untrusted on the host: agents can change build scripts, Git
configuration, and hooks, which run with your permissions when a host tool builds or runs Git in that
directory. Run every build, Gradle sync, and Git command for that clone inside the container, and follow
the agents' work in one of these ways:

- **In the agent session**. Review each change in the Codex or Claude Code session, or ask the agent for
  `git diff`, and let the agent commit. This needs no IDE on the clone and is the simplest option.
- **IntelliJ IDEA**. Use Remote Development, not native mode, because native mode runs the IDE and its
  plugins on the host. In **Settings | Advanced Settings | Dev Containers**, clear **Open devcontainer
  projects natively**. Then open the clone with **File | Remote Development | Dev Containers**, select its
  `devcontainer.json`, and mount the local sources. IDEA downloads an IDE backend into the container, and the
  backend and the Gradle sync run there. If you open the clone as a local project by mistake, choose
  **Preview in Safe Mode** when IDEA asks whether to trust it.

  IDEA reads the `devcontainer.json` of the clone it opens. Before you open the clone, compare its
  configuration with the one of your primary checkout, for example with
  `diff -r .devcontainer ~/agents/vck/.devcontainer` from the primary checkout, and open it only if both
  match.

  IDEA forwards your SSH agent into the container and asks on the host which key to use whenever a process
  in the container requests one. Neither the agents nor Gradle need SSH keys there, so cancel every key
  prompt that you did not trigger yourself, and never let IDEA remember a key choice. IDEA also copies your
  global Git configuration, so commits in that container carry your name and email. Start the agents in
  the container of the Dev Container CLI instead of IDEA's terminal: that container has no SSH agent
  socket, and both containers share the checkout.

  The IDE backend runs as the same user as the agents, so the agents can change it like any other file in
  the container. IDEA keeps its backends in the Docker volume `jb_devcontainers_shared_volume`, which every
  JetBrains Dev Container mounts. To start from a clean backend, remove the volume with
  `docker volume rm jb_devcontainers_shared_volume` while no Dev Container runs.
- **Emacs and Magit**. Open the files through TRAMP, for example `/docker:node@<container>:/workspaces/vck/`,
  so that Magit runs Git in the container.

To take agent work into your primary checkout, fetch it from there, for example
`git fetch ~/agents/vck <branch>`. Fetching runs nothing from the agent clone. Review the diff in your
primary checkout before you build, especially changes to `*.gradle.kts`, `gradle/`, `gradle.properties`,
`gradlew`, and `conventions-vclib/`. Diffs shown inside the container come from the agents' environment,
so this host-side review is the one to rely on.

Docker volumes keep the Gradle cache and both agents' configuration directories, including their sign-ins,
across container rebuilds. Each container gets its own volumes, named `vck-gradle-`, `vck-codex-`, and
`vck-claude-` followed by the container's ID. You sign in once per clone, in the container of the Dev
Container CLI where you run the agents, and the CLI and IDEA containers each download the dependencies that
the shared read-only cache, described below, lacks. The agents can write their own configuration, for
example hooks or MCP servers that run commands, so no container shares it: what an agent stores in one
container never runs in another, such as IDEA's container with its SSH agent. The volumes outlive a rebuild,
so to start an agent from a clean configuration, remove its volume while no Dev Container runs, for example
with
`docker volume ls --quiet --filter name=vck-claude- | xargs docker volume rm`.

Every Dev Container mounts the Docker volume `gradle-ro-cache` read-only. It holds a copy of the dependency
cache and the wrapper distributions of your host's Gradle User Home. Gradle looks up dependencies there first
and downloads only the missing ones into the container's own cache, see the
[read-only dependency cache](https://docs.gradle.org/current/userguide/dependency_caching.html#sec:shared-readonly-cache).
The wrapper cannot run a read-only distribution, so a new container copies the distribution of the wrapper
from the volume into its own Gradle User Home. Until you seed the volume, it is empty, and Gradle downloads
everything. To seed or refresh it, stop every Dev Container and run the following command from the root of
the primary checkout:

```sh
.devcontainer/seed-gradle-cache.sh
```

Gradle reads the volume without locks, so the script refuses to run while a Dev Container uses it. It copies
only `caches/modules-2` and `wrapper/dists`, never your `gradle.properties`. The agents can read everything
in the volume, which includes every dependency that a build on your host resolved, also from private
repositories. Seed the volume only from your host, never from a container, because the agents can change the
caches in their container.

Root owns the Android SDK in the image, so Gradle cannot install missing SDK packages. If a build reports
that it could not install one, add the package to the `sdkmanager` command in the
[Dockerfile](.devcontainer/Dockerfile) and rebuild the container.

The supplied configuration mounts no host home directory, SSH agent socket, or Docker socket; only IDEA
adds the forwarding described above.

The container also mounts the directory `signum` beside the clone at `/workspaces/signum`, with write access,
so the [Signum composite build](#signum-composite-build) works in the container. Without a Signum checkout
there, the Dev Container tools create an empty directory before they start the container, and the build uses
the published Signum dependency. The agents can change that Signum checkout just like their clone, and every
host build of a VC-K checkout beside it includes it. So keep each agent clone and its own Signum clone
together in a directory of their own, for example `~/agents/vck` and `~/agents/signum`, never beside your
primary checkouts, and take Signum changes into your primary Signum checkout by fetching, as for VC-K.

## Signum composite build

To develop against [Signum](https://github.com/a-sit-plus/signum) — e.g. to test changes there against VC-K without
publishing — clone it into a directory called `signum` beside this repository; `settings.gradle.kts` then picks it up as
a composite build automatically and it takes precedence over the published `signum` artifact pinned in
`gradle/libs.versions.toml`. Remove `../signum` to go back to the published version, or keep it and set
`disableSignumCompositeBuild=true`, as a Gradle property (for example in `~/.gradle/gradle.properties`) or an
environment variable, for instance while that checkout is on a Signum version VC-K has not migrated to yet.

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

## Documentation

The manual is a [Zensical](https://zensical.org/) site in `docs/`, configured in `docs/zensical.toml`, and published
with the API docs to <https://a-sit-plus.github.io/vck/>, one version per minor release.

### The Golden Rule: No Code in Markdown

**Code never appears verbatim in the manual or the README.** Every code block is included from a named region of a
compiled source, so an API change that breaks an example breaks the build instead of silently rotting the docs.

* A fence in `README.md` or `docs/docs/**/*.md` contains nothing but `--8<--` include lines, such as
  `--8<-- "docs/OpenId4VpVerifierExamples.kt:oid4vp-verifier-request"`.
* The include path is relative to one of the directories under `pymdownx.snippets` → `base_path` in
  `docs/zensical.toml`. The region id follows the colon.
* No Gradle dependency fences either. Coordinates go inline or into a table, without a version number that drifts.
* Exempt are shell commands (`bash`, `shell`) and XML excerpts, because nothing in this build could run them.
  `CHANGELOG.md` is exempt as well; it is not a manual page.

### Documentation Examples

All examples live in `docs/examples`. Each folder there is an additional test source set of its module, wired up in
the module's build script, or a test target of `Package.swift`: the examples are ordinary tests, which the test runs
(`jvmTest`, `allTests`, the iOS simulator and the Android device tests) cover. The docs build does not run them.

| Directory in `docs/examples` | Holds | Test source set |
| --- | --- | --- |
| `vck/commonTest` | Credentials, validation, registering schemes | `:vck` `commonTest` |
| `vck-openid/commonTest` | OpenID4VCI and OpenID4VP flows, DCQL, DC API, trust, the current side of the migration guide | `:vck-openid` `commonTest` |
| `vck-openid/jvmTest` | HTTP stacks other than the Ktor client: OkHttp, Spring, http4k, Ktor server. Their versions are the `Docs` entries of `gradle/libs.versions.toml` | `:vck-openid` `jvmTest` |
| `vck-openid-ktor/jvmTest` | The Ktor clients, fetching credential metadata | `:vck-openid-ktor` `jvmTest` |
| `vck-longfellow/commonTest` | Registering the ZKP backend | `:vck-longfellow` `commonTest` |
| `swift` | Swift examples | test target `VckIosSwiftExamples` of `Package.swift`, run by `:vck-ios:swiftPackageTest` with `iosSimulatorArm64Test` |
| `migration-legacy` | The old side of the migration guide, a build of its own | `migrationLegacyExamples`, run by the root `jvmTest` and `allTests` |

Examples use the test fixtures of their module, e.g. `AuthorizationServerFixture` in `vck-openid`.

* **Package:** Kotlin examples live in `examples.docs` or below.
* **Regions:** mark the shown part with `// --8<-- [start:<id>]` and `// --8<-- [end:<id>]`. Ids are unique across the
  repository and say what they show (`oid4vp-verifier-request`, `migration-…`, `legacy-…`).
* **What goes inside a region:** only what a reader should copy. Fixtures stay above the region, assertions below it.
* **Every example asserts its documented behaviour**, so a passing test means the manual is right. Follow the test
  conventions of the module: TestBalloon `testSuite`, Kotest matchers, Arrange-Act-Assert.
* **Annotations:** write them as a `/* (n)! */` comment at the **start of the line** they explain, never at its end,
  where the marker scrolls out of view in a long line. The page follows the fence with a numbered list of as many
  items as there are markers.
* **Annotation indentation:** a marker at the start of a line renders four columns wide, so such a line is indented
  **four spaces less** in the source than its code requires. If an annotated line has no indentation to give up,
  indent every other line of the region by four spaces instead. Don't let the IDE reformat examples.
* **Listing all annotations:** readers can open only one annotation at a time. Wrap the fence and its list in
  `{% call annotated() %}` and `{% endcall %}` to repeat the list in a collapsed box below the code. Use it where the
  annotations are worth reading in one go (a sequence, a lookup table, or too long for a popup), not for four or fewer
  that only label steps. Both tags start at column 0, even if the fence is indented, and the page needs
  `{% from 'annotations.jinja' import annotated %}`. The macro lives in `docs/macros`.
* Never change an existing region in a way that breaks a page using it. Add a new region. Delete regions no page uses.

### Migration Guide

`docs/docs/migration.md` compares VC-K 9.0 with the current API in content tabs: `=== "VC-K 9.0"` first, then
`=== "VC-K 10.0"`.

* Legacy examples live in the standalone build `docs/examples/migration-legacy` (region ids `legacy-…`). It resolves
  the released VC-K 9.0.0 from Maven Central. It must never include the root build, the `../signum` composite build,
  or `mavenLocal()`. `LegacyGuardTest` fails if the build accidentally resolves current sources; never weaken it.
* Both tabs of a pair do the same with the same data, and look alike. No assertions in either tab.
* The guide has two audiences: people, and the coding assistants they hand the migration to. It states the fate of
  every old name (**Breaks**, **Deprecated**, **Compiles**) and every behaviour change the compiler does not catch.
  Keep the folded box "For LLMs and agents" in step with the page.

### Gradle Tasks

| Task | What it does |
| --- | --- |
| `checkDocsSnippets` | Runs `docs/tools/check_docs_snippets.py`: fails on verbatim code, unknown, ambiguous or unused regions, annotation lists that do not match, and links named "here". |
| `migrationLegacyExamples` | Builds and tests `docs/examples/migration-legacy`. The root `jvmTest` and `allTests` run it. |
| `copyChangelog` | Copies `CHANGELOG.md` into the manual. |
| `docsPrepare` | `checkDocsSnippets`, `copyChangelog`, and the API docs (`dokkaGenerate`) copied to `docs/docs/dokka`. The examples are tests of their modules, see above. |
| `docsBuild` | `docsPrepare` plus `zensical build --clean --strict` in `docs/`. |

### Building the Manual Locally

`zensical` and `mike` come with the Dev Container (see above). Elsewhere, install the locked versions into a virtual
environment and put it on the `PATH` of the Gradle daemon:

```shell
python3 -m venv ~/.venvs/zensical && source ~/.venvs/zensical/bin/activate
pip install -r .devcontainer/docs-requirements.txt
./gradlew docsBuild
(cd docs && zensical serve)      # live preview, after one docsPrepare
```

For text-only changes, after one `docsPrepare`, running `python3 -I docs/tools/check_docs_snippets.py` and
`zensical build --strict` in `docs/` is enough. **Check the exit code, not the log:** Zensical prints "No issues found"
before a missing snippet region aborts the build.

Pages are Jinja templates. `{{ config.extra.links.<key> }}` inserts a link from `[project.extra.links]` in
`docs/zensical.toml`; use it for every external URL used more than once. Any other double braces need
`{% raw %}` … `{% endraw %}`.

### Theme and Social Cards

No check catches drift in the following. Keep them in step by hand.

* **Palette:** the `--vck-*` custom properties at the top of `docs/docs/stylesheets/extra.css` are the colours of the
  manual. `zensical.toml` sets `primary` and `accent` to `custom`, so nothing else in the theme knows them.
* **Tagline:** `site_description` in `docs/zensical.toml` is the text on every social card, the title of the
  homepage's card, and the `description`, `og:description` and `twitter:description` of every page. Keep it identical
  to the tagline under the logo in `docs/docs/index.md`.
* **Fonts:** the site serves Inter and JetBrains Mono itself, so no page contacts Google Fonts. `font = false` in
  `docs/zensical.toml` removes the theme's Google Fonts link, and `docs/docs/stylesheets/fonts.css` declares the
  variable fonts in `docs/docs/assets/fonts/` (Fontsource, latin and latin-ext subsets, SIL Open Font License 1.1,
  licences beside them). To update them, replace the `.woff2` files and the versions in the header of `fonts.css`.
  Never reintroduce a stylesheet or font from a third-party host.
* **Logo and favicon:** the header shows `vck-dark.png`, the favicon is `vck-c.svg`, and the cards show
  `vck-light.png`, all in `docs/docs/assets/images/`.
* **Social cards:** the `social` plugin renders one 1200×630 PNG per page into `assets/images/social/` and adds the Open
  Graph and Twitter meta tags, with absolute URLs built from `site_url`. Its layout is `docs/layouts/vck.yml`, outside
  the published pages.
  * The layout copies the hex values of `--vck-ink`, `--vck-violet` and `--vck-neon`, and the text font Inter. Change
    them together with `extra.css`.
  * `docs/layouts/rosette-violet.svg` is `guilloche-rosette.svg` with the black stroke replaced by
    `stroke="#8a2be2" stroke-opacity=".32"`. Regenerate it when the rosette changes.
  * Zensical does not document the layout format yet. `vck.yml` follows the custom layouts of Material for MkDocs,
    whose default layout Zensical embeds. After a Zensical upgrade, look at a few cards in `docs/site/`.
  * The plugin looks its font up by name on Google Fonts, so the first build still fetches Inter from there to draw
    the cards. That happens at build time; readers never contact Google. The font and the cards are cached in
    `docs/.cache/`.
  * Cards cannot be previewed from a local server, because their URLs point at the published site. Open the PNGs, or
    check a published page with an Open Graph validator.
* **Annotation markers:** the four-space rule in "Documentation Examples" holds because `extra.css` widens the theme's
  3ch marker to 4ch (0.9ch on each side of the 2.2ch circle). Keep the two in step.

### Publishing the Manual

After each release, "Publish" (`publish.yml`) builds the manual and deploys it with
[mike](https://github.com/squidfunk/mike) (the fork for Zensical) to the `gh-pages` branch, as version `MAJOR.MINOR`
with the alias `latest`; a patch release overwrites its minor version. "Publish Pages" (`publish-pages-only.yml`) does
the same without a release, for a version you enter: run it to republish a version. Both use the composite actions
`.github/actions/build-docs` (also used by "Check Docs") and `.github/actions/publish-pages`.

GitHub Pages builds the site from the `gh-pages` branch: set the Pages source in the repository settings to "Deploy
from a branch", `gh-pages`, `/`. A push by mike, with the workflow's `GITHUB_TOKEN`, starts that build.

Locally, `mike deploy -F zensical.toml 10.0 latest` in `docs/` writes to the local `gh-pages` branch only, and
`mike serve -F zensical.toml` shows the result with the version selector.

### Writing Style

The manual reads as one voice: that of the people who built VC-K, explaining it to a colleague. "We" for the authors,
"you" for the reader. Before editing a page, read it and one or two neighbouring pages.

* **Lead with the point.** A section opens with what the reader gets or can do, then shows how. Explain the reasoning
  behind design decisions and trade-offs.
* **Be honest about limits.** Name what VC-K does not do. Never promise more trust than a check provides.
* **Tone:** direct. Short paragraphs, one idea each, active voice.
* **Avoid:** "simply", "just" as a minimizer, "straightforward", "note that", "in order to", "utilize", and "here" as
  link text: a link names its target.
* **Spelling:** British English with Oxford `-ize` (initialize, serialization; but behaviour, colour, licence as a
  noun). Never respell identifiers, product names or titles.
* **Terminology:** as defined in the [glossary](docs/docs/glossary.md). Identifiers always in backticks.
* **Headings** in Title Case. Renaming a heading changes its anchor, so check incoming links.
* **Warnings** carry a title that states the pitfall (`!!! warning "Proving only"`), not the bare admonition type.
* **Annotations** say what a line does and why, in one or two sentences. They do not repeat the code in words.
* A page may open with one lead paragraph, marked `{ .vck-lead }`.
* **Under UV light:** `!!! uv "Title"` (or `??? uv` folded) renders a block as on the landing page's UV section,
  with glowing step numbers for an ordered list. Use it at most once per page, for what the reader should see first,
  such as an overview of a flow.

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

The Swift adapters in `Sources/VckIosSwift` are the target `VckIosSwift` of `Package.swift`, compiled by Swift Package
Manager against the XCFramework. `.github/scripts/test-swift-package.sh` builds the debug XCFramework and runs their
tests in `Tests/VckIosSwiftTests`, and the manual's examples in `docs/examples/swift`, on an arm64 iPhone simulator.
`./gradlew :vck-ios:swiftPackageTest` runs it, and so does `iosSimulatorArm64Test`, which depends on it, e.g. for the
`iosRunner` of the test matrix in CI. The XCFramework has no x86_64 simulator slice, so build the package for a concrete
simulator (Xcode's scheme is `vck`), not for "Any iOS Simulator Device". Linking frameworks and running iOS tests
(`./gradlew :vck-ios:iosSimulatorArm64Test`) requires macOS with Xcode.
