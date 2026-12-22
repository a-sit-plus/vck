# AGENTS.md — VC-K

VC-K is a Kotlin Multiplatform library for verifiable credentials (W3C VC, SD-JWT VC, ISO mDoc/mDL) and the OpenID
protocol family (OpenID4VCI, OpenID4VP), built for the EU Digital Identity Wallet ecosystem.

All documentation for humans and agents lives in the files below — read the relevant one before starting:

- **[ARCHITECTURE.md](ARCHITECTURE.md)** — module boundaries, where each responsibility lives, the
  implementing-features flow, refactoring rules, and conventions (DI style, Signum/KmmResult, wire-class rules).
  Start here for any code change.
- **[DEVELOPMENT.md](DEVELOPMENT.md)** — setup prerequisites, building, testing (commands, the TestBalloon/Kotest
  stack, the optional `../signum` composite build, the root-`compileKotlin` caveat), and publishing.
- **[README.md](README.md)** — what VC-K is, features, supported standards, and which artifact to depend on.
- **[CHANGELOG.md](CHANGELOG.md)** — release-specific API changes, removals, deprecations, and migration notes. Check it
  before changing or reusing a public entry point.
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — contribution process, branching, and the CLA.

Keep documentation in those files; do not duplicate it here.

Agent-only operating notes:

- Treat dirty worktree changes as user work. Do not revert, overwrite, or clean them up unless explicitly asked.
- When a VC-K build that includes the `../signum` composite build fails, verify that both projects use the same
  conventions-plugin version. Update whichever project uses the older version, then apply every upgrade or migration
  introduced by that conventions-plugin version to both VC-K and the current consuming project before diagnosing the
  build further.
- For Kotlin refactors, prefer symbol-aware navigation through IDEA MCP / Kotlin LSP when available.
- Do not infer current protocol support from deprecated compatibility types, or feature completeness from
  preparation-only abstractions such as the ISO mDoc ZKP types. Confirm the active path in `ARCHITECTURE.md`, the
  implementation, and its tests before extending it.
- Do not test placeholder behavior such as `TODO()` or temporary unsupported-operation errors. You may write tests for the 
  intended behavior and disable them with `TestConfig.disable()` until that behavior is implemented if the shape 
  is already known. Keep tests for already implemented behavior enabled.
- Use `catchingUnwrapped` instead of `catching` when we don't need the `KmmResult` as a return type
- Every `@Throws` annotation on a suspending function needs to include `CancellationException` for iOS builds
- Do not call `removeFirst()`/`removeLast()` on a `MutableList`: with `android.compileSdk` 36 they crash below Android
  15 ([KT-71375](https://youtrack.jetbrains.com/issue/KT-71375)). Use `removeAt(0)`/`removeAt(lastIndex)` or
  `kotlin.collections.ArrayDeque`. `./gradlew lintAndroidMain` (Android Lint `NewApi`) reports such calls.
- Do not remove public API, including single parameters, right away: deprecate it with a migration note, release that
  in a major release, and remove it in the next one only. To deprecate a parameter, drop it from the function or
  constructor, and add a `@Deprecated` overload that requires it and keeps its behavior.
- Structure each test as Arrange-Act-Assert, with the three parts separated by a blank line: arrange the state and
  inputs (e.g. store credentials, build the `request`), act once on the behavior under test, and assert on its result
  last, e.g. in one `.apply { ... }` block on it. Keep assertions out of the arrange and act parts, except casts such
  as `shouldBeInstanceOf` that the next step needs.
