#!/usr/bin/env bash
# Tests the Swift package: builds the debug XCFramework, which Package.swift then uses, and runs the tests of
# Tests/VckIosSwiftTests and the manual's examples in docs/examples/swift on an iPhone simulator. Writes a JUnit report
# to build/test-results/swift for CI reporting. Run from the repository root on macOS with Xcode; the Gradle task
# :vck-ios:swiftPackageTest runs it with iosSimulatorArm64Test.
set -euo pipefail

# Unless the Gradle task swiftPackageTest, which runs this script after building it, says it is built already
if [[ "${VCK_XCFRAMEWORK_BUILT:-}" != "true" ]]; then
  ./gradlew :vck-ios:assembleVckIosDebugXCFramework
fi

# The XCFramework has only an arm64 simulator slice, so pick an arm64 iPhone simulator
simulator="$(xcodebuild -showdestinations -scheme vck 2>/dev/null \
  | sed -nE 's/.*platform:iOS Simulator, arch:arm64, id:([0-9A-F-]+), OS:[^,]+, name:iPhone.*/\1/p' \
  | awk 'NR == 1')"
test -n "$simulator" || { echo "No arm64 iPhone simulator for the package" >&2; exit 1; }
echo "Testing on simulator $simulator"

results_dir="build/test-results/swift"
result_bundle="build/swift-tests.xcresult"
rm -rf "$results_dir" "$result_bundle"
mkdir -p "$results_dir"

status=0
xcodebuild test -scheme vck -destination "id=$simulator" -resultBundlePath "$result_bundle" || status=$?

if [[ -d "$result_bundle" ]]; then
  xcrun xcresulttool get test-results tests --path "$result_bundle" > "$results_dir/tests.json"
  python3 "$(dirname "$0")/xcresult-to-junit.py" "$results_dir/tests.json" "$results_dir/TEST-VckIosSwiftTests.xml"
fi
exit "$status"
