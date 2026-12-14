#!/usr/bin/env python3
"""Converts the output of `xcrun xcresulttool get test-results tests` to a JUnit XML report.

Usage: xcresult-to-junit.py tests.json TEST-report.xml
"""
import json
import sys
import xml.etree.ElementTree as ET


def test_cases(node, suite):
    """Yields (suite name, test case node) for each test case below node."""
    if node.get("nodeType") == "Test Case":
        yield suite, node
        return
    if node.get("nodeType") == "Test Suite":
        suite = node.get("name", suite)
    for child in node.get("children", []):
        yield from test_cases(child, suite)


def messages(node, node_type):
    return [child.get("name", "") for child in node.get("children", []) if child.get("nodeType") == node_type]


def main(source, target):
    with open(source) as file:
        report = json.load(file)
    suites = {}
    for root in report.get("testNodes", []):
        for suite, case in test_cases(root, root.get("name", "tests")):
            suites.setdefault(suite, []).append(case)

    testsuites = ET.Element("testsuites")
    for suite, cases in suites.items():
        element = ET.SubElement(testsuites, "testsuite", name=suite, tests=str(len(cases)))
        failures = skipped = 0
        for case in cases:
            testcase = ET.SubElement(
                element, "testcase", classname=suite, name=case.get("name", ""),
                time=f"{case.get('durationInSeconds', 0):.3f}",
            )
            result = case.get("result")
            if result == "Failed":
                failures += 1
                failure_messages = messages(case, "Failure Message") or ["Failed"]
                failure = ET.SubElement(testcase, "failure", message=failure_messages[0])
                failure.text = "\n".join(failure_messages)
            elif result == "Skipped":
                skipped += 1
                ET.SubElement(testcase, "skipped")
        element.set("failures", str(failures))
        element.set("skipped", str(skipped))
    ET.ElementTree(testsuites).write(target, encoding="utf-8", xml_declaration=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
