"""依赖扫描测试。"""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from auditkit import sca
from auditkit.utils import compare_versions, match_constraint, version_tuple


class TestVersionCompare(unittest.TestCase):
    def test_basic(self) -> None:
        self.assertEqual(compare_versions("1.2.3", "1.2.3"), 0)
        self.assertEqual(compare_versions("1.2.3", "1.2.4"), -1)
        self.assertEqual(compare_versions("1.10.0", "1.9.9"), 1)

    def test_different_length(self) -> None:
        self.assertEqual(compare_versions("2.0", "2.0.0"), 0)
        self.assertEqual(compare_versions("2.0.1", "2.0"), 1)

    def test_prerelease_ordered_before_release(self) -> None:
        self.assertEqual(compare_versions("2.0.0-beta9", "2.0.0"), -1)
        self.assertEqual(compare_versions("2.0.0-rc1", "2.0.0"), -1)
        self.assertEqual(compare_versions("2.0.0-beta9", "2.15.0"), -1)

    def test_version_tuple(self) -> None:
        self.assertTrue(version_tuple("1.2.3"))


class TestConstraints(unittest.TestCase):
    def test_upper_bound(self) -> None:
        self.assertTrue(match_constraint("2.14.1", "<2.15.0"))
        self.assertFalse(match_constraint("2.15.0", "<2.15.0"))

    def test_range(self) -> None:
        self.assertTrue(match_constraint("3.2.0", ">=3.2 <3.2.5"))
        self.assertFalse(match_constraint("3.2.6", ">=3.2 <3.2.5"))
        self.assertFalse(match_constraint("3.1.9", ">=3.2 <3.2.5"))

    def test_comma_range(self) -> None:
        self.assertTrue(match_constraint("3.2.1", ">=3.2,<3.2.5"))

    def test_inclusive(self) -> None:
        self.assertTrue(match_constraint("1.2.80", "<=1.2.80"))
        self.assertFalse(match_constraint("1.2.81", "<=1.2.80"))

    def test_caret(self) -> None:
        self.assertTrue(match_constraint("1.5.0", "^1.2.0"))
        self.assertFalse(match_constraint("2.0.0", "^1.2.0"))

    def test_wildcard(self) -> None:
        self.assertTrue(match_constraint("9.9.9", "*"))


class TestParsers(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()

    def write(self, name: str, content: str) -> str:
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return path

    def test_requirements(self) -> None:
        path = self.write("requirements.txt", "Flask==2.2.2\nrequests>=2.28.1\n# comment\n-r other.txt\n")
        deps = sca.parse_requirements(path, "requirements.txt")
        names = {d.name: d.version for d in deps}
        self.assertEqual(names.get("flask"), "2.2.2")
        self.assertEqual(names.get("requests"), "2.28.1")

    def test_package_json(self) -> None:
        path = self.write("package.json", json.dumps({
            "dependencies": {"lodash": "^4.17.20", "express": "4.17.1"},
            "devDependencies": {"mocha": "10.0.0"},
        }))
        deps = sca.parse_package_json(path, "package.json")
        versions = {d.name: d.version for d in deps}
        self.assertEqual(versions["lodash"], "4.17.20")
        self.assertEqual(versions["express"], "4.17.1")
        self.assertEqual(versions["mocha"], "10.0.0")
        self.assertTrue(any(d.scope == "dev" for d in deps))

    def test_pom_property_resolution(self) -> None:
        content = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <properties><log4j.version>2.14.1</log4j.version></properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
  </dependencies>
</project>"""
        path = self.write("pom.xml", content)
        deps = sca.parse_pom(path, "pom.xml")
        self.assertEqual(len(deps), 1)
        self.assertEqual(deps[0].name, "org.apache.logging.log4j:log4j-core")
        self.assertEqual(deps[0].version, "2.14.1")
        self.assertGreater(deps[0].line, 0)

    def test_go_mod(self) -> None:
        content = """module example.com/app

go 1.21

require (
    github.com/gin-gonic/gin v1.8.0
    golang.org/x/crypto v0.15.0 // indirect
)
"""
        path = self.write("go.mod", content)
        deps = sca.parse_go_mod(path, "go.mod")
        versions = {d.name: d.version for d in deps}
        self.assertEqual(versions["github.com/gin-gonic/gin"], "1.8.0")
        self.assertEqual(versions["golang.org/x/crypto"], "0.15.0")

    def test_gemfile(self) -> None:
        path = self.write("Gemfile", "source 'https://rubygems.org'\ngem 'rails', '7.0.4'\n")
        deps = sca.parse_gemfile(path, "Gemfile")
        self.assertEqual(deps[0].name, "rails")
        self.assertEqual(deps[0].version, "7.0.4")


class TestLookup(unittest.TestCase):
    def setUp(self) -> None:
        self.db = sca.load_vulndb()

    def test_log4j_vulnerable(self) -> None:
        dep = sca.Dependency("org.apache.logging.log4j:log4j-core", "2.14.1", "Maven", "pom.xml", 1)
        cves = [a.cve for a in sca.lookup(dep, self.db)]
        self.assertIn("CVE-2021-44228", cves)

    def test_log4j_fixed(self) -> None:
        dep = sca.Dependency("org.apache.logging.log4j:log4j-core", "2.17.1", "Maven", "pom.xml", 1)
        cves = [a.cve for a in sca.lookup(dep, self.db)]
        self.assertNotIn("CVE-2021-44228", cves)

    def test_unknown_package(self) -> None:
        dep = sca.Dependency("not-a-real-pkg", "1.0.0", "PyPI", "requirements.txt", 1)
        self.assertEqual(sca.lookup(dep, self.db), [])

    def test_scan_produces_findings(self) -> None:
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "requirements.txt")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("PyYAML==5.3\n")
        result = sca.scan([(path, "requirements.txt")])
        self.assertEqual(len(result.dependencies), 1)
        self.assertTrue(any("CVE-2020-14343" in f.rule_id for f in result.findings))
        self.assertEqual(result.findings[0].category, "sca")
        self.assertTrue(result.findings[0].remediation)

    def test_custom_db(self) -> None:
        tmp = tempfile.mkdtemp()
        db_path = os.path.join(tmp, "db.json")
        with open(db_path, "w", encoding="utf-8") as handle:
            json.dump({"PyPI": {"mypkg": [
                {"id": "CVE-TEST-1", "affected": "<2.0", "severity": "high", "summary": "test"}
            ]}}, handle)
        manifest = os.path.join(tmp, "requirements.txt")
        with open(manifest, "w", encoding="utf-8") as handle:
            handle.write("mypkg==1.5\n")
        result = sca.scan([(manifest, "requirements.txt")], db_path=db_path)
        self.assertEqual(len(result.findings), 1)
        self.assertIn("CVE-TEST-1", result.findings[0].rule_id)


if __name__ == "__main__":
    unittest.main()
