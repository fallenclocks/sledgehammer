"""Check the Desktop bundle's dependency union without invoking Cargo."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("notices", Path(__file__).parents[1] / "desktop-notices.py")
notices = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notices)


def graph(root, version):
    packages = [dict(id=root, name=root, source=None)]
    deps = []
    for name, ver, kind in [("common", "1", None), ("different", version, "build"), ("test", "1", "dev")]:
        packages.append(dict(id=name, name=name, version=ver, source="registry"))
        deps.append(dict(pkg=name, dep_kinds=[dict(kind=kind)]))
    nodes = [dict(id=p["id"], deps=[]) for p in packages[1:]]
    nodes.append(dict(id=root, deps=deps))
    return json.dumps(dict(packages=packages, resolve=dict(nodes=nodes)))


class Notices(unittest.TestCase):
    def test_locked_union_preserves_distinct_versions(self):
        roots = [("desktop/Cargo.toml", "desktop"), ("Cargo.toml", "mcp")]
        with patch.object(notices.subprocess, "check_output",
                          side_effect=[graph("desktop", "1"), graph("mcp", "2")]) as cargo:
            packages = notices.dependencies(roots, "windows")
        self.assertEqual([(p["name"], p["version"]) for p in packages],
                         [("common", "1"), ("different", "1"), ("different", "2")])
        for call, (manifest, _) in zip(cargo.call_args_list, roots, strict=True):
            self.assertIn("--locked", call.args[0])
            self.assertEqual(call.args[0][-2:], ["--manifest-path", manifest])
