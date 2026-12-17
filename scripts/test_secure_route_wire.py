"""Adversarial structural evidence, not native route authorization."""
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from scripts import validate_secure_route_wire as route

ROOT = Path(__file__).resolve().parents[1] / "docs/schemas/secure-v1"


class RouteWireTests(unittest.TestCase):
    def test_exact_vectors_and_package(self):
        self.assertEqual(route.validate_package(ROOT), 25)

    def test_all_positive_prefixes_and_trailing_data_refuse(self):
        vectors = route.read_json(ROOT / "vectors/route-bundle-v1.json")
        for row in vectors["cases"]:
            if not row["accept"]:
                continue
            data = bytes.fromhex(row["hex"])
            for length in range(len(data)):
                self.assertTrue(route.validate_bytes(data[:length], row["schema"]))
            self.assertTrue(route.validate_bytes(data + b"\x00", row["schema"]))

    def test_bounds_and_wrong_input_types_refuse(self):
        for schema, (maximum, _) in route.LIMITS.items():
            self.assertEqual(route.validate_bytes(bytes(maximum + 1), schema), ["E_BOUND"])
        for data, schema in [(bytearray(), 9), (b"", True), (b"", 33), (None, 32)]:
            self.assertEqual(route.validate_bytes(data, schema), ["E_INPUT"])

    def test_registry_gates_bounds_and_payload_rule_are_required(self):
        for fault in range(7):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "vectors").mkdir()
                for p in ["registry.v1.json", "secure-text-v1.cddl", "vectors/route-bundle-v1.json"]:
                    shutil.copyfile(ROOT / p, root / p)
                registry = json.loads((root / "registry.v1.json").read_text())
                if fault < 3:
                    if fault == 0:
                        registry["production_enabled"] = True
                    elif fault == 1:
                        registry["schemas"][-1]["max_bytes"] += 1
                    else:
                        registry["schemas"].append(dict(registry["schemas"][-1]))
                    (root / "registry.v1.json").write_text(json.dumps(registry))
                elif fault == 3:
                    p = root / "secure-text-v1.cddl"
                    p.write_text(p.read_text().replace("12: bstr .size (0..512)", "12: bstr .size (0..513)"))
                elif fault == 4:
                    p = root / "vectors/route-bundle-v1.json"
                    vectors = json.loads(p.read_text()); vectors["cases"][0]["accept"] = False
                    p.write_text(json.dumps(vectors))
                elif fault == 5:
                    p = root / "secure-text-v1.cddl"
                    p.write_text(p.read_text() + "\nschema-signed-route-payload = 32\n")
                else:
                    registry["schemas"][-1]["max_depth"] = True
                    (root / "registry.v1.json").write_text(json.dumps(registry))
                with self.assertRaises(route.Invalid):
                    route.validate_package(root)

    def test_duplicate_json_and_source_overflow_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "input"
            p.write_text('{"x":1,"x":2}')
            with self.assertRaises(route.Invalid):
                route.read_json(p)
            p.write_bytes(b" " * (route.MAX_SOURCE + 1))
            with self.assertRaises(route.Invalid):
                route.read_json(p)


if __name__ == "__main__":
    unittest.main()
