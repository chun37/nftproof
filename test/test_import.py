"""Cross-version nft JSON regression tests using synthetic data only."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import router_import as compiler

class Flags(unittest.TestCase):
    def test_numeric(self):
        self.assertEqual(compiler.flag(6), 6)
    def test_legacy_array(self):
        self.assertEqual(compiler.flag(["syn", "rst"]), 6)
    def test_single_array(self):
        self.assertEqual(compiler.flag(["syn"]), 2)
    def test_empty_array(self):
        self.assertEqual(compiler.flag([]), 0)
    def test_or_expression(self):
        self.assertEqual(compiler.flag({"|": ["syn", "rst"]}), 6)
    def test_unknown_flag_rejected(self):
        with self.assertRaises(ValueError):
            compiler.flag(["syn", "unsupported"])
    def test_out_of_range_rejected(self):
        with self.assertRaises(ValueError):
            compiler.flag(256)
    def test_same_condition_across_versions(self):
        left = {"payload": {"protocol": "tcp", "field": "flags"}}
        variants = [6, ["syn", "rst"], {"|": ["syn", "rst"]}]
        for mask in variants:
            self.assertEqual(compiler.condition({
                "op": "==", "left": {"&": [left, mask]}, "right": ["syn"]
            }), ".tcpFlags 6 2")

if __name__ == "__main__":
    unittest.main()
