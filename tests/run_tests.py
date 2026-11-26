# единый запуск всех тестов CryptoCore (TEST-8 спринта 8).
#
# запуск:
# python3 tests/run_tests.py
# python3 -m tests.run_tests

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEST_DIRS = ("unit", "integration", "vectors")


def main() -> int:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for directory in TEST_DIRS:
        suite.addTests(loader.discover(
            str(PROJECT_ROOT / "tests" / directory),
            pattern="test_*.py",
            top_level_dir=str(PROJECT_ROOT),
        ))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
