"""Make the project root importable for tests (crypto, protocol, server, ...)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
