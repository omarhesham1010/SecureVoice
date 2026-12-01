#!/usr/bin/env python
"""Double-click this on the Receiver laptop (PC "B"). It just opens the GUI
pre-set to the Receiver role -- every field can still be changed on screen."""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from securevoice.gui.app import launch

if __name__ == "__main__":
    launch(default_role="Receiver")
