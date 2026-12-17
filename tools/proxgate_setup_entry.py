"""PyInstaller entry point for the Windows ProxGateLocal-Setup.exe installer."""
import sys

from proxgate.win_setup import main

if __name__ == "__main__":
    sys.exit(main())
