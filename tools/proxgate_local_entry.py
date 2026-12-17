"""PyInstaller entry point for the Windows ProxGateLocal.exe launcher."""
import sys

from proxgate.local_gui import main

if __name__ == "__main__":
    sys.exit(main())
