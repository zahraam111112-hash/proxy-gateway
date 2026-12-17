# -*- mode: python ; coding: utf-8 -*-
import os
from PyInstaller.utils.hooks import collect_submodules

hiddenimports = []
hiddenimports += collect_submodules('proxgate')


a = Analysis(
    ['tools/proxgate_local_entry.py'],
    pathex=['.'],
    binaries=[],
    datas=([(p, os.path.dirname(p)) for p in (
        'assets/proxgate.ico', 'assets/proxgate.png',
        'assets/fonts/Vazirmatn-Variable.woff2',
        'assets/fonts/Vazirmatn-Regular.ttf',
        'assets/fonts/Vazirmatn-Bold.ttf',
        'assets/fonts/OFL.txt',
    ) if os.path.exists(p)]),
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['PIL'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='ProxGateLocal',
    icon='assets/proxgate.ico' if os.path.exists('assets/proxgate.ico') else None,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
