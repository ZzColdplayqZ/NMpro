# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules

hiddenimports = ['server.web_api', 'server.gui']
hiddenimports += collect_submodules('lark_oapi')


a = Analysis(
    ['c:/Users/周子健/CodeBuddy/20260911141708/run.py'],
    pathex=[],
    binaries=[],
    datas=[('c:/Users/周子健/CodeBuddy/20260911141708/web', 'web'), ('c:/Users/周子健/CodeBuddy/20260911141708/assets', 'assets')],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='NMpro',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['c:/Users/周子健/CodeBuddy/20260911141708/assets/app.ico'],
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='NMpro',
)
