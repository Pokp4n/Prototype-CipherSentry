# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules
from PyInstaller.utils.hooks import collect_all
import os

datas = []
binaries = []
hiddenimports = []
hiddenimports += collect_submodules('ciphersentry')
# M7-B.1: bundled UI branding assets (see ciphersentry/ui/assets/SOURCE.md).
# An explicit source-tree path is used because collect_data_files() cannot import
# an uninstalled source checkout and silently collects nothing.
datas += [(os.path.join(SPECPATH, 'ciphersentry', 'ui', 'assets'), os.path.join('ciphersentry', 'ui', 'assets'))]
tmp_ret = collect_all('PySide6')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]


a = Analysis(
    ['build_launcher.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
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
    name='CipherSentry',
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
    icon=os.path.join(SPECPATH, 'ciphersentry', 'ui', 'assets', 'logo', 'CipherSentry.ico'),
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='CipherSentry',
)
