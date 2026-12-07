# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller specification for packaging EVIDENCEOS Digital Forensics Workbench."""

from PyInstaller.utils.hooks import collect_submodules

block_cipher = None

hiddenimports = (
    collect_submodules("app")
    + collect_submodules("desktop")
    + ["sklearn.utils._cython_blas", "sklearn.neighbors._typedefs", "shap"]
)

a = Analysis(
    ["../desktop/app.py"],
    pathex=["..", "../backend"],
    binaries=[],
    datas=[
        ("../data/samples", "data/samples"),
    ],
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="EVIDENCEOS",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="EVIDENCEOS",
)
