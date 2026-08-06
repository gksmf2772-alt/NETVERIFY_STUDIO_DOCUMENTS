from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules, copy_metadata


repository = Path(SPECPATH).resolve().parents[1]
source = repository / "src"
entrypoints = Path(SPECPATH).resolve() / "entrypoints"
hidden_imports = collect_submodules("netverify")
metadata = []
for distribution in (
    "asyncssh",
    "cffi",
    "cryptography",
    "duckdb",
    "pyarrow",
    "pycparser",
    "pyside6",
    "pyside6-addons",
    "pyside6-essentials",
    "pyyaml",
    "shiboken6",
    "typing-extensions",
):
    metadata += copy_metadata(distribution)

ui_analysis = Analysis(
    [str(entrypoints / "ui.py")],
    pathex=[str(source)],
    binaries=[],
    datas=metadata,
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
console_analysis = Analysis(
    [str(entrypoints / "console.py")],
    pathex=[str(source)],
    binaries=[],
    datas=metadata,
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)

MERGE(
    (ui_analysis, "ui", "NetVerifyStudio"),
    (console_analysis, "console", "nvs"),
)

ui_pyz = PYZ(ui_analysis.pure)
ui_exe = EXE(
    ui_pyz,
    ui_analysis.dependencies,
    ui_analysis.scripts,
    [],
    exclude_binaries=True,
    name="NetVerifyStudio",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
)
console_pyz = PYZ(console_analysis.pure)
console_exe = EXE(
    console_pyz,
    console_analysis.dependencies,
    console_analysis.scripts,
    [],
    exclude_binaries=True,
    name="nvs",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
)

bundle = COLLECT(
    ui_exe,
    console_exe,
    ui_analysis.binaries,
    ui_analysis.datas,
    console_analysis.binaries,
    console_analysis.datas,
    strip=False,
    upx=False,
    name="NetVerifyStudio",
)
