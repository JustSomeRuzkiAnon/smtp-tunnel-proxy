# -*- mode: python ; coding: utf-8 -*-
#
# Size-optimized single-file build for the SMTP Tunnel client.
#
#   Windows :  pyinstaller --clean client.spec      ->  dist/SmtpTunnelClient.exe
#   Linux   :  pyinstaller --clean client.spec      ->  dist/SmtpTunnelClient
#   macOS   :  pyinstaller --clean client.spec      ->  dist/SmtpTunnelClient
#
# The app only uses QtCore / QtGui / QtWidgets, so everything else Qt ships is
# stripped out below. Run the same spec on the target OS you want a binary for
# (PyInstaller does not cross-compile).

import os
import runpy
import sys
from importlib.util import find_spec
from PyInstaller.utils.hooks import collect_data_files

IS_WIN = sys.platform.startswith("win")
IS_MAC = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")

# A release must include the working equalizer, even though the script allows
# a decorative fallback when audio packages are absent.
_missing = [name for name in ("numpy", "soundcard", "sounddevice", "_cffi_backend")
            if find_spec(name) is None]
if _missing:
    raise SystemExit("Missing build dependencies: " + ", ".join(_missing)
                     + ". Run python -m pip install -r requirements-build.txt")

# --- Bundle the tun2socks binary for the in-app TUN mode --------------------
# Drop the platform binary into a local `tun2socks/` folder before building
# (build.bat fetches it automatically on Windows). If it's absent the build
# still succeeds — the app just reports TUN mode as unavailable at runtime.
# Files are placed at the root of the unpack dir (sys._MEIPASS), where
# proxy_modes.resource_dir() looks for them.
_TUN_SOURCES = []
if IS_WIN:
    _TUN_SOURCES = ["tun2socks/tun2socks.exe", "tun2socks/wintun.dll"]
elif IS_MAC:
    _TUN_SOURCES = ["tun2socks/tun2socks"]
elif IS_LINUX:
    _TUN_SOURCES = ["tun2socks/tun2socks"]

TUN_DATAS = []  # (dest_name, abs_src, "DATA") — appended after pruning below
for _src in _TUN_SOURCES:
    if os.path.exists(_src):
        TUN_DATAS.append((os.path.basename(_src), os.path.abspath(_src), "DATA"))
    else:
        print(f"[client.spec] NOTE: {_src} not found — TUN mode won't ship.")

if IS_WIN:
    _split_release = runpy.run_path(os.path.join(SPECPATH, "packaging", "fetch_sing_box.py"))
    _split_dir = _split_release["DEST"]
    if (_split_dir / "sing-box.exe").is_file():
        for _asset in ("sing-box.exe", "libcronet.dll"):
            if not (_split_dir / _asset).is_file():
                raise SystemExit(f"Missing {_asset}. Run packaging/fetch_sing_box.py")
            TUN_DATAS.append((f"sing-box/{_asset}", str(_split_dir / _asset), "DATA"))
    else:
        print("[client.spec] NOTE: run packaging/fetch_sing_box.py to bundle Split tunelling.")

# --- Bundle the tunnel CA ----------------------------------------------------
# Without a CA on disk the client cannot validate the server's self-signed
# certificate and falls back to an UNVERIFIED TLS session, so ship ca.crt
# inside the exe. At runtime newclient.resolve_ca_cert() looks next to the
# executable first, then here (sys._MEIPASS) — a ca.crt dropped beside the exe
# therefore overrides the bundled one.
CA_DATAS = []
if os.path.exists("ca.crt"):
    CA_DATAS.append(("ca.crt", os.path.abspath("ca.crt"), "DATA"))
else:
    print("[client.spec] WARNING: ca.crt not found — the build will connect "
          "WITHOUT certificate verification unless ca.crt ships beside the exe.")

# --- Python modules we never import -----------------------------------------
EXCLUDES = [
    # Unused PySide6 python bindings (keeps their C++ libs from being pulled)
    "PySide6.QtNetwork", "PySide6.QtQml", "PySide6.QtQuick",
    "PySide6.QtQuickWidgets", "PySide6.QtQuick3D", "PySide6.Qt3DCore",
    "PySide6.QtCharts", "PySide6.QtDataVisualization", "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets", "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets", "PySide6.QtWebChannel",
    "PySide6.QtWebSockets", "PySide6.QtSql", "PySide6.QtTest",
    "PySide6.QtSvg", "PySide6.QtSvgWidgets", "PySide6.QtPdf",
    "PySide6.QtPdfWidgets", "PySide6.QtPrintSupport", "PySide6.QtHelp",
    "PySide6.QtDesigner", "PySide6.QtUiTools", "PySide6.QtOpenGL",
    "PySide6.QtOpenGLWidgets", "PySide6.QtSensors", "PySide6.QtSerialPort",
    "PySide6.QtPositioning", "PySide6.QtLocation", "PySide6.QtBluetooth",
    "PySide6.QtNfc", "PySide6.QtRemoteObjects", "PySide6.QtScxml",
    "PySide6.QtStateMachine", "PySide6.QtTextToSpeech", "PySide6.QtXml",
    "PySide6.QtConcurrent", "PySide6.QtWebView",
    # Heavy third-party libs that must never sneak in
    # NOTE: numpy stays OUT of EXCLUDES — AudioSpectrumSource (equalizer
    # easter egg) and the soundcard/sounddevice backends all import it at
    # runtime. Excluding it silently degrades the egg to its decorative
    # demo mode in the frozen .exe.
    "cryptography", "scipy", "pandas", "matplotlib", "PIL",
    "tkinter", "test", "unittest", "pydoc", "setuptools", "pip",
    "shiboken6.support",  # optional debug helpers
]

# On non-Linux, DBus is irrelevant; on Linux keep it (tray/StatusNotifier).
if not IS_LINUX:
    EXCLUDES += ["PySide6.QtDBus"]

a = Analysis(
    ["newclient.py"],
    pathex=["."],
    binaries=[],
    datas=collect_data_files("soundcard", includes=["*.h"]),
    hiddenimports=["numpy.fft", "soundcard", "sounddevice", "_cffi_backend"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDES,
    noarchive=False,
    optimize=2,  # strip docstrings + asserts from bundled .pyc
)

# --- Prune Qt payload the hooks over-collect ---------------------------------
# Drop any bundled file whose destination path contains one of these markers.
_DROP_MARKERS = [
    # Whole Qt modules (C++ libs) we excluded above, matched by lib name
    "Network", "Qml", "Quick", "Quick3D", "3DCore", "3DRender", "3DAnimation",
    "3DExtras", "3DInput", "3DLogic", "Charts", "DataVisualization",
    "Multimedia", "WebEngine", "WebChannel", "WebSockets", "Sql", "Test",
    "Svg", "Pdf", "PrintSupport", "Help", "Designer", "UiTools", "OpenGL",
    "Sensors", "SerialPort", "SerialBus", "Positioning", "Location",
    "Bluetooth", "Nfc", "RemoteObjects", "Scxml", "StateMachine",
    "TextToSpeech", "Concurrent", "VirtualKeyboard", "Spatial", "WebView",
    "Labs",
    # Qt plugin groups the app doesn't use (it paints its own icon, loads no
    # image/media files, opens no databases, runs no QML).
    "plugins/imageformats", "plugins/iconengines", "plugins/sqldrivers",
    "plugins/multimedia", "plugins/qmltooling", "plugins/generic",
    "plugins/networkinformation", "plugins/tls",
    "plugins/platforminputcontexts", "plugins/webview", "plugins/renderers",
    "plugins/sceneparsers", "plugins/geometryloaders", "plugins/texttospeech",
    # Translations (the app ships its own RU/EN strings)
    "translations", ".qm",
    # QML / resources dirs
    "PySide6/qml", "PySide6/Qt/qml", "PySide6/resources",
    "opengl32sw",  # software GL fallback DLL (~15 MB on Windows)
    "d3dcompiler",
]

# Linux only: the Qt "gtk3" platform-theme plugin drags in the whole GTK stack
# (~20 MB: gtk/gdk/cairo/pango/atk/gdk-pixbuf/epoxy...). The app ships its own
# stylesheet and doesn't need native GTK theming, so drop the plugin and its
# private libraries. (These names don't exist on Windows/macOS, so this is a
# no-op there.)
if IS_LINUX:
    _DROP_MARKERS += [
        "platformthemes/libqgtk3", "libgtk-3", "libgdk-3", "libgdk_pixbuf",
        "libcairo", "libpango", "libpangocairo", "libpangoft2", "libatk-",
        "libatk-bridge", "libepoxy", "libthai", "libgraphite", "libpixman",
        "libfribidi", "libdatrie", "libcairo-gobject", "librsvg",
    ]

def _keep(dest):
    dest = dest.replace("\\", "/")
    low = dest.lower()
    # Never drop the essential platform plugin(s) even though names overlap.
    # (platformthemes intentionally NOT kept here — the gtk3 theme is dropped.)
    if "plugins/platforms/" in low or "plugins/styles/" in low:
        return True
    for m in _DROP_MARKERS:
        if m.lower() in low:
            return False
    return True

a.binaries = TOC([b for b in a.binaries if _keep(b[0])])
a.datas = TOC([d for d in a.datas if _keep(d[0])])

if IS_WIN:
    _payload_names = [item[0].replace("\\", "/").lower() for item in a.binaries + a.datas]
    if not any(name.endswith("soundcard/mediafoundation.py.h") for name in _payload_names):
        raise SystemExit("SoundCard WASAPI header is missing from the bundle")
    if not any("portaudio" in name and name.endswith(".dll") for name in _payload_names):
        raise SystemExit("PortAudio DLL is missing; install the Windows sounddevice wheel")

# Add the tun2socks payload *after* pruning so the Qt drop-filter can't touch
# it (its name markers don't overlap, but this keeps it unconditional).
if TUN_DATAS:
    a.datas += TOC(TUN_DATAS)
if CA_DATAS:
    a.datas += TOC(CA_DATAS)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="SmtpTunnelClient",
    debug=False,
    bootloader_ignore_signals=False,
    strip=not IS_WIN,       # strip symbols where the toolchain supports it
    upx=True,
    upx_exclude=[
        # UPX-ing these can break loading / trip AV on Windows
        "vcruntime140.dll", "python3*.dll", "qwindows*.dll",
        # Native/Go payload — compressing these breaks them / trips AV
        "tun2socks.exe", "tun2socks", "wintun.dll",
    ],
    runtime_tmpdir=None,
    console=False,          # GUI/tray app — no console window
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon="app.ico",
)

if IS_WIN:
    # An inherited Low label prevents TEMP writes. An explicit Medium label
    # also caps elevated launches and prevents Wintun from opening its driver.
    # Clear only the release file's label so it inherits the launcher's level.
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    make_descriptor = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    make_descriptor.argtypes = [wintypes.LPCWSTR, wintypes.DWORD,
                                ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    set_security = advapi.SetFileSecurityW
    set_security.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    local_free = ctypes.WinDLL("kernel32").LocalFree
    local_free.argtypes = [ctypes.c_void_p]
    local_free.restype = ctypes.c_void_p
    label_security_information = 0x10
    descriptor = ctypes.c_void_p()
    if not make_descriptor("S:", 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not set_security(exe.name, label_security_information, descriptor):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        local_free(descriptor)
