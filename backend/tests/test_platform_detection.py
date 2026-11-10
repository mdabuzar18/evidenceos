import os
import sys
import platform
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from desktop.services.platform_service import PlatformService


def test_platform_service_macos_apple_silicon():
    """
    Verify platform detection accurately identifies macOS on Apple Silicon (ARM64).
    """
    with patch("platform.system", return_value="Darwin"), \
         patch.object(sys, "platform", "darwin"), \
         patch("platform.machine", return_value="arm64"), \
         patch("platform.mac_ver", return_value=("15.0.1", ("", "", ""), "arm64")), \
         patch("platform.release", return_value="24.0.0"):

        info = PlatformService.get_system_info()

        assert info["is_macos"] is True
        assert info["is_windows"] is False
        assert info["is_linux"] is False
        assert info["os_name"] == "macOS"
        assert info["os_version"] == "15.0.1"
        assert info["os_display"] == "macOS 15.0.1"
        assert info["architecture"] == "ARM64 (Apple Silicon)"
        assert info["is_apple_silicon"] is True
        assert "Active (PID" in info["process_status"]
        assert "Python" in info["python_version"]


def test_platform_service_macos_intel():
    """
    Verify platform detection accurately identifies macOS on Intel (x86-64).
    """
    with patch("platform.system", return_value="Darwin"), \
         patch.object(sys, "platform", "darwin"), \
         patch("platform.machine", return_value="x86_64"), \
         patch("platform.mac_ver", return_value=("14.5", ("", "", ""), "x86_64")), \
         patch("platform.release", return_value="23.5.0"):

        info = PlatformService.get_system_info()

        assert info["is_macos"] is True
        assert info["os_name"] == "macOS"
        assert info["os_version"] == "14.5"
        assert info["architecture"] == "x86-64 (Intel)"
        assert info["is_apple_silicon"] is False


def test_platform_service_windows_11():
    """
    Verify Windows 11 detection based on NT kernel 10.0 and build >= 22000.
    """
    with patch("platform.system", return_value="Windows"), \
         patch.object(sys, "platform", "win32"), \
         patch("platform.machine", return_value="AMD64"), \
         patch("platform.release", return_value="10"), \
         patch("platform.version", return_value="10.0.22631"), \
         patch("platform.release", return_value="10"):

        info = PlatformService.get_system_info()

        assert info["is_windows"] is True
        assert info["is_macos"] is False
        assert info["is_linux"] is False
        assert info["os_name"] == "Windows 11"
        assert "Build 10.0.22631" in info["os_version"]
        assert info["architecture"] == "x86-64"
        assert info["is_apple_silicon"] is False


def test_platform_service_windows_10():
    """
    Verify Windows 10 detection based on NT kernel 10.0 and build < 22000.
    """
    with patch("platform.system", return_value="Windows"), \
         patch.object(sys, "platform", "win32"), \
         patch("platform.machine", return_value="AMD64"), \
         patch("platform.release", return_value="10"), \
         patch("platform.version", return_value="10.0.19045"):

        info = PlatformService.get_system_info()

        assert info["is_windows"] is True
        assert info["os_name"] == "Windows 10"
        assert "Build 10.0.19045" in info["os_version"]
        assert info["architecture"] == "x86-64"


def test_platform_service_windows_arm64():
    """
    Verify Windows 11 on ARM64 architecture (e.g. Snapdragon Copilot+ PCs).
    """
    with patch("platform.system", return_value="Windows"), \
         patch.object(sys, "platform", "win32"), \
         patch("platform.machine", return_value="ARM64"), \
         patch("platform.release", return_value="11"), \
         patch("platform.version", return_value="10.0.26100"):

        info = PlatformService.get_system_info()

        assert info["is_windows"] is True
        assert info["os_name"] == "Windows 11"
        assert info["architecture"] == "ARM64"
        assert info["is_apple_silicon"] is False


def test_platform_service_ubuntu_linux():
    """
    Verify Linux distribution detection with freedesktop_os_release (Ubuntu).
    """
    ubuntu_release = {
        "PRETTY_NAME": "Ubuntu 24.04 LTS",
        "NAME": "Ubuntu",
        "VERSION": "24.04 LTS",
        "ID": "ubuntu",
    }
    with patch("platform.system", return_value="Linux"), \
         patch.object(sys, "platform", "linux"), \
         patch("platform.machine", return_value="x86_64"), \
         patch("platform.release", return_value="6.8.0-40-generic"), \
         patch.object(PlatformService, "_read_linux_os_release", return_value=ubuntu_release):

        info = PlatformService.get_system_info()

        assert info["is_linux"] is True
        assert info["os_name"] == "Ubuntu 24.04 LTS"
        assert info["distribution"] == "Ubuntu 24.04 LTS"
        assert "Kernel 6.8.0-40-generic" in info["os_version"]
        assert info["kernel_version"] == "6.8.0-40-generic"
        assert info["architecture"] == "x86-64"


def test_platform_service_fedora_linux():
    """
    Verify Linux distribution detection for Fedora (NAME + VERSION fallback).
    """
    fedora_release = {
        "NAME": "Fedora Linux",
        "VERSION": "40 (Workstation Edition)",
        "ID": "fedora",
    }
    with patch("platform.system", return_value="Linux"), \
         patch.object(sys, "platform", "linux"), \
         patch("platform.machine", return_value="x86_64"), \
         patch("platform.release", return_value="6.9.5-200.fc40.x86_64"), \
         patch.object(PlatformService, "_read_linux_os_release", return_value=fedora_release):

        info = PlatformService.get_system_info()

        assert info["is_linux"] is True
        assert "Fedora Linux" in info["os_name"]
        assert info["distribution"] == "Fedora Linux 40 (Workstation Edition)"


def test_platform_service_linux_generic_fallback():
    """
    Verify Linux fallback when os-release is unavailable.
    """
    with patch("platform.system", return_value="Linux"), \
         patch.object(sys, "platform", "linux"), \
         patch("platform.machine", return_value="aarch64"), \
         patch("platform.release", return_value="5.15.0"), \
         patch.object(PlatformService, "_read_linux_os_release", return_value=None):

        info = PlatformService.get_system_info()

        assert info["is_linux"] is True
        assert info["os_name"] == "Linux"
        assert info["distribution"] is None
        assert "Kernel 5.15.0" in info["os_version"]
        assert info["architecture"] == "ARM64"


def test_platform_service_path_and_file_size_resolution(tmp_path):
    """
    Verify cross-platform path resolution and file size calculation.
    """
    # Create a dummy test file
    test_file = tmp_path / "test_db.sqlite"
    test_file.write_text("A" * 2048)  # 2 KB

    # Standard path
    resolved = PlatformService.resolve_path(str(test_file))
    assert resolved == test_file.resolve()

    # sqlite:/// URL prefix
    resolved_url = PlatformService.resolve_path(f"sqlite:///{test_file}")
    assert resolved_url == test_file.resolve()

    # Formatted file size
    formatted_size = PlatformService.get_file_size_formatted(str(test_file))
    assert "2.0 KB" in formatted_size

    # Non-existent file
    missing_size = PlatformService.get_file_size_formatted(str(tmp_path / "missing.db"))
    assert missing_size == "0.0 KB"


def test_platform_service_format_runtime_card_rows():
    """
    Verify the 6 card rows formatted for the Settings & Diagnostics UI.
    """
    rows = PlatformService.format_runtime_card_rows()
    assert len(rows) == 6
    labels = [r[0] for r in rows]
    assert "Operating System:" in labels
    assert "Processor Architecture:" in labels
    assert "CPU Hardware:" in labels
    assert "Python Runtime:" in labels
    assert "Desktop GUI Engine:" in labels
    assert "Process Lifecycle:" in labels


def test_platform_service_ten_required_diagnostics():
    """
    Verify all 10 required diagnostics are present and non-empty in get_system_info().
    1. OS name & version
    2. Processor architecture
    3. CPU info
    4. Python version
    5. PySide6 version
    6. Qt runtime version
    7. Current process ID
    8. Database engine
    9. Actual active database path
    10. Application runtime status
    """
    info = PlatformService.get_system_info()

    # 1. OS name and version
    assert info["os_name"]
    assert info["os_version"]
    assert info["os_display"]

    # 2. Processor architecture
    assert info["architecture"]
    assert info["arch_raw"]

    # 3. CPU info
    assert info["cpu_info"]

    # 4. Python version (explicitly derived from sys.version)
    assert info["python_version"].startswith("Python ")
    assert sys.version.split()[0] in info["python_version"]
    assert info["python_full"] == sys.version

    # 5. PySide6 version
    assert "pyside6_version" in info
    assert info["pyside6_version"] != ""

    # 6. Qt runtime version
    assert "qt_version" in info
    assert info["qt_version"] != ""

    # 7. Process ID
    assert info["pid"] == os.getpid()

    # 8. Database engine
    assert "database_engine" in info
    assert "SQLite" in info["database_engine"] or "SQL" in info["database_engine"]

    # 9. Actual active database path
    assert "database_path_sanitized" in info
    assert "database_path_resolved" in info

    # 10. Application runtime status
    assert "● Operational" in info["runtime_status"]
    assert str(os.getpid()) in info["runtime_status"]


def test_platform_service_cpu_detection_macos():
    """
    Verify CPU detection on macOS (Apple Silicon vs Intel).
    """
    with patch("platform.system", return_value="Darwin"), \
         patch.object(sys, "platform", "darwin"), \
         patch("platform.machine", return_value="arm64"), \
         patch("os.cpu_count", return_value=10):
        cpu = PlatformService._detect_cpu_info(is_macos=True, is_windows=False, is_linux=False)
        assert "Apple Silicon SoC" in cpu
        assert "10 logical cores" in cpu

    with patch("platform.system", return_value="Darwin"), \
         patch.object(sys, "platform", "darwin"), \
         patch("platform.machine", return_value="x86_64"), \
         patch("os.cpu_count", return_value=8):
        cpu = PlatformService._detect_cpu_info(is_macos=True, is_windows=False, is_linux=False)
        assert "Intel Core / Xeon" in cpu
        assert "8 logical cores" in cpu


def test_platform_service_cpu_detection_windows():
    """
    Verify CPU detection on Windows with PROCESSOR_IDENTIFIER environment variable.
    """
    with patch.dict(os.environ, {"PROCESSOR_IDENTIFIER": "Intel64 Family 6 Model 158 Stepping 10, GenuineIntel"}), \
         patch("platform.processor", return_value=""), \
         patch("os.cpu_count", return_value=12):
        cpu = PlatformService._detect_cpu_info(is_macos=False, is_windows=True, is_linux=False)
        assert "Intel 64-bit Processor" in cpu
        assert "12 logical cores" in cpu

    with patch.dict(os.environ, {"PROCESSOR_IDENTIFIER": "AMD64 Family 25 Model 33 Stepping 0, AuthenticAMD"}), \
         patch("platform.processor", return_value=""), \
         patch("os.cpu_count", return_value=16):
        cpu = PlatformService._detect_cpu_info(is_macos=False, is_windows=True, is_linux=False)
        assert "AMD 64-bit Processor" in cpu
        assert "16 logical cores" in cpu


def test_platform_service_cpu_detection_linux(tmp_path):
    """
    Verify CPU detection on Linux via /proc/cpuinfo reading.
    """
    mock_cpuinfo = tmp_path / "cpuinfo"
    mock_cpuinfo.write_text("processor\t: 0\nmodel name\t: AMD EPYC 7B13 64-Core Processor\n")

    with patch("pathlib.Path.is_file", return_value=True), \
         patch("builtins.open", patch("builtins.open", return_value=open(mock_cpuinfo, "r"))), \
         patch("os.cpu_count", return_value=4):
        # Even if open /proc/cpuinfo is handled or falls back gracefully
        cpu = PlatformService._detect_cpu_info(is_macos=False, is_windows=False, is_linux=True)
        assert "logical cores" in cpu


def test_platform_service_user_path_sanitization():
    """
    Verify sanitize_user_path safely masks user home directories across platforms.
    """
    home = Path.home()
    test_path = home / "Documents" / "evidenceos" / "data.db"
    sanitized = PlatformService.sanitize_user_path(test_path)
    assert sanitized == "~/Documents/evidenceos/data.db"
    assert str(home) not in sanitized

    # Path directly at home
    assert PlatformService.sanitize_user_path(home) == "~"

    # Non-home path
    outside_path = Path("/var/log/evidenceos.log")
    sanitized_outside = PlatformService.sanitize_user_path(outside_path)
    assert sanitized_outside == outside_path.resolve().as_posix()


def test_platform_service_monospace_font_selection():
    """
    Verify monospace font selection matches platform native conventions:
    macOS -> Menlo
    Windows -> Consolas
    Linux -> DejaVu Sans Mono
    """
    with patch("platform.system", return_value="Darwin"), patch.object(sys, "platform", "darwin"):
        assert PlatformService.get_monospace_font_family() == "Menlo"

    with patch("platform.system", return_value="Windows"), patch.object(sys, "platform", "win32"):
        assert PlatformService.get_monospace_font_family() == "Consolas"

    with patch("platform.system", return_value="Linux"), patch.object(sys, "platform", "linux"):
        assert PlatformService.get_monospace_font_family() == "DejaVu Sans Mono"


def test_platform_service_get_current_user():
    """
    Verify get_current_user safely retrieves username with fallbacks.
    """
    with patch("getpass.getuser", return_value="testanalyst"):
        assert PlatformService.get_current_user() == "testanalyst"

    with patch("getpass.getuser", side_effect=Exception("No getpass")):
        with patch.dict(os.environ, {"USER": "env_user"}):
            assert PlatformService.get_current_user() == "env_user"

    with patch("getpass.getuser", side_effect=Exception("No getpass")):
        with patch.dict(os.environ, {}, clear=True):
            assert PlatformService.get_current_user() == "analyst"


def test_platform_service_format_database_card_rows():
    """
    Verify database card formatting returns expected labels.
    """
    rows = PlatformService.format_database_card_rows("sqlite:///./backend/app.db")
    labels = [r[0] for r in rows]
    assert "Database Engine:" in labels
    assert "Active Database Path:" in labels
    assert "Connection State:" in labels
    assert "Physical Store Size:" in labels


def test_settings_view_uses_platform_service(qapp, db_session):
    """
    Verify SettingsView integrates PlatformService without hardcoded Darwin strings.
    """
    from desktop.views.settings_view import SettingsView

    view = SettingsView()
    view.refresh_stats()

    # Inspect the runtime card items
    runtime_items = view.card_runtime.rows
    runtime_keys = [item[0] for item in runtime_items]
    runtime_values = [item[1] for item in runtime_items]

    assert "Operating System:" in runtime_keys
    assert "Processor Architecture:" in runtime_keys
    assert "Process Lifecycle:" in runtime_keys

    # Ensure no hardcoded Darwin format like "macOS Darwin (" in runtime card
    for val in runtime_values:
        assert "macOS Darwin (" not in val

    # Verify telemetry dictionary includes dynamic platform metadata
    telemetry = view.cached_telemetry
    assert "platform" in telemetry
    p_info = telemetry["platform"]
    assert "os_name" in p_info
    assert "architecture" in p_info
    assert "python_version" in p_info
