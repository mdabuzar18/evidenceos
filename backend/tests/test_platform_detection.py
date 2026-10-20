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
    Verify the 5 card rows formatted for the Settings & Diagnostics UI.
    """
    rows = PlatformService.format_runtime_card_rows()
    assert len(rows) == 5
    labels = [r[0] for r in rows]
    assert "Operating System:" in labels
    assert "Processor Architecture:" in labels
    assert "Python Runtime:" in labels
    assert "Desktop GUI Engine:" in labels
    assert "Process Lifecycle:" in labels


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
