import os
import sys
import platform
from pathlib import Path
from typing import Dict, Any, Optional, List, Tuple


class PlatformService:
    """
    Cross-platform runtime environment detection and path resolution service.
    Dynamically identifies host operating systems (macOS, Windows 10/11, Linux distributions),
    hardware architectures (Apple Silicon ARM64, Intel/AMD x86-64), Python runtime,
    and PySide6 native GUI framework.
    """

    @classmethod
    def get_system_info(cls) -> Dict[str, Any]:
        """
        Gathers comprehensive runtime platform diagnostics without hardcoded assumptions.
        """
        sys_name = platform.system()
        machine = platform.machine()
        node = platform.node()

        is_macos = sys_name == "Darwin" or sys.platform == "darwin"
        is_windows = sys_name == "Windows" or sys.platform.startswith("win")
        is_linux = sys_name == "Linux" or sys.platform.startswith("linux")

        os_name, os_version, dist_name = cls._detect_os_and_version(sys_name, is_macos, is_windows, is_linux)
        arch_display, is_apple_silicon = cls._detect_architecture(machine, is_macos)
        python_display = f"Python {platform.python_version()} ({platform.python_implementation()})"

        # Detect PySide6 version
        gui_framework = "PySide6 (Qt Native)"
        try:
            import PySide6
            import PySide6.QtCore
            gui_framework = f"PySide6 v{PySide6.__version__} (Qt v{PySide6.QtCore.qVersion()} Native)"
        except Exception:
            pass

        pid = os.getpid()
        process_status = f"Active (PID {pid})"

        return {
            "os_name": os_name,
            "os_version": os_version,
            "os_display": f"{os_name} {os_version}".strip(),
            "distribution": dist_name,
            "kernel_version": platform.release(),
            "architecture": arch_display,
            "arch_raw": machine,
            "is_apple_silicon": is_apple_silicon,
            "python_version": python_display,
            "python_raw": platform.python_version(),
            "gui_framework": gui_framework,
            "pid": pid,
            "process_status": process_status,
            "hostname": node,
            "is_macos": is_macos,
            "is_windows": is_windows,
            "is_linux": is_linux,
        }

    @classmethod
    def _detect_os_and_version(
        cls, sys_name: str, is_macos: bool, is_windows: bool, is_linux: bool
    ) -> Tuple[str, str, Optional[str]]:
        """
        Identifies OS name, version, and distribution without guessing.
        """
        if is_macos:
            mac_ver = platform.mac_ver()[0]
            kernel = platform.release()
            version_str = mac_ver if mac_ver else kernel
            return "macOS", version_str, None

        if is_windows:
            rel = platform.release()
            ver = platform.version()
            # Distinguish Windows 11 from Windows 10
            # Windows 11 uses NT kernel 10.0 with build number >= 22000
            is_win11 = False
            if rel == "11":
                is_win11 = True
            elif rel == "10":
                try:
                    # Windows version string is usually "10.0.xxxxx"
                    parts = ver.split(".")
                    build = int(parts[-1]) if len(parts) >= 3 else 0
                    if build >= 22000:
                        is_win11 = True
                except (ValueError, IndexError):
                    pass

            os_name = "Windows 11" if is_win11 else (f"Windows {rel}" if rel else "Windows")
            return os_name, f"Build {ver}" if ver else (rel or "10"), None

        if is_linux:
            # Check for Linux distribution via freedesktop_os_release or /etc/os-release
            dist_info = cls._read_linux_os_release()
            kernel = platform.release()
            if dist_info and "PRETTY_NAME" in dist_info:
                dist_pretty = dist_info["PRETTY_NAME"]
                return dist_pretty, f"Kernel {kernel}", dist_pretty
            elif dist_info and "NAME" in dist_info:
                dist_name = dist_info.get("NAME", "Linux")
                dist_ver = dist_info.get("VERSION", "")
                full = f"{dist_name} {dist_ver}".strip()
                return full, f"Kernel {kernel}", full
            else:
                return "Linux", f"Kernel {kernel}", None

        # Fallback for BSD or other systems
        return sys_name or "Unknown OS", platform.release() or "Unknown Version", None

    @classmethod
    def _read_linux_os_release(cls) -> Optional[Dict[str, str]]:
        """
        Reads standard Linux distribution release metadata.
        """
        # Try Python 3.10+ standard library freedesktop_os_release
        try:
            if hasattr(platform, "freedesktop_os_release"):
                return platform.freedesktop_os_release()
        except Exception:
            pass

        # Fallback: parse /etc/os-release or /usr/lib/os-release manually
        for path in ("/etc/os-release", "/usr/lib/os-release"):
            try:
                p = Path(path)
                if p.is_file():
                    res = {}
                    with open(p, "r", encoding="utf-8") as f:
                        for line in f:
                            line = line.strip()
                            if "=" in line and not line.startswith("#"):
                                k, v = line.split("=", 1)
                                res[k.strip()] = v.strip().strip('"').strip("'")
                    return res
            except Exception:
                continue
        return None

    @classmethod
    def _detect_architecture(cls, machine: str, is_macos: bool) -> Tuple[str, bool]:
        """
        Identifies processor architecture and differentiates Apple Silicon from Intel.
        """
        m = machine.lower()
        if is_macos:
            if m in ("arm64", "aarch64"):
                return "ARM64 (Apple Silicon)", True
            elif m in ("x86_64", "amd64"):
                return "x86-64 (Intel)", False
            return f"{machine} (macOS)", False

        if m in ("arm64", "aarch64"):
            return "ARM64", False
        elif m in ("x86_64", "amd64"):
            return "x86-64", False
        elif m in ("x86", "i386", "i686"):
            return "x86 (32-bit)", False
        return machine or "Unknown Architecture", False

    @classmethod
    def resolve_path(cls, path_input: str) -> Path:
        """
        Normalizes paths portably across Windows, macOS, and Linux.
        Handles relative, absolute, and sqlite URL paths.
        """
        cleaned = str(path_input)
        if cleaned.startswith("sqlite:///"):
            cleaned = cleaned[10:]
        elif cleaned.startswith("sqlite://"):
            cleaned = cleaned[9:]
        return Path(cleaned).resolve()

    @classmethod
    def get_file_size_formatted(cls, file_path: str) -> str:
        """
        Computes human-readable file size safely on any OS.
        """
        try:
            p = cls.resolve_path(file_path)
            if p.is_file():
                bytes_size = p.stat().st_size
                if bytes_size < 1024:
                    return f"{bytes_size} B"
                elif bytes_size < 1024 * 1024:
                    return f"{bytes_size / 1024:.1f} KB"
                else:
                    return f"{bytes_size / (1024 * 1024):.2f} MB"
            return "0.0 KB"
        except Exception:
            return "N/A"

    @classmethod
    def format_runtime_card_rows(cls) -> List[Tuple[str, str, str]]:
        """
        Returns cleanly formatted rows for the Application Runtime status card:
        (Key, Value, StatusColor)
        """
        info = cls.get_system_info()
        return [
            ("Operating System:", info["os_display"], "#22d3ee"),
            ("Processor Architecture:", info["architecture"], "#cbd5e1"),
            ("Python Runtime:", info["python_version"], "#cbd5e1"),
            ("Desktop GUI Engine:", info["gui_framework"], "#cbd5e1"),
            ("Process Lifecycle:", info["process_status"], "#10b981"),
        ]
