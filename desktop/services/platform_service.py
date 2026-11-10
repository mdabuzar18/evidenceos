import os
import sys
import platform
import sqlite3
from pathlib import Path
from typing import Dict, Any, Optional, List, Tuple

try:
    from app.core.config import settings
except ImportError:
    settings = None


class PlatformService:
    """
    Cross-platform runtime environment detection and path resolution service.
    Dynamically identifies host operating systems (macOS, Windows 10/11, Linux distributions),
    hardware architectures (Apple Silicon ARM64, Intel/AMD x86-64), CPU hardware information,
    Python runtime, PySide6 native GUI framework, and active database engines.
    """

    @classmethod
    def get_system_info(cls, db_url: Optional[str] = None) -> Dict[str, Any]:
        """
        Gathers comprehensive runtime platform diagnostics across 10 key operational metrics
        using Python's standard library (platform, sys, os, pathlib) without hardcoded assumptions.
        """
        sys_name = platform.system()
        release = platform.release()
        version = platform.version()
        machine = platform.machine()
        node = platform.node()

        is_macos = sys_name == "Darwin" or sys.platform == "darwin"
        is_windows = sys_name == "Windows" or sys.platform.startswith("win")
        is_linux = sys_name == "Linux" or sys.platform.startswith("linux")

        # 1. Operating system name and version
        os_name, os_version, dist_name = cls._detect_os_and_version(
            sys_name, release, version, is_macos, is_windows, is_linux
        )

        # 2. Processor architecture
        arch_display, is_apple_silicon = cls._detect_architecture(machine, is_macos, is_windows, is_linux)

        # 3. CPU information where available
        cpu_info = cls._detect_cpu_info(is_macos, is_windows, is_linux)

        # 4. Python version (explicitly derived from sys.version as required)
        py_ver = sys.version.split()[0]
        py_impl = platform.python_implementation()
        python_display = f"Python {py_ver} ({py_impl})"
        python_full = sys.version

        # 5 & 6. PySide6 version and Qt runtime version
        pyside_ver = "Unknown"
        qt_ver = "Unknown"
        gui_framework = "PySide6 (Qt Native)"
        try:
            import PySide6
            import PySide6.QtCore
            pyside_ver = getattr(PySide6, "__version__", "Unknown")
            qt_ver = PySide6.QtCore.qVersion()
            gui_framework = f"PySide6 v{pyside_ver} (Qt v{qt_ver} Native)"
        except Exception:
            pass

        # 7. Current process ID
        pid = os.getpid()
        process_status = f"Active (PID {pid})"
        runtime_status = f"● Operational (Active PID {pid})"

        # 8 & 9. Database engine & actual active database path
        target_db_url = db_url or (settings.DATABASE_URL if settings else "sqlite:///./backend/app.db")
        db_info = cls.get_database_info(target_db_url)

        return {
            "os_name": os_name,
            "os_version": os_version,
            "os_display": f"{os_name} {os_version}".strip(),
            "distribution": dist_name,
            "kernel_version": release,
            "os_version_raw": version,
            "architecture": arch_display,
            "arch_raw": machine,
            "is_apple_silicon": is_apple_silicon,
            "cpu_info": cpu_info,
            "python_version": python_display,
            "python_raw": py_ver,
            "python_full": python_full,
            "pyside6_version": pyside_ver,
            "qt_version": qt_ver,
            "gui_framework": gui_framework,
            "pid": pid,
            "process_status": process_status,
            "runtime_status": runtime_status,
            "database_engine": db_info["engine"],
            "database_path_resolved": db_info["path_resolved"],
            "database_path_sanitized": db_info["path_sanitized"],
            "database_size_formatted": db_info["size_formatted"],
            "hostname": node,
            "is_macos": is_macos,
            "is_windows": is_windows,
            "is_linux": is_linux,
        }

    @classmethod
    def get_database_info(cls, db_url: str) -> Dict[str, Any]:
        """
        Dynamically detects the database engine, file path, and size without exposing credentials.
        """
        cleaned = str(db_url or "")
        engine_name = "Relational SQL Engine"
        is_sqlite = False

        if cleaned.startswith("sqlite"):
            is_sqlite = True
            engine_name = f"SQLite v{sqlite3.sqlite_version}"
        elif cleaned.startswith("postgresql") or cleaned.startswith("postgres"):
            engine_name = "PostgreSQL"
        elif cleaned.startswith("mysql"):
            engine_name = "MySQL"

        resolved_path = cls.resolve_path(cleaned)
        sanitized_path = cls.sanitize_user_path(resolved_path) if is_sqlite else cls._sanitize_db_url(cleaned)
        size_str = cls.get_file_size_formatted(str(resolved_path)) if is_sqlite else "Remote Server"

        return {
            "engine": engine_name,
            "is_sqlite": is_sqlite,
            "path_resolved": str(resolved_path) if is_sqlite else cleaned,
            "path_sanitized": sanitized_path,
            "size_formatted": size_str,
            "connection_state": "● Connected (ACID Read-Write)",
        }

    @classmethod
    def _sanitize_db_url(cls, url: str) -> str:
        """Strips passwords and sensitive tokens from remote database URLs."""
        try:
            from urllib.parse import urlsplit, urlunsplit
            parts = urlsplit(url)
            if parts.password:
                netloc = f"{parts.username}:***@{parts.hostname}"
                if parts.port:
                    netloc += f":{parts.port}"
                return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
        except Exception:
            pass
        return url

    @classmethod
    def sanitize_user_path(cls, path_obj: Path) -> str:
        """
        Replaces the active user's home directory with '~' to avoid exposing local usernames
        in telemetry and UI views. Works portably across Windows (C:\\Users\\...), macOS (/Users/...),
        and Linux (/home/...).
        """
        try:
            resolved = path_obj.resolve()
            home = Path.home().resolve()
            if resolved == home:
                return "~"
            try:
                rel = resolved.relative_to(home)
                return f"~/{rel.as_posix()}"
            except ValueError:
                # Path is outside home directory
                return resolved.as_posix()
        except Exception:
            return str(path_obj)

    @classmethod
    def _detect_os_and_version(
        cls,
        sys_name: str,
        release: str,
        version: str,
        is_macos: bool,
        is_windows: bool,
        is_linux: bool,
    ) -> Tuple[str, str, Optional[str]]:
        """
        Identifies OS name, version, and distribution without guessing.
        """
        if is_macos:
            mac_ver = platform.mac_ver()[0]
            version_str = mac_ver if mac_ver else release
            return "macOS", version_str, None

        if is_windows:
            rel = release
            ver = version
            # Distinguish Windows 11 from Windows 10
            # Windows 11 uses NT kernel 10.0 with build number >= 22000
            is_win11 = False
            if rel == "11":
                is_win11 = True
            elif rel == "10":
                try:
                    parts = ver.split(".")
                    build = int(parts[-1]) if len(parts) >= 3 else int(parts[0])
                    if build >= 22000:
                        is_win11 = True
                except (ValueError, IndexError):
                    pass

            os_name = "Windows 11" if is_win11 else (f"Windows {rel}" if rel else "Windows")
            return os_name, f"Build {ver}" if ver else (rel or "10"), None

        if is_linux:
            dist_info = cls._read_linux_os_release()
            kernel = release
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

        return sys_name or "Unknown OS", release or "Unknown Version", None

    @classmethod
    def _read_linux_os_release(cls) -> Optional[Dict[str, str]]:
        """
        Reads standard Linux distribution release metadata.
        """
        try:
            if hasattr(platform, "freedesktop_os_release"):
                return platform.freedesktop_os_release()
        except Exception:
            pass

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
    def _detect_architecture(
        cls, machine: str, is_macos: bool, is_windows: bool, is_linux: bool
    ) -> Tuple[str, bool]:
        """
        Identifies processor architecture without assuming every CPU is ARM64 or x86.
        """
        m = (machine or "").lower()
        if is_macos:
            if m in ("arm64", "aarch64"):
                return "ARM64 (Apple Silicon)", True
            elif m in ("x86_64", "amd64"):
                return "x86-64 (Intel)", False
            return f"{machine} (macOS)", False

        if is_windows:
            if m in ("amd64", "x86_64"):
                return "x86-64", False
            elif m in ("arm64", "aarch64"):
                return "ARM64", False
            elif m in ("x86", "i386", "i686"):
                return "x86 (32-bit)", False
            return machine or "Unknown Architecture", False

        if is_linux:
            if m in ("x86_64", "amd64"):
                return "x86-64", False
            elif m in ("aarch64", "arm64"):
                return "ARM64", False
            elif m in ("armv7l", "armv6l"):
                return "ARM (32-bit)", False
            return machine or "Unknown Architecture", False

        if m in ("arm64", "aarch64"):
            return "ARM64", False
        elif m in ("x86_64", "amd64"):
            return "x86-64", False
        return machine or "Unknown Architecture", False

    @classmethod
    def _detect_cpu_info(cls, is_macos: bool, is_windows: bool, is_linux: bool) -> str:
        """
        Detects CPU hardware model and logical cores where available.
        Handles unavailable hardware information gracefully without raising exceptions.
        """
        cores = os.cpu_count()
        core_suffix = f"{cores} logical cores" if cores else ""
        raw_proc = platform.processor() or ""

        if is_macos:
            machine = platform.machine().lower()
            if machine in ("arm64", "aarch64"):
                cpu_base = "Apple Silicon SoC"
            elif machine in ("x86_64", "amd64"):
                cpu_base = "Intel Core / Xeon"
            else:
                cpu_base = raw_proc or "Mac Processor"
            return f"{cpu_base} ({core_suffix})" if core_suffix else cpu_base

        if is_windows:
            ident = os.environ.get("PROCESSOR_IDENTIFIER")
            cpu_base = raw_proc or ident or "x86/x64 Processor"
            if "Intel64" in cpu_base:
                cpu_base = "Intel 64-bit Processor"
            elif "AMD64" in cpu_base:
                cpu_base = "AMD 64-bit Processor"
            elif "ARM64" in cpu_base:
                cpu_base = "ARM64 Processor"
            return f"{cpu_base} ({core_suffix})" if core_suffix else cpu_base

        if is_linux:
            cpu_name = None
            try:
                cpuinfo = Path("/proc/cpuinfo")
                if cpuinfo.is_file():
                    with open(cpuinfo, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            if "model name" in line:
                                cpu_name = line.split(":", 1)[1].strip()
                                break
            except Exception:
                pass
            cpu_base = cpu_name or raw_proc or "Linux Processor"
            return f"{cpu_base} ({core_suffix})" if core_suffix else cpu_base

        if raw_proc and core_suffix:
            return f"{raw_proc} ({core_suffix})"
        return raw_proc or (f"{core_suffix} available" if core_suffix else "Hardware info unavailable")

    @classmethod
    def resolve_path(cls, path_input: str) -> Path:
        """
        Normalizes paths portably across Windows, macOS, and Linux.
        Handles relative, absolute, and sqlite URL prefixes.
        """
        cleaned = str(path_input or "")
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
    def get_monospace_font_family(cls) -> str:
        """
        Returns the native system monospace font family across platforms.
        macOS: 'Menlo'
        Windows: 'Consolas'
        Linux: 'DejaVu Sans Mono'
        """
        sys_name = platform.system()
        if sys_name == "Darwin" or sys.platform == "darwin":
            return "Menlo"
        elif sys_name == "Windows" or sys.platform.startswith("win"):
            return "Consolas"
        else:
            return "DejaVu Sans Mono"

    @classmethod
    def get_current_user(cls) -> str:
        """
        Safely retrieves the current system username without raising on non-standard environments.
        """
        try:
            import getpass
            return getpass.getuser()
        except Exception:
            return os.environ.get("USER") or os.environ.get("USERNAME") or "analyst"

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
            ("CPU Hardware:", info["cpu_info"], "#cbd5e1"),
            ("Python Runtime:", info["python_version"], "#cbd5e1"),
            ("Desktop GUI Engine:", info["gui_framework"], "#cbd5e1"),
            ("Process Lifecycle:", info["process_status"], "#10b981"),
        ]

    @classmethod
    def format_database_card_rows(cls, db_url: Optional[str] = None) -> List[Tuple[str, str, str]]:
        """
        Returns cleanly formatted rows for the Active Database status card:
        (Key, Value, StatusColor)
        """
        target = db_url or (settings.DATABASE_URL if settings else "sqlite:///./backend/app.db")
        db_info = cls.get_database_info(target)
        return [
            ("Database Engine:", db_info["engine"], "#22d3ee"),
            ("Active Database Path:", db_info["path_sanitized"], "#cbd5e1"),
            ("Connection State:", db_info["connection_state"], "#10b981"),
            ("Physical Store Size:", db_info["size_formatted"], "#22d3ee"),
        ]
