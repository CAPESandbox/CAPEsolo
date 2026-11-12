import argparse
import base64
import configparser
import copy
import hashlib
import hmac
import importlib.util
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

from sflock.abstracts import File as SflockFile
from sflock.ident import identify as sflock_identify
from sflock.main import unpack as sflock_unpack

from CAPEsolo.capelib.cmdconsts import (
    CMD_BREAKPOINT_LIST,
    CMD_CALL_STACK,
    CMD_CONTINUE,
    CMD_DELETE_BREAKPOINT,
    CMD_DUMP_REGION,
    CMD_MEM_DUMP,
    CMD_MEMORY_SEARCH,
    CMD_MOD_FLAG,
    CMD_MODULE_LIST,
    CMD_NOP_INSTRUCTION,
    CMD_PAGE_LOAD,
    CMD_READ_POINTERS,
    CMD_PATCH_BYTES,
    CMD_REG_UPDATE,
    CMD_RUN_UNTIL,
    CMD_SET_BREAKPOINT,
    CMD_SET_REGISTER,
    CMD_STACK_UPDATE,
    CMD_STEP_INTO,
    CMD_STEP_OUT,
    CMD_STEP_OVER,
    CMD_THREADS,
    CMD_TRACE,
    CMD_XREFS,
)
from CAPEsolo.capelib.cape_utils import get_cape_name_from_yara_hit
from CAPEsolo.capelib.config_paths import config_paths
from CAPEsolo.capelib.cfg import MAX_BLOCKS, BuildCfg, CallOperand, LayoutCfg, StaticSlotAddress
from CAPEsolo.capelib.console_commands import SearchPatternHex
from CAPEsolo.capelib.resultserver import ResultServer
from CAPEsolo.capelib.utils import sanitize_filename
from CAPEsolo.capelib.utils import LoadFilesJson
from CAPEsolo.classes.html_report import ReportHTML
from CAPEsolo.capelib.yaralib import YaraProcessor
from CAPEsolo.capelib import result_queries
from CAPEsolo.classes.configs_panel import Extract
from CAPEsolo.classes.json_report import GetResults, WriteJsonFile
from CAPEsolo.lib.common.hashing import hash_file
from CAPEsolo.utils.update_yara import Update

try:
    from mcp.server import MCPServer
except ImportError:
    try:
        from mcp.server.fastmcp import FastMCP as MCPServer
    except ImportError:
        MCPServer = None

log = logging.getLogger(__name__)

CAPESOLO_ROOT = Path(__file__).resolve().parent
ANALYSIS_CONF = CAPESOLO_ROOT / "analysis.conf"
MCP_STAGING_DIR = "mcp_staging"
DEFAULT_ANALYSIS_ID = 2
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 14400
MAX_OPTIONS_LENGTH = 8192
IDBG_TIMEOUT_SECONDS = 14400
DBG_DISASM_WINDOW = 8
# How long dump_region waits for the analyzer to upload the monitor's payload.
DBG_DUMP_UPLOAD_WAIT = 10
DBG_STEP_COMMANDS = {
    "into": CMD_STEP_INTO,
    "over": CMD_STEP_OVER,
    "out": CMD_STEP_OUT,
}
DBG_FLAG_ACTIONS = (
    "ClearZeroFlag",
    "SetZeroFlag",
    "FlipZeroFlag",
    "ClearSignFlag",
    "SetSignFlag",
    "FlipSignFlag",
    "ClearCarryFlag",
    "SetCarryFlag",
    "FlipCarryFlag",
)
DBG_BREAKPOINT_SLOTS = ("next", "0", "1", "2", "3", "sw")
DBG_BREAKPOINT_TYPES = ("x", "w", "rw")
DBG_BREAKPOINT_SIZES = (1, 2, 4, 8)
MCP_TRANSPORTS = ("stdio", "streamable-http")
DEFAULT_MCP_TRANSPORT = "stdio"
DEFAULT_MCP_HOST = "127.0.0.1"
DEFAULT_MCP_PORT = 8000
DEFAULT_MCP_PATH = "/mcp"
MCP_TOKEN_ENV = "CAPESOLO_MCP_TOKEN"
# Request tag for debugger memory dumps; capemon echoes it back so a reply can be matched
# to its request. The GUI console varies the id, but this path is one command at a time.
MCP_DUMP_TAG = "0:DUMP"
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
ANALYSIS_LOG_FORMAT = "%(asctime)s [%(name)s] %(levelname)s: %(message)s"
MAX_REQUEST_BODY_SIZE = 32 * 1024 * 1024
MAX_UPLOAD_BYTES = 256 * 1024 * 1024
# Same expression as capelib/yaralib.py and classes/configs_panel.py; uploads must land
# where those loaders look.
DESKTOP_DIR = Path(os.path.expanduser("~")) / "Desktop"
CUSTOM_DIR = DESKTOP_DIR / "custom"
# Kept apart from custom, where a .py is loaded as the config parser of the family it is named after.
SCRIPTS_DIR = DESKTOP_DIR / "scripts"
UPLOAD_DESTINATIONS = {"desktop": DESKTOP_DIR, "custom": CUSTOM_DIR, "scripts": SCRIPTS_DIR}
CUSTOM_EXTENSIONS = (".yar", ".yara", ".py")
DESTINATION_EXTENSIONS = {"custom": CUSTOM_EXTENSIONS, "scripts": (".py",)}
MAX_READ_BYTES = 16 * 1024 * 1024
DEFAULT_READ_BYTES = 1024 * 1024
MAX_SCRIPT_TIMEOUT_SECONDS = 3600
MAX_SCRIPT_OUTPUT = 1024 * 1024
SANDBOXPACKAGES = (
    "Shellcode",
    "Shellcode_trace",
    "Shellcode_x64",
    "Shellcode_x64_trace",
    "archive",
    "chm",
    "dll",
    "doc",
    "exe",
    "hta",
    "iso",
    "jar",
    "js",
    "lnk",
    "mht",
    "msi",
    "msix",
    "nsis",
    "ps1",
    "pub",
    "python",
    "rar",
    "regsvr",
    "sct",
    "service",
    "service_dll",
    "udf",
    "vbs",
    "vhd",
    "xls",
    "xps",
    "xslt",
    "zip",
)

if not log.handlers:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")


def _read_analysis_dir() -> Path:
    config = configparser.ConfigParser()
    config.read(config_paths())
    path = config.get("analysis_directory", "analysis", fallback=r"C:\Users\Public\CAPEsolo\analysis")
    return Path(path)


def _split_csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _read_mcp_settings() -> dict[str, Any]:
    """Read the optional [mcp_server] section; fallbacks apply even when it is absent."""
    paths = config_paths()
    config = configparser.ConfigParser()
    read = config.read(paths)
    section = "mcp_server"
    try:
        port = config.getint(section, "port", fallback=DEFAULT_MCP_PORT)
    except ValueError:
        log.warning("Invalid [mcp_server] port in %s, using %s", read or paths, DEFAULT_MCP_PORT)
        port = DEFAULT_MCP_PORT

    return {
        "enabled": config.getboolean(section, "enabled", fallback=False),
        "transport": config.get(section, "transport", fallback=DEFAULT_MCP_TRANSPORT).strip().lower(),
        "host": config.get(section, "host", fallback=DEFAULT_MCP_HOST).strip(),
        "port": port,
        "path": config.get(section, "path", fallback=DEFAULT_MCP_PATH).strip(),
        "allowed_hosts": _split_csv(config.get(section, "allowed_hosts", fallback="")),
        "allowed_origins": _split_csv(config.get(section, "allowed_origins", fallback="")),
    }


def _read_default_analysis_id() -> int:
    config = configparser.ConfigParser()
    config.read(CAPESOLO_ROOT / "analysis_conf.default")
    try:
        return config.getint("analysis", "id", fallback=DEFAULT_ANALYSIS_ID)
    except Exception:
        return DEFAULT_ANALYSIS_ID


def _install_analysis_log_handler(analysis_dir: Path) -> tuple[Any, Any] | tuple[None, None]:
    """Write analysis.log for headless runs.

    In the GUI this handler is installed by LoggerWindow (classes/logger_window.py), so a
    headless or MCP run produced no analysis.log at all. Same level and format, so the file
    means the same thing however the analysis was started.
    """
    try:
        handler = logging.FileHandler(analysis_dir / "analysis.log", encoding="utf-8")
    except OSError:
        log.exception("Could not open analysis.log for writing in %s", analysis_dir)
        return None, None

    handler.setLevel(logging.DEBUG)
    handler.setFormatter(logging.Formatter(ANALYSIS_LOG_FORMAT))

    root = logging.getLogger()
    # A logger filters before its handlers, so root has to pass DEBUG through for the file
    # to receive it. Pin the existing handlers so console output keeps its current level.
    restore = [(root, root.level)] + [(h, h.level) for h in root.handlers]
    for existing in root.handlers:
        if existing.level == logging.NOTSET:
            existing.setLevel(root.level or logging.INFO)

    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    return handler, restore


def _remove_analysis_log_handler(handler: Any, restore: Any) -> None:
    if not handler:
        return

    root = logging.getLogger()
    root.removeHandler(handler)
    for target, level in restore or []:
        target.setLevel(level)
    handler.close()


def _import_debug_session():
    """Import the debugger session lazily; CAPEsolo.lib.core.pipe needs CAPESOLO_ROOT on sys.path."""
    if str(CAPESOLO_ROOT) not in sys.path:
        sys.path.append(str(CAPESOLO_ROOT))

    from CAPEsolo.capelib import debug_session

    return debug_session


def _termination_folder_for_analysis_id(analysis_id: int) -> Path:
    kill_hash = hashlib.md5(f"cape-{analysis_id}".encode()).hexdigest()
    return Path(os.environ["TMP"]) / kill_hash


def _get_available_packages() -> set[str]:
    packages_dir = CAPESOLO_ROOT / "modules" / "packages"
    packages = set()
    if packages_dir.exists():
        for path in packages_dir.glob("*.py"):
            if path.stem != "__init__":
                packages.add(path.stem)
    return packages


def _identify_package(target: Path) -> str:
    package = ""
    f = SflockFile.from_path(str(target).encode("utf-8"))
    try:
        tmp_package = sflock_identify(f, check_shellcode=True)
    except Exception:
        log.exception("Failed to detect package for %s", target)
        tmp_package = ""

    if tmp_package and tmp_package in SANDBOXPACKAGES:
        if tmp_package in ("iso", "udf", "vhd"):
            package = "archive"
        else:
            package = tmp_package
    return package


def _build_analysis_conf(
    target_for_execution: Path,
    package: str,
    options: str,
    timeout: int,
    enforce_timeout: bool,
    run_from_current_directory: bool,
) -> str:
    conf = (CAPESOLO_ROOT / "analysis_conf.default").read_text()
    current_datetime = datetime.now().strftime("%Y%m%dT%H:%M:%S")
    user_options = options.strip()
    sep = "," if user_options else ""

    if run_from_current_directory:
        user_options += f"{sep}curdir={target_for_execution.parent}"

    conf += f"\nenforce_timeout = {enforce_timeout}"
    conf += f"\ntimeout = {timeout}"
    conf += f"\nfile_name = {target_for_execution}"
    conf += f"\nclock = {current_datetime}"
    conf += f"\npackage = {package}"
    conf += f"\noptions = {user_options}"
    return conf


def _option_keys(options: str) -> set[str]:
    """Option names from a comma-separated 'key=value' analyzer option string."""
    keys = set()
    for item in (options or "").split(","):
        name = item.split("=", 1)[0].strip().lower()
        if name:
            keys.add(name)
    return keys


def _check_undrivable_options(options: str, interactive_debug: bool) -> str:
    """Reject options that halt the analyzer with nothing able to release it.

    idbg puts the sample under the CAPEsolo debugger, but only the interactive_debug flag
    makes _run_job attach a DebuggerSession for the capesolo_dbg_* tools to drive. Passing
    the option alone leaves the sample stopped at its first breakpoint until the timeout,
    so the flag and the option are not allowed to disagree.
    """
    if "idbg" in _option_keys(options) and not interactive_debug:
        return (
            "idbg in options starts the debugger with nothing attached to drive it. "
            "Pass interactive_debug=true instead, which wires up the capesolo_dbg_* tools."
        )
    return ""


def _warn_unattended_options(options: str) -> None:
    """manual/interactive wait for a human to launch the sample.

    Not refused - an operator can still drive the guest desktop - but a caller that expects
    an unattended run would otherwise just see it stall until the timeout.
    """
    waiting = _option_keys(options) & {"manual", "interactive"}
    if waiting:
        log.warning(
            "Options %s wait for someone to launch the sample in the guest; an unattended "
            "run will stall until the timeout expires.",
            ", ".join(sorted(waiting)),
        )


def _cleanup_analyzer(analyzer: Any, resultserver: ResultServer | None) -> None:
    from CAPEsolo.analyzer import (
        INJECT_LIST,
        Files,
        disconnect_logger,
        disconnect_pipes,
        upload_files,
    )

    try:
        files = Files()
        files.dump_files()
        upload_files("debugger")
        upload_files("tlsdump")
    except Exception:
        log.exception("Post-run file handling failed")

    try:
        if analyzer and hasattr(analyzer, "command_pipe"):
            analyzer.command_pipe.stop()
    except Exception:
        log.exception("Failed to stop analyzer command pipe")

    try:
        if analyzer and hasattr(analyzer, "log_pipe_server"):
            analyzer.log_pipe_server.stop()
    except Exception:
        log.exception("Failed to stop analyzer log pipe server")

    try:
        disconnect_pipes()
        disconnect_logger()
    except Exception:
        log.exception("Failed disconnecting analyzer pipes/logger")

    # The GUI reports these (start_panel.OnAnalyzerComplete); without them a headless run
    # that failed to hook its processes is indistinguishable from a clean one.
    for pid in INJECT_LIST:
        log.warning("Monitor injection attempted but failed for process %s", pid)

    if resultserver:
        try:
            resultserver.shutdown_server()
        except Exception:
            log.exception("Failed shutting down result server")


def _extract_single_file_from_password_zip(
    zip_path: Path,
    zip_password: str,
    extract_root: Path,
    archive_member_path: str = "",
) -> Path:
    password = (zip_password or "").strip() or "infected"

    extract_root.mkdir(parents=True, exist_ok=True)
    extract_dir = extract_root / f"zip_{uuid.uuid4().hex}"
    extract_dir.mkdir(parents=True, exist_ok=True)

    root_archive = None
    try:
        root_archive = sflock_unpack(filepath=str(zip_path).encode("utf-8"), password=password, check_shellcode=False)
        members: list[tuple[str, SflockFile]] = []
        for child in root_archive.children:
            relapath = child.relapath or child.filename
            if not relapath:
                continue
            member_path = relapath.decode("utf-8", errors="replace") if isinstance(relapath, bytes) else str(relapath)
            members.append((member_path.replace("\\", "/"), child))

        if not members:
            raise ValueError("ZIP archive does not contain any files or could not be decrypted.")

        selected_member = None
        member_request = archive_member_path.strip().replace("\\", "/")
        if member_request:
            for member_path, member in members:
                if member_path == member_request:
                    selected_member = member
                    break
            if not selected_member:
                raise ValueError(f"archive_member_path '{archive_member_path}' not found in ZIP archive.")
        else:
            if len(members) != 1:
                raise ValueError(
                    "ZIP archive contains multiple files. Provide archive_member_path to select one."
                )
            selected_member = members[0][1]

        selected_name = selected_member.filename or selected_member.relapath or b""
        if isinstance(selected_name, bytes):
            selected_name = selected_name.decode("utf-8", errors="replace")
        extracted_name = sanitize_filename(Path(str(selected_name)).name)
        if not extracted_name:
            extracted_name = f"sample_{uuid.uuid4().hex}"

        extracted_path = extract_dir / extracted_name
        with selected_member.stream as zf_member, extracted_path.open("wb") as out:
            shutil.copyfileobj(zf_member, out)
        return extracted_path
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Failed to unpack ZIP archive with SFlock2: {zip_path}") from exc
    finally:
        if root_archive:
            root_archive.close()


class AnalysisJobManager:
    def __init__(self):
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._active_job_id: str | None = None
        self._debugger: Any = None
        self.analysis_dir = _read_analysis_dir()
        self.default_analysis_id = _read_default_analysis_id()
        self.available_packages = _get_available_packages()
        self.analysis_dir.mkdir(parents=True, exist_ok=True)

    def _set_job(self, job_id: str, **fields: Any) -> None:
        with self._lock:
            self._jobs[job_id].update(fields)
            if fields.get("state") in {"completed", "failed"} and self._active_job_id == job_id:
                self._active_job_id = None

    def _validate_job_id(self, job_id: Any) -> tuple[bool, str, str]:
        if not isinstance(job_id, str) or not job_id.strip():
            return False, "", "job_id must be a non-empty string."
        return True, job_id.strip(), ""

    def submit(
        self,
        sample_path: str,
        package: str = "Auto-detect",
        options: str = "",
        timeout: int = 200,
        enforce_timeout: bool = False,
        run_from_current_directory: bool = True,
        interactive_debug: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(interactive_debug, bool):
            return {"accepted": False, "error": "interactive_debug must be true or false."}

        valid, source, package, options, timeout, enforce_timeout, run_from_current_directory, error = self._validate_submission_inputs(
            sample_path=sample_path,
            package=package,
            options=options,
            timeout=timeout,
            enforce_timeout=enforce_timeout,
            run_from_current_directory=run_from_current_directory,
        )
        if not valid:
            return {"accepted": False, "error": error}

        conflict = _check_undrivable_options(options, interactive_debug)
        if conflict:
            return {"accepted": False, "error": conflict}
        _warn_unattended_options(options)

        if interactive_debug:
            options = f"{options},idbg=1" if options else "idbg=1"
            timeout = IDBG_TIMEOUT_SECONDS

        with self._lock:
            if self._active_job_id:
                return {"accepted": False, "error": "Another analysis job is currently running"}

            job_id = uuid.uuid4().hex
            self._active_job_id = job_id
            self._jobs[job_id] = {
                "job_id": job_id,
                "state": "queued",
                "created_at": datetime.utcnow().isoformat(),
                "source_path": str(source),
                "analysis_dir": str(self.analysis_dir),
                "package": package,
                "options": options,
                "timeout": timeout,
                "enforce_timeout": enforce_timeout,
                "run_from_current_directory": run_from_current_directory,
                "interactive_debug": interactive_debug,
                "analysis_id": self.default_analysis_id,
            }

        thread = threading.Thread(
            target=self._run_job,
            args=(job_id, source, package, options, timeout, enforce_timeout, run_from_current_directory, interactive_debug),
            daemon=True,
        )
        thread.start()
        return {"accepted": True, "job_id": job_id, "state": "queued", "interactive_debug": interactive_debug}

    def _validate_submission_inputs(
        self,
        sample_path: Any,
        package: Any,
        options: Any,
        timeout: Any,
        enforce_timeout: Any,
        run_from_current_directory: Any,
    ) -> tuple[bool, Path | None, str, str, int, bool, bool, str]:
        if not isinstance(sample_path, str) or not sample_path.strip():
            return False, None, "Auto-detect", "", 200, False, True, "The file path is empty."

        source = Path(sample_path.strip())
        if not source.exists() or not source.is_file():
            return False, None, "Auto-detect", "", 200, False, True, f"The file {source} does not exist."

        if not isinstance(package, str) or not package.strip():
            return False, None, "Auto-detect", "", 200, False, True, "Package must be a non-empty string."
        package = package.strip()
        if package != "Auto-detect" and package not in self.available_packages:
            return (
                False,
                None,
                "Auto-detect",
                "",
                200,
                False,
                True,
                f"Unknown package '{package}'. Select a valid package from modules/packages or use Auto-detect.",
            )

        if options is None:
            options = ""
        if not isinstance(options, str):
            return False, None, "Auto-detect", "", 200, False, True, "Options must be a string."
        options = options.strip()
        if len(options) > MAX_OPTIONS_LENGTH:
            return (
                False,
                None,
                "Auto-detect",
                "",
                200,
                False,
                True,
                f"Options string is too long ({len(options)} > {MAX_OPTIONS_LENGTH}).",
            )

        if isinstance(timeout, bool):
            return False, None, "Auto-detect", "", 200, False, True, "Timeout must be an integer in seconds."
        try:
            timeout = int(timeout)
        except (TypeError, ValueError):
            return False, None, "Auto-detect", "", 200, False, True, "Timeout must be an integer in seconds."
        if timeout < MIN_TIMEOUT_SECONDS or timeout > MAX_TIMEOUT_SECONDS:
            return (
                False,
                None,
                "Auto-detect",
                "",
                200,
                False,
                True,
                f"Timeout must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS} seconds.",
            )

        if not isinstance(enforce_timeout, bool):
            return False, None, "Auto-detect", "", 200, False, True, "enforce_timeout must be true or false."
        if not isinstance(run_from_current_directory, bool):
            return False, None, "Auto-detect", "", 200, False, True, "run_from_current_directory must be true or false."

        return True, source, package, options, timeout, enforce_timeout, run_from_current_directory, ""

    def _run_job(
        self,
        job_id: str,
        source: Path,
        package: str,
        options: str,
        timeout: int,
        enforce_timeout: bool,
        run_from_current_directory: bool,
        interactive_debug: bool = False,
    ) -> None:
        analyzer = None
        resultserver = None
        staged_target = None
        log_handler, log_restore = _install_analysis_log_handler(self.analysis_dir)
        try:
            self._set_job(job_id, state="running", started_at=datetime.utcnow().isoformat())
            os.chdir(CAPESOLO_ROOT)
            sys.path.append(str(CAPESOLO_ROOT))

            staging_dir = self.analysis_dir / MCP_STAGING_DIR
            staging_dir.mkdir(parents=True, exist_ok=True)

            sanitized_name = sanitize_filename(source.name)
            if not sanitized_name:
                sanitized_name = f"sample_{uuid.uuid4().hex}"
            staged_target = staging_dir / sanitized_name
            if staged_target.exists():
                staged_target = staging_dir / f"{staged_target.stem}_{uuid.uuid4().hex[:8]}{staged_target.suffix}"
            shutil.copy2(source, staged_target)

            target_copy = self.analysis_dir / f"s_{hash_file(hashlib.sha256, staged_target)}"
            shutil.copy2(staged_target, target_copy)

            package_name = package
            if package_name == "Auto-detect":
                package_name = _identify_package(staged_target)
                if not package_name:
                    raise RuntimeError("Package identification failed. Provide package explicitly.")

            conf = _build_analysis_conf(
                target_for_execution=staged_target,
                package=package_name,
                options=options,
                timeout=timeout,
                enforce_timeout=enforce_timeout,
                run_from_current_directory=run_from_current_directory,
            )
            ANALYSIS_CONF.write_text(conf)

            from CAPEsolo.analyzer import Analyzer

            resultserver = ResultServer("localhost", 9999, str(self.analysis_dir))
            analyzer = Analyzer()
            analyzer.prepare()

            if interactive_debug:
                self._debugger = _import_debug_session().DebuggerSession()
                self._debugger.launch()

            run_result = analyzer.run()

            self._set_job(
                job_id,
                state="completed" if run_result else "failed",
                ended_at=datetime.utcnow().isoformat(),
                target_file=str(target_copy),
                execution_target=str(staged_target),
                package=package_name,
                run_result=bool(run_result),
            )
        except Exception as e:
            self._set_job(
                job_id,
                state="failed",
                ended_at=datetime.utcnow().isoformat(),
                error=str(e),
                traceback=traceback.format_exc(),
            )
            log.exception("Analysis job %s failed", job_id)
        finally:
            if self._debugger:
                self._debugger.shutdown()
                self._debugger = None

            _cleanup_analyzer(analyzer, resultserver)
            _remove_analysis_log_handler(log_handler, log_restore)

    def wait_for_completion(self, job_id: str, timeout: int = 0, poll_interval: float = 1.0) -> dict[str, Any]:
        start = datetime.utcnow().timestamp()
        while True:
            status = self.status(job_id)
            if not status.get("found"):
                return status
            if status.get("state") in {"completed", "failed"}:
                return status
            if timeout and (datetime.utcnow().timestamp() - start) > timeout:
                return {"found": True, "ready": False, "state": status.get("state"), "timeout": True}
            threading.Event().wait(poll_interval)

    def run_single(
        self,
        sample_path: str,
        package: str = "Auto-detect",
        options: str = "",
        timeout: int = 200,
        enforce_timeout: bool = False,
        run_from_current_directory: bool = True,
    ) -> dict[str, Any]:
        # Fire-and-wait, used by `capesolo --headless-analyze`. There is no channel back to
        # a debugger client here, so interactive debugging is refused rather than exposed:
        # deliberately no interactive_debug parameter, and idbg in options is rejected.
        if "idbg" in _option_keys(options):
            return {
                "accepted": False,
                "error": (
                    "Interactive debugging is not available in headless mode - nothing can "
                    "drive the debugger, so the sample would stall at its first breakpoint. "
                    "Use the MCP server with interactive_debug=true instead."
                ),
            }

        submitted = self.submit(
            sample_path=sample_path,
            package=package,
            options=options,
            timeout=timeout,
            enforce_timeout=enforce_timeout,
            run_from_current_directory=run_from_current_directory,
        )
        if not submitted.get("accepted"):
            return submitted
        job_id = submitted["job_id"]
        final_status = self.wait_for_completion(job_id, timeout=0)
        return {"accepted": True, "job_id": job_id, "status": final_status}

    def submit_password_zip(
        self,
        zip_path: str,
        zip_password: str = "infected",
        package: str = "Auto-detect",
        options: str = "",
        timeout: int = 200,
        enforce_timeout: bool = False,
        run_from_current_directory: bool = True,
        archive_member_path: str = "",
        interactive_debug: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(zip_path, str) or not zip_path.strip():
            return {"accepted": False, "error": "zip_path must be a non-empty string."}
        if zip_password is None:
            zip_password = ""
        if not isinstance(zip_password, str):
            return {"accepted": False, "error": "zip_password must be a string."}
        zip_password = zip_password.strip() or "infected"
        if archive_member_path is None:
            archive_member_path = ""
        if not isinstance(archive_member_path, str):
            return {"accepted": False, "error": "archive_member_path must be a string."}

        source_zip = Path(zip_path.strip())
        if not source_zip.exists() or not source_zip.is_file():
            return {"accepted": False, "error": f"The ZIP file {source_zip} does not exist."}

        staging_dir = self.analysis_dir / MCP_STAGING_DIR
        try:
            extracted_sample = _extract_single_file_from_password_zip(
                zip_path=source_zip,
                zip_password=zip_password,
                extract_root=staging_dir,
                archive_member_path=archive_member_path,
            )
        except ValueError as exc:
            return {"accepted": False, "error": str(exc)}

        submitted = self.submit(
            sample_path=str(extracted_sample),
            package=package,
            options=options,
            timeout=timeout,
            enforce_timeout=enforce_timeout,
            run_from_current_directory=run_from_current_directory,
            interactive_debug=interactive_debug,
        )
        if submitted.get("accepted"):
            job_id = submitted.get("job_id")
            if job_id:
                self._set_job(
                    job_id,
                    source_zip_path=str(source_zip),
                    extracted_from_zip=True,
                    archive_member_path=archive_member_path.strip() or None,
                )
        return submitted

    def status(self, job_id: str) -> dict[str, Any]:
        valid, job_id, error = self._validate_job_id(job_id)
        if not valid:
            return {"found": False, "error": error}
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return {"found": False, "error": f"Job not found: {job_id}"}
            return {"found": True, **job}

    def cancel(self, job_id: str) -> dict[str, Any]:
        valid, job_id, error = self._validate_job_id(job_id)
        if not valid:
            return {"found": False, "error": error}
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return {"found": False, "error": f"Job not found: {job_id}"}
            if job.get("state") not in {"queued", "running"}:
                return {"found": True, "cancellable": False, "state": job.get("state")}
            if self._active_job_id != job_id:
                return {"found": True, "cancellable": False, "state": job.get("state")}
            analysis_id = int(job.get("analysis_id", self.default_analysis_id))

        kill_folder = _termination_folder_for_analysis_id(analysis_id)
        kill_folder.mkdir(exist_ok=True)
        self._set_job(job_id, cancel_requested=True, cancel_requested_at=datetime.utcnow().isoformat())
        return {"found": True, "cancellable": True, "state": "running", "termination_signal": str(kill_folder)}

    def _tail_file(self, path: Path, lines: int = 100) -> list[str]:
        if lines <= 0:
            return []
        with path.open("rb") as hfile:
            hfile.seek(0, os.SEEK_END)
            end = hfile.tell()
            block_size = 4096
            data = b""
            while end > 0 and data.count(b"\n") <= lines:
                read_size = min(block_size, end)
                end -= read_size
                hfile.seek(end)
                data = hfile.read(read_size) + data
            return data.decode("utf-8", errors="replace").splitlines()[-lines:]

    def get_job_log_tail(self, job_id: str, lines: int = 100) -> dict[str, Any]:
        valid, job_id, error = self._validate_job_id(job_id)
        if not valid:
            return {"found": False, "error": error}

        if isinstance(lines, bool):
            return {"found": False, "error": "lines must be an integer."}
        try:
            lines = int(lines)
        except (TypeError, ValueError):
            return {"found": False, "error": "lines must be an integer."}
        if lines < 1 or lines > 5000:
            return {"found": False, "error": "lines must be between 1 and 5000."}

        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return {"found": False, "error": f"Job not found: {job_id}"}
            analysis_dir = Path(job.get("analysis_dir", self.analysis_dir))

        log_path = analysis_dir / "analysis.log"
        if not log_path.exists():
            return {"found": True, "ready": False, "error": f"Log file not found: {log_path}"}
        tail = self._tail_file(log_path, lines=lines)
        return {"found": True, "ready": True, "path": str(log_path), "lines": tail}

    def list_payloads(self, job_id: str) -> dict[str, Any]:
        valid, job_id, error = self._validate_job_id(job_id)
        if not valid:
            return {"found": False, "error": error}
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return {"found": False, "error": f"Job not found: {job_id}"}
            state = job.get("state")
            analysis_dir = job.get("analysis_dir")

        if state != "completed":
            return {"found": True, "ready": False, "state": state}

        data = LoadFilesJson(analysis_dir)
        if "error" in data:
            return {"found": True, "ready": False, "error": data["error"]}

        payloads = []
        for key, value in data.items():
            if key.startswith("aux_"):
                continue
            path = Path(analysis_dir) / key
            payloads.append(
                {
                    "path": str(path),
                    "size": value.get("size"),
                    "type": value.get("type"),
                    "metadata": value.get("metadata", ""),
                }
            )
        return {"found": True, "ready": True, "payloads": payloads}

    def list_dropped_files(self, job_id: str) -> dict[str, Any]:
        valid, job_id, error = self._validate_job_id(job_id)
        if not valid:
            return {"found": False, "error": error}
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return {"found": False, "error": f"Job not found: {job_id}"}
            state = job.get("state")
            analysis_dir = Path(job.get("analysis_dir", self.analysis_dir))

        if state != "completed":
            return {"found": True, "ready": False, "state": state}

        dropped_dir = analysis_dir / "files"
        if not dropped_dir.exists():
            return {"found": True, "ready": True, "dropped_files": []}

        files = []
        for file_path in dropped_dir.rglob("*"):
            if file_path.is_file():
                files.append(
                    {
                        "path": str(file_path),
                        "relative_path": str(file_path.relative_to(dropped_dir)),
                        "size": file_path.stat().st_size,
                    }
                )
        return {"found": True, "ready": True, "dropped_files": files}

    def list_debug_logs(self, job_id: str) -> dict[str, Any]:
        valid, job_id, error = self._validate_job_id(job_id)
        if not valid:
            return {"found": False, "error": error}
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return {"found": False, "error": f"Job not found: {job_id}"}
            state = job.get("state")
            analysis_dir = Path(job.get("analysis_dir", self.analysis_dir))

        if state not in {"running", "completed", "failed"}:
            return {"found": True, "ready": False, "state": state}

        debug_dir = analysis_dir / "debugger"
        logs = []
        if debug_dir.exists():
            for log_path in sorted(debug_dir.glob("*.log")):
                if log_path.is_file():
                    logs.append({"path": str(log_path), "size": log_path.stat().st_size})
        analysis_log = analysis_dir / "analysis.log"
        if analysis_log.exists():
            logs.append({"path": str(analysis_log), "size": analysis_log.stat().st_size})
        return {"found": True, "ready": True, "debug_logs": logs}

    @staticmethod
    def _strip_strings(results: dict[str, Any]) -> dict[str, Any]:
        stripped = copy.deepcopy(results)
        if "target" in stripped:
            stripped["target"].pop("strings", None)
        for payload in stripped.get("payloads", []):
            for data in payload.values():
                data.pop("strings", None)
        return stripped

    def _compute_results(self, job_id: str, include_strings: bool) -> Any:
        """Build the report once per job and reuse it.

        GetResults re-runs the full YARA scan and string extraction over the target and
        every payload, so asking for JSON and HTML used to pay that cost twice. The
        analysis directory no longer changes once a job completes, so the report cannot go
        stale and is safe to cache.
        """
        with self._lock:
            job = self._jobs.get(job_id)
            full = job.get("_results_full")
            lean = job.get("_results_nostrings")
            target_file = job.get("target_file")
            analysis_dir = job.get("analysis_dir")

        if full is not None:
            return full if include_strings else self._strip_strings(full)
        if not include_strings and lean is not None:
            return lean

        results = GetResults(
            Path(target_file), analysis_dir, False, includeStrings=include_strings
        )
        with self._lock:
            job = self._jobs.get(job_id)
            if job is not None:
                job["_results_full" if include_strings else "_results_nostrings"] = results
        return results

    def get_results(
        self, job_id: str, include_strings: bool = True, write_file: bool = False
    ) -> dict[str, Any]:
        valid, job_id, error = self._validate_job_id(job_id)
        if not valid:
            return {"found": False, "error": error}
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return {"found": False, "error": f"Job not found: {job_id}"}
            state = job.get("state")
            target_file = job.get("target_file")

        if state != "completed":
            return {"found": True, "ready": False, "state": state}
        if not target_file:
            return {"found": True, "ready": False, "state": state, "error": "No target_file recorded for job"}

        results = self._compute_results(job_id, include_strings)
        payload = {"found": True, "ready": True, "state": state, "results": results}

        if write_file:
            # Same writer the GUI's JSON button uses, so the artifact lands in the same
            # place (~/Desktop/report.json) rather than somewhere headless-specific, plus a
            # copy in the analysis directory so a results bundle carries its own report.
            written, err = WriteJsonFile(results, str(self.analysis_dir))
            payload["written"] = bool(written)
            payload["report_path"] = str(Path(os.path.expanduser("~/Desktop")) / "report.json")
            if not written:
                payload["write_error"] = str(err)
        return payload

    def render_html_report(self, job_id: str) -> dict[str, Any]:
        valid, job_id, error = self._validate_job_id(job_id)
        if not valid:
            return {"found": False, "error": error}
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return {"found": False, "error": f"Job not found: {job_id}"}
            state = job.get("state")
            target_file = job.get("target_file")
            analysis_dir = job.get("analysis_dir")

        if state != "completed":
            return {"found": True, "ready": False, "state": state}
        if not target_file:
            return {"found": True, "ready": False, "state": state, "error": "No target_file recorded for job"}

        # Shares the cache with get_results, so requesting both no longer runs YARA and
        # string extraction over every payload twice.
        results = self._compute_results(job_id, include_strings=True)
        report = ReportHTML()
        completed, msg = report.run(analysis_dir, str(CAPESOLO_ROOT), results)
        return {"found": True, "ready": True, "state": state, "completed": completed, "message": str(msg) if msg else ""}

    def _query_results(self, job_id: Any) -> tuple[Any, dict[str, Any] | None]:
        """(results, None) for a completed job, else (None, the error to return).

        Whichever cached report exists is used as is: the string-free copy _compute_results
        derives from the full one is a deep copy per call, too much for a query tool.
        """
        valid, job_id, error = self._validate_job_id(job_id)
        if not valid:
            return None, {"found": False, "error": error}
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return None, {"found": False, "error": f"Job not found: {job_id}"}
            state = job.get("state")
            cached = job.get("_results_full") or job.get("_results_nostrings")
            target_file = job.get("target_file")
        if state != "completed":
            return None, {"found": True, "ready": False, "state": state}
        if cached is not None:
            return cached, None
        if not target_file:
            return None, {"found": True, "ready": False, "state": state, "error": "No target_file recorded for job"}
        return self._compute_results(job_id, include_strings=False), None

    def query_calls(
        self, job_id: str, api: str = "", tid: str = "", process: str = "", argument: str = "",
        category: str = "all", regex: bool = False, offset: int = 0, limit: int = 100,
    ) -> dict[str, Any]:
        results, error = self._query_results(job_id)
        if error:
            return error
        if not isinstance(offset, int) or offset < 0:
            return {"found": True, "ready": True, "error": "offset must be a non-negative integer."}
        if not isinstance(limit, int) or not 1 <= limit <= 1000:
            return {"found": True, "ready": True, "error": "limit must be an integer from 1 to 1000."}
        try:
            page = result_queries.QueryCalls(
                results, api=api, tid=tid, process=process, argument=argument,
                category=category, regex=regex, offset=offset, limit=limit,
            )
        except re.error as e:
            return {"found": True, "ready": True, "error": f"Invalid regular expression: {e}"}
        return {"found": True, "ready": True, **page}

    def process_view(self, job_id: str, pid: Any) -> dict[str, Any]:
        results, error = self._query_results(job_id)
        if error:
            return error
        view = result_queries.ProcessView(results, pid)
        if view is None:
            pids = [p.get("process_id") for p in result_queries.Processes(results)]
            return {"found": True, "ready": True, "error": f"No process {pid} in this analysis.", "pids": pids}
        return {"found": True, "ready": True, "process": view}

    def signature_evidence(self, job_id: str, name: str = "") -> dict[str, Any]:
        results, error = self._query_results(job_id)
        if error:
            return error
        signatures = result_queries.SignatureEvidence(results, name)
        if name and not signatures:
            matched = [sig.get("name") for sig in results.get("signatures") or []]
            return {"found": True, "ready": True, "error": f"Signature {name} did not match.", "matched": matched}
        return {"found": True, "ready": True, "signatures": signatures}

    def diff_results(self, job_id: str, other: str) -> dict[str, Any]:
        results, error = self._query_results(job_id)
        if error:
            return error
        if not isinstance(other, str) or not other.strip():
            return {"found": True, "ready": True, "error": "other must be a job_id, a report.json path or a bundle .zip path."}
        other = other.strip()
        with self._lock:
            isJob = other in self._jobs
        if isJob:
            otherResults, otherError = self._query_results(other)
            if otherError:
                return {"found": True, "ready": True, "error": f"other job: {otherError.get('error') or otherError.get('state')}"}
        else:
            try:
                otherResults = result_queries.LoadReport(other)
            except (OSError, ValueError, zipfile.BadZipFile) as e:
                return {"found": True, "ready": True, "error": f"Could not read {other}: {e}"}
        return {"found": True, "ready": True, "a": job_id, "b": other, "diff": result_queries.DiffResults(results, otherResults)}

    def _resolve_upload_path(self, filename: Any, destination: Any) -> tuple[Path | None, dict[str, Any] | None]:
        if not isinstance(destination, str) or destination.strip().lower() not in UPLOAD_DESTINATIONS:
            return None, {"ok": False, "error": f"destination must be one of {', '.join(UPLOAD_DESTINATIONS)}."}

        destination = destination.strip().lower()
        target_dir = UPLOAD_DESTINATIONS[destination]

        if not isinstance(filename, str) or not filename.strip():
            return None, {"ok": False, "error": "filename must be a non-empty string."}

        name = sanitize_filename(Path(filename.strip()).name).strip()
        if not name or name in (".", ".."):
            return None, {"ok": False, "error": f"filename is not usable after sanitizing: {filename}"}

        allowed = DESTINATION_EXTENSIONS.get(destination)
        if allowed and not name.lower().endswith(allowed):
            return None, {
                "ok": False,
                "error": f"{destination} uploads must be one of {', '.join(allowed)}; got '{name}'.",
            }

        target_dir.mkdir(parents=True, exist_ok=True)
        path = (target_dir / name).resolve()
        if not path.is_relative_to(target_dir.resolve()):
            return None, {"ok": False, "error": f"filename escapes the {destination} directory: {filename}"}

        return path, None

    def upload_file(
        self,
        filename: str,
        data_base64: str,
        destination: str = "desktop",
        append: bool = False,
        sha256: str = "",
    ) -> dict[str, Any]:
        if not isinstance(append, bool):
            return {"ok": False, "error": "append must be true or false."}
        if not isinstance(data_base64, str):
            return {"ok": False, "error": "data_base64 must be a base64 string."}
        if sha256 is None:
            sha256 = ""
        if not isinstance(sha256, str):
            return {"ok": False, "error": "sha256 must be a hex string."}

        path, error = self._resolve_upload_path(filename, destination)
        if error:
            return error

        try:
            chunk = base64.b64decode(data_base64, validate=True)
        except ValueError:
            return {"ok": False, "error": "data_base64 is not valid base64."}

        existing = path.stat().st_size if append and path.exists() else 0
        if existing + len(chunk) > MAX_UPLOAD_BYTES:
            return {
                "ok": False,
                "error": f"upload would exceed {MAX_UPLOAD_BYTES} bytes (have {existing}, adding {len(chunk)}).",
            }

        try:
            with path.open("ab" if append else "wb") as out:
                out.write(chunk)
        except OSError as e:
            return {"ok": False, "error": f"Failed writing {path}: {e}"}

        digest = hash_file(hashlib.sha256, str(path))
        size = path.stat().st_size

        if sha256.strip() and sha256.strip().lower() != digest.lower():
            path.unlink(missing_ok=True)
            return {
                "ok": False,
                "error": f"sha256 mismatch: expected {sha256.strip().lower()}, got {digest.lower()}. Upload discarded.",
            }

        log.info("Uploaded %s bytes to %s (append=%s)", len(chunk), path, append)
        return {"ok": True, "path": str(path), "size": size, "sha256": digest, "destination": destination}

    def list_uploads(self) -> dict[str, Any]:
        listings: dict[str, Any] = {}
        for name, directory in UPLOAD_DESTINATIONS.items():
            entries = []
            if directory.exists():
                for item in sorted(directory.iterdir()):
                    if not item.is_file():
                        continue
                    entries.append(
                        {
                            "name": item.name,
                            "path": str(item),
                            "size": item.stat().st_size,
                            "sha256": hash_file(hashlib.sha256, str(item)),
                        }
                    )
            listings[name] = {"directory": str(directory), "exists": directory.exists(), "files": entries}
        return {"ok": True, **listings}

    @staticmethod
    def _resolve_desktop_path(path: Any) -> tuple[Path | None, dict[str, Any] | None]:
        """Resolve path (relative to the Desktop, or absolute) to something on the Desktop."""
        if not isinstance(path, str):
            return None, {"ok": False, "error": "path must be a string."}
        desktop = DESKTOP_DIR.resolve()
        resolved = (desktop / path.strip()).resolve()
        if not resolved.is_relative_to(desktop):
            return None, {"ok": False, "error": f"path is outside the Desktop: {path}"}
        if not resolved.exists():
            return None, {"ok": False, "error": f"path does not exist: {resolved}"}
        return resolved, None

    def _resolve_target(self, path: str, archive_member_path: str, zip_password: str) -> tuple[Path | None, dict[str, Any] | None]:
        """The Desktop file at path, or the archive member extracted from it into the staging folder."""
        target, error = self._resolve_desktop_path(path)
        if error:
            return None, error
        if not target.is_file():
            return None, {"ok": False, "error": f"not a file: {target}"}
        if not archive_member_path.strip():
            return target, None
        try:
            return _extract_single_file_from_password_zip(
                zip_path=target,
                zip_password=zip_password,
                extract_root=self.analysis_dir / MCP_STAGING_DIR,
                archive_member_path=archive_member_path,
            ), None
        except ValueError as e:
            return None, {"ok": False, "error": str(e)}

    def list_files(self, path: str = "") -> dict[str, Any]:
        target, error = self._resolve_desktop_path(path)
        if error:
            return error
        if target.is_dir():
            entries = []
            for item in sorted(target.iterdir()):
                if item.is_dir():
                    entries.append({"name": item.name, "type": "dir", "path": str(item)})
                elif item.is_file():
                    entries.append(
                        {
                            "name": item.name,
                            "type": "file",
                            "path": str(item),
                            "size": item.stat().st_size,
                            "sha256": hash_file(hashlib.sha256, str(item)),
                        }
                    )
            return {"ok": True, "path": str(target), "entries": entries}
        try:
            with zipfile.ZipFile(target) as archive:
                members = [
                    {"name": info.filename, "size": info.file_size, "encrypted": bool(info.flag_bits & 1)}
                    for info in archive.infolist()
                    if not info.is_dir()
                ]
        except zipfile.BadZipFile:
            return {"ok": False, "error": f"{target} is a file and not a ZIP; read it with capesolo_read_file."}
        return {"ok": True, "path": str(target), "zip_members": members}

    def read_file(
        self,
        path: str,
        offset: int = 0,
        size: int = DEFAULT_READ_BYTES,
        archive_member_path: str = "",
        zip_password: str = "infected",
    ) -> dict[str, Any]:
        if not isinstance(offset, int) or offset < 0:
            return {"ok": False, "error": "offset must be a non-negative integer."}
        if not isinstance(size, int) or not 0 < size <= MAX_READ_BYTES:
            return {"ok": False, "error": f"size must be between 1 and {MAX_READ_BYTES}."}
        target, error = self._resolve_target(path, archive_member_path, zip_password)
        if error:
            return error
        total = target.stat().st_size
        with target.open("rb") as f:
            f.seek(offset)
            data = f.read(size)
        return {
            "ok": True,
            "path": str(target),
            "file_size": total,
            "sha256": hash_file(hashlib.sha256, str(target)),
            "offset": offset,
            "size": len(data),
            "eof": offset + len(data) >= total,
            "data_base64": base64.b64encode(data).decode(),
        }

    def static_scan(self, path: str, archive_member_path: str = "", zip_password: str = "infected") -> dict[str, Any]:
        target, error = self._resolve_target(path, archive_member_path, zip_password)
        if error:
            return error
        hits = YaraProcessor(yara_root=str(CAPESOLO_ROOT / "yara")).get_yara(str(target))
        families = list(dict.fromkeys(name for name in map(get_cape_name_from_yara_hit, hits) if name))
        parsers = {}
        for family in families:
            candidates = {}
            for source in ("core", "community"):
                try:
                    spec = importlib.util.find_spec(f"cape_parsers.CAPE.{source}.{family}")
                except ImportError:
                    spec = None
                candidates[source] = spec.origin if spec else None
            custom = CUSTOM_DIR / f"{family}.py"
            candidates["custom"] = str(custom) if custom.exists() else None
            # Extract's order: Desktop\custom, then cape_parsers core, then community.
            candidates["used"] = candidates["custom"] or candidates["core"] or candidates["community"]
            parsers[family] = candidates
        # Parser dump_files are written under the analysis directory it is given; a throwaway one
        # keeps them out of the Desktop.
        with tempfile.TemporaryDirectory() as dumpDir:
            configs = Extract([{str(target): family} for family in families], dumpDir)
        return {
            "ok": True,
            "path": str(target),
            "sha256": hash_file(hashlib.sha256, str(target)),
            "yara": [{"name": hit["name"], "meta": hit["meta"], "addresses": hit["addresses"]} for hit in hits],
            "parsers": parsers,
            "configs": configs,
        }

    def run_python(self, script: str, args: list[str] | None = None, timeout_seconds: int = 120) -> dict[str, Any]:
        if args is None:
            args = []
        if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
            return {"ok": False, "error": "args must be a list of strings."}
        if not isinstance(timeout_seconds, int) or not 0 < timeout_seconds <= MAX_SCRIPT_TIMEOUT_SECONDS:
            return {"ok": False, "error": f"timeout_seconds must be between 1 and {MAX_SCRIPT_TIMEOUT_SECONDS}."}
        if not isinstance(script, str):
            return {"ok": False, "error": "script must be a file name in Desktop/scripts."}
        path = SCRIPTS_DIR / Path(script.strip()).name
        if not path.is_file():
            return {"ok": False, "error": f"No script {path}; upload it with destination \"scripts\" first."}
        try:
            proc = subprocess.run(
                [sys.executable, str(path), *args],
                cwd=SCRIPTS_DIR,
                capture_output=True,
                timeout=timeout_seconds,
            )
        except subprocess.TimeoutExpired as e:
            return {
                "ok": False,
                "error": f"Script timed out after {timeout_seconds}s.",
                "stdout": (e.stdout or b"")[-MAX_SCRIPT_OUTPUT:].decode(errors="replace"),
                "stderr": (e.stderr or b"")[-MAX_SCRIPT_OUTPUT:].decode(errors="replace"),
            }
        return {
            "ok": True,
            "returncode": proc.returncode,
            "stdout": proc.stdout[-MAX_SCRIPT_OUTPUT:].decode(errors="replace"),
            "stderr": proc.stderr[-MAX_SCRIPT_OUTPUT:].decode(errors="replace"),
            "truncated": max(len(proc.stdout), len(proc.stderr)) > MAX_SCRIPT_OUTPUT,
        }

    @property
    def _dbg(self):
        return _import_debug_session()

    @staticmethod
    def _format_cip(session: Any) -> str | None:
        return f"{session.cip:#x}" if session.cip is not None else None

    def _require_debugger(self, require_break: bool = True) -> tuple[Any, dict[str, Any] | None]:
        session = self._debugger
        if not session:
            return None, {"ok": False, "error": "No interactive debug session is active."}
        if require_break and not session.connected:
            return None, {"ok": False, "error": "Debugger has not reported a break yet. Call capesolo_dbg_wait_break first."}
        return session, None

    def _validate_timeout(self, timeout_seconds: Any, default: float) -> tuple[float | None, dict[str, Any] | None]:
        if timeout_seconds is None:
            return default, None
        if isinstance(timeout_seconds, bool):
            return None, {"ok": False, "error": "timeout_seconds must be a number."}
        try:
            value = float(timeout_seconds)
        except (TypeError, ValueError):
            return None, {"ok": False, "error": "timeout_seconds must be a number."}
        if value < 1 or value > self._dbg.MAX_TIMEOUT:
            return None, {"ok": False, "error": f"timeout_seconds must be between 1 and {self._dbg.MAX_TIMEOUT}."}
        return value, None

    def _validate_count(self, value: Any, maximum: int, name: str) -> tuple[int | None, dict[str, Any] | None]:
        if isinstance(value, bool):
            return None, {"ok": False, "error": f"{name} must be an integer."}
        try:
            value = int(value)
        except (TypeError, ValueError):
            return None, {"ok": False, "error": f"{name} must be an integer."}
        if value < 1 or value > maximum:
            return None, {"ok": False, "error": f"{name} must be between 1 and {maximum}."}
        return value, None

    def _command(self, session: Any, command: str, data: str = "") -> tuple[str | None, dict[str, Any] | None]:
        payload = session.SendCommand(command, data, self._dbg.DEFAULT_COMMAND_TIMEOUT)
        if payload is None:
            return None, {"ok": False, "error": f"Debugger command {command} timed out."}
        if self._dbg.IsFailure(payload):
            return None, {"ok": False, "error": payload}
        return payload, None

    def _simple_command(self, command: str, data: str = "", key: str = "", parser: Any = None) -> dict[str, Any]:
        session, error = self._require_debugger()
        if error:
            return error

        payload, error = self._command(session, command, data)
        if error:
            return error

        result = {"ok": True, "payload": payload}
        if key and parser:
            result[key] = parser(payload)
        return result

    def debugger_status(self) -> dict[str, Any]:
        session = self._debugger
        if not session:
            return {"ok": True, "active": False}
        with self._lock:
            job_id = self._active_job_id
        return {
            "ok": True,
            "active": True,
            "connected": session.connected,
            "cip": self._format_cip(session),
            "bits": session.bits,
            "job_id": job_id,
        }

    def debugger_wait_break(self, timeout_seconds: Any = None) -> dict[str, Any]:
        session, error = self._require_debugger(require_break=False)
        if error:
            return error

        timeout, error = self._validate_timeout(timeout_seconds, self._dbg.DEFAULT_BREAK_TIMEOUT)
        if error:
            return error

        payload = session.WaitForBreak(timeout)
        if payload is None:
            return {"ok": True, "state": "running", "message": "No break reported within the timeout."}
        return {
            "ok": True,
            "state": "halted",
            "cip": self._format_cip(session),
            "tid": self._dbg.ParseBreakTid(payload),
            "payload": payload,
        }

    def debugger_registers(self) -> dict[str, Any]:
        session, error = self._require_debugger()
        if error:
            return error
        return self._collect_registers(session)

    def _collect_registers(self, session: Any) -> dict[str, Any]:
        payload, error = self._command(session, CMD_REG_UPDATE)
        if error:
            return error

        if not session.bits:
            session.bits = 64 if "RAX" in payload else 32

        session.UpdateCip(payload)
        return {
            "ok": True,
            "bits": session.bits,
            "cip": self._format_cip(session),
            "registers": self._dbg.ParseRegisters(payload),
            "raw": payload,
        }

    def debugger_read_memory(self, address: Any, size: Any = 256) -> dict[str, Any]:
        session, error = self._require_debugger()
        if error:
            return error

        addr = self._dbg.ParseAddress(address)
        if addr is None:
            return {"ok": False, "error": f"Invalid address: {address}"}

        size, error = self._validate_count(size, self._dbg.MAX_MEM_READ, "size")
        if error:
            return error

        # capemon serves at most MAX_MEM_REQUEST bytes per request (it rejected everything larger,
        # so reads above 2 KB used to fail), so a larger read goes out as consecutive requests.
        # Each carries a request tag capemon echoes back; see ParseMemDump. This path is
        # synchronous so a constant tag is enough, but it must be present or the monitor parses
        # the address as the tag and the size as the address.
        chunks, cursor, end = [], addr, addr + size
        while cursor < end:
            want = min(end - cursor, self._dbg.MAX_MEM_REQUEST)
            payload, error = self._command(session, CMD_MEM_DUMP, f"{MCP_DUMP_TAG}|{cursor:#x}|{want:#x}")
            if error:
                return {**error, "bytes_read": cursor - addr}

            dumpAddr, data = self._dbg.ParseMemDump(payload)
            if dumpAddr is None:
                return {"ok": False, "error": f"Unexpected memory dump payload: {payload[:64]}", "bytes_read": cursor - addr}
            if self._dbg.IsFailure(data):
                return {"ok": False, "error": data, "bytes_read": cursor - addr}
            if not data:
                break
            chunks.append(data)
            cursor += len(data) // 2

        data = "".join(chunks)
        return {"ok": True, "address": f"{addr:#x}", "size": len(data) // 2, "hex": data}

    def debugger_disassemble(self, address: Any = None, count: Any = 32) -> dict[str, Any]:
        session, error = self._require_debugger()
        if error:
            return error

        count, error = self._validate_count(count, self._dbg.MAX_INSTRUCTIONS, "count")
        if error:
            return error

        if address is None or address == "":
            if session.cip is None:
                return {"ok": False, "error": "No current instruction pointer is known; provide an address."}
            addr = session.cip
        else:
            addr = self._dbg.ParseAddress(address)
            if addr is None:
                return {"ok": False, "error": f"Invalid address: {address}"}

        if not session.bits:
            registers = self._collect_registers(session)
            if not registers.get("ok"):
                return registers

        size = min(count * self._dbg.MAX_INSTRUCTION_LEN, self._dbg.MAX_MEM_READ)
        memory = self.debugger_read_memory(f"{addr:#x}", size)
        if not memory.get("ok"):
            return memory

        try:
            raw = bytes.fromhex(memory["hex"])
        except ValueError:
            return {"ok": False, "error": "Memory dump was not valid hex."}

        return {
            "ok": True,
            "address": f"{addr:#x}",
            "bits": session.bits,
            "instructions": self._dbg.Disassemble(addr, raw, session.bits, count),
        }

    def debugger_execute(self, command: str, data: str = "", timeout_seconds: Any = None) -> dict[str, Any]:
        session, error = self._require_debugger()
        if error:
            return error

        timeout, error = self._validate_timeout(timeout_seconds, self._dbg.DEFAULT_BREAK_TIMEOUT)
        if error:
            return error

        payload = session.SendCommand(command, data, timeout)
        if payload is None or payload.startswith("TIMEOUT"):
            return {"ok": True, "state": "running", "message": "Target did not break within the timeout."}
        if self._dbg.IsFailure(payload):
            return {"ok": False, "error": payload}

        session.UpdateCip(payload)
        result = {
            "ok": True,
            "state": "halted",
            "cip": self._format_cip(session),
            "tid": self._dbg.ParseBreakTid(payload),
            "payload": payload,
        }

        registers = self._collect_registers(session)
        if registers.get("ok"):
            result["bits"] = registers["bits"]
            result["cip"] = registers["cip"]
            result["registers"] = registers["registers"]

        disassembly = self.debugger_disassemble(count=DBG_DISASM_WINDOW)
        if disassembly.get("ok"):
            result["instructions"] = disassembly["instructions"]

        return result

    def debugger_step(self, mode: str = "into", timeout_seconds: Any = None) -> dict[str, Any]:
        if not isinstance(mode, str) or mode.strip().lower() not in DBG_STEP_COMMANDS:
            return {"ok": False, "error": f"mode must be one of {', '.join(DBG_STEP_COMMANDS)}."}
        return self.debugger_execute(DBG_STEP_COMMANDS[mode.strip().lower()], timeout_seconds=timeout_seconds)

    def debugger_continue(self, timeout_seconds: Any = None) -> dict[str, Any]:
        return self.debugger_execute(CMD_CONTINUE, timeout_seconds=timeout_seconds)

    def debugger_run_until(self, address: Any, timeout_seconds: Any = None) -> dict[str, Any]:
        addr = self._dbg.ParseAddress(address)
        if addr is None:
            return {"ok": False, "error": f"Invalid address: {address}"}
        return self.debugger_execute(CMD_RUN_UNTIL, f"{addr:#X}", timeout_seconds=timeout_seconds)

    def _read_pointers(self, session: Any, addresses: list[int]) -> dict[int, int]:
        """Pointer-sized reads in batches of 256 (RD); unreadable addresses are absent."""
        values = {}
        for start in range(0, len(addresses), 256):
            batch = ",".join(f"{a:#x}" for a in addresses[start:start + 256])
            payload, error = self._command(session, CMD_READ_POINTERS, f"{MCP_DUMP_TAG}|{batch}")
            if error:
                continue
            for entry in payload.split("|")[1:]:
                try:
                    slot, value = (int(part, 16) for part in entry.split(",", 1))
                except ValueError:
                    continue
                values[slot] = value
        return values

    def debugger_cfg(self, address: Any = "", max_blocks: Any = 100, include_instructions: bool = True) -> dict[str, Any]:
        """The control-flow graph of the function at address (default: CIP)."""
        session, error = self._require_debugger()
        if error:
            return error

        maxBlocks, error = self._validate_count(max_blocks, MAX_BLOCKS, "max_blocks")
        if error:
            return error
        if address in (None, ""):
            if session.cip is None:
                return {"ok": False, "error": "No current instruction pointer is known; provide an address."}
            entry = session.cip
        else:
            entry = self._dbg.ParseAddress(address)
            if entry is None:
                return {"ok": False, "error": f"Invalid address: {address}"}
        if not session.bits:
            registers = self._collect_registers(session)
            if not registers.get("ok"):
                return registers

        pages: dict[int, bytes | None] = {}

        def ReadBytes(addr, count):
            out = b""
            while len(out) < count:
                cursor = addr + len(out)
                base = cursor - cursor % self._dbg.PAGE_SIZE
                if base not in pages:
                    pages[base] = self._load_page(session, base)
                data = pages[base]
                offset = cursor - base
                if not data or offset >= len(data):
                    break
                out += data[offset:offset + count - len(out)]
            return out

        graph = BuildCfg(entry, ReadBytes, session.bits, maxBlocks)
        # LayoutCfg is what tells a loop's closing edge from forward flow; sizes do not matter.
        loops = {(src, dst) for src, dst, _kind, back in LayoutCfg(graph, lambda addr: (1, 1)).edges if back}

        modules = []
        for mod in self.debugger_list_modules().get("modules") or []:
            try:
                modules.append((int(mod["base"], 16), int(mod["size"], 16), mod["name"]))
            except (KeyError, ValueError):
                continue

        def Where(addr):
            for base, size, name in modules:
                if base <= addr < base + size:
                    return f"{name}+{addr - base:#x}"
            return ""

        # Indirect calls through a fixed slot (the import table) are resolved the way the
        # disassembly view resolves them: one batched read of every slot.
        slots = {}
        for block in graph.blocks.values():
            for ins in block.instructions:
                operand = CallOperand(ins.text)
                if operand and operand.startswith("["):
                    slot = StaticSlotAddress(operand, ins.address + ins.size)
                    if slot is not None:
                        slots[ins.address] = slot
        values = self._read_pointers(session, sorted(set(slots.values())))

        blocks = []
        for start, block in graph.blocks.items():
            last = block.instructions[-1]
            calls = []
            for ins in block.instructions:
                operand = CallOperand(ins.text)
                if operand is None:
                    continue
                call = {"site": f"{ins.address:#x}"}
                if operand.startswith("0x"):
                    target = int(operand, 16)
                else:
                    slot = slots.get(ins.address)
                    target = values.get(slot) if slot is not None else None
                    call["operand"] = operand
                    if slot is not None:
                        call["slot"] = f"{slot:#x}"
                if target is not None:
                    call.update(target=f"{target:#x}", where=Where(target))
                calls.append(call)
            entry_ = {
                "start": f"{start:#x}",
                "end": f"{last.address + last.size:#x}",
                "instruction_count": len(block.instructions),
                "successors": [
                    {"address": f"{target:#x}", "kind": kind, "loop": (start, target) in loops}
                    | ({"where": Where(target)} if target not in graph.blocks else {})
                    for target, kind in block.edges
                ],
                "ends": block.end,
                "calls": calls,
            }
            if include_instructions:
                entry_["instructions"] = [
                    {"address": f"{ins.address:#x}", "bytes": ins.bytes, "text": ins.text} for ins in block.instructions
                ]
            blocks.append(entry_)

        unreadable = sorted(graph.missing)
        return {
            "ok": True,
            "entry": f"{entry:#x}",
            "where": Where(entry),
            "bits": session.bits,
            "block_count": len(blocks),
            "edge_count": sum(len(b["successors"]) for b in blocks),
            "loops": [{"from": f"{s:#x}", "to": f"{d:#x}"} for s, d in sorted(loops)],
            "truncated": graph.truncated,
            "unreadable": [f"{a:#x}" for a in unreadable[:50]],
            "blocks": blocks,
        }

    def debugger_xrefs(self, address: Any, scope: Any = "") -> dict[str, Any]:
        """References to address within the module containing scope (address's own by default)."""
        session, error = self._require_debugger()
        if error:
            return error

        target = self._dbg.ParseAddress(address)
        if target is None:
            return {"ok": False, "error": f"Invalid address: {address}"}
        data = f"{MCP_DUMP_TAG}|{target:#x}"
        if scope not in (None, ""):
            scopeAddr = self._dbg.ParseAddress(scope)
            if scopeAddr is None:
                return {"ok": False, "error": f"Invalid scope address: {scope}"}
            data += f"|{scopeAddr:#x}"

        payload = session.SendCommand(CMD_XREFS, data, self._dbg.DEFAULT_BREAK_TIMEOUT)
        if payload is None:
            return {"ok": False, "error": f"Debugger command {CMD_XREFS} timed out."}
        reply = self._dbg.ParseXrefs(payload)
        if not reply["ok"]:
            return {"ok": False, "error": reply["error"]}

        modules = self.debugger_list_modules().get("modules") or []
        return {
            "ok": True,
            "target": f"{target:#x}",
            "count": reply["count"],
            "truncated": reply["truncated"],
            "refs": [
                {"address": f"{ref['address']:#x}", "kind": ref["kind"], "module": self._dbg.ModuleOf(modules, ref["address"])}
                for ref in reply["refs"]
            ],
        }

    def _load_page(self, session: Any, pageBase: int) -> bytes | None:
        """One page of the target's memory, or None where it cannot be read."""
        payload, error = self._command(session, CMD_PAGE_LOAD, f"{MCP_DUMP_TAG}|{pageBase:#x}")
        if error:
            return None
        _base, data = self._dbg.ParsePageLoad(payload)
        return data

    def debugger_dump_region(self, address: Any, size: Any, type_string: str = "") -> dict[str, Any]:
        """Save a region of the halted target's memory as a CAPE payload of this analysis."""
        session, error = self._require_debugger()
        if error:
            return error

        addr = self._dbg.ParseAddress(address)
        if addr is None:
            return {"ok": False, "error": f"Invalid address: {address}"}
        size, error = self._validate_count(size, self._dbg.MAX_DUMP_SIZE, "size")
        if error:
            return error

        with self._lock:
            job = self._jobs.get(self._active_job_id) if self._active_job_id else None
            analysis_dir = Path(job["analysis_dir"]) if job and job.get("analysis_dir") else self.analysis_dir

        # One DR command: the monitor copies the range in-process while the thread is halted and
        # hands it over as a normal CAPE payload (FILE_CAPE), so it arrives with the right pid
        # and lands in files.json like any monitor dump. Unreadable pages come back zero-filled.
        typeString = (type_string or "").strip()
        data = f"{MCP_DUMP_TAG}|{addr:#x}|{size:#x}" + (f"|{typeString}" if typeString else "")
        payload = session.SendCommand(CMD_DUMP_REGION, data, self._dbg.DEFAULT_COMMAND_TIMEOUT)
        if payload is None:
            return {"ok": False, "error": f"Debugger command {CMD_DUMP_REGION} timed out."}
        reply = self._dbg.ParseDumpRegion(payload)
        if not reply["ok"]:
            return {"ok": False, "error": reply["error"]}

        # The monitor writes the payload in the guest results folder and the analyzer uploads
        # it as CAPE/<sha256>. Both run on this machine, so hash the file and wait for the copy.
        result = {
            "ok": True,
            "address": f"{addr:#x}",
            "size": size,
            "bytes_written": reply["written"],
            "bytes_unreadable": reply["unreadable"],
            "guest_path": reply["path"],
        }
        try:
            sha256 = hashlib.sha256(Path(reply["path"]).read_bytes()).hexdigest()
        except OSError as e:
            result["upload"] = f"Could not read {reply['path']} to confirm the upload: {e}"
            return result

        dest = analysis_dir / "CAPE" / sha256
        deadline = time.monotonic() + DBG_DUMP_UPLOAD_WAIT
        while not dest.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        result.update({"sha256": sha256, "path": str(dest), "uploaded": dest.exists()})
        # A report already built for this job predates the payload; build it again next time.
        with self._lock:
            if job is not None:
                job.pop("_results_full", None)
                job.pop("_results_nostrings", None)
        return result

    def debugger_trace(
        self, max_steps: Any = 1000, stop_at: Any = "", step_over_calls: bool = False,
        stop_on_module_change: bool = False, last: Any = 32, timeout_seconds: Any = None,
    ) -> dict[str, Any]:
        """Single-step from the current instruction, recording the path, then summarise it."""
        session, error = self._require_debugger()
        if error:
            return error

        maxSteps, error = self._validate_count(max_steps, self._dbg.MAX_TRACE_STEPS, "max_steps")
        if error:
            return error
        last, error = self._validate_count(last, self._dbg.MAX_INSTRUCTIONS, "last")
        if error:
            return error
        stopAddr = None
        if stop_at not in (None, ""):
            stopAddr = self._dbg.ParseAddress(stop_at)
            if stopAddr is None:
                return {"ok": False, "error": f"Invalid stop_at address: {stop_at}"}
        timeout, error = self._validate_timeout(timeout_seconds, self._dbg.DEFAULT_BREAK_TIMEOUT)
        if error:
            return error

        if not session.bits or session.cip is None:
            registers = self._collect_registers(session)
            if not registers.get("ok"):
                return registers
        modules = self.debugger_list_modules().get("modules") or []
        start = session.cip

        # One TS command: the monitor single-steps the halted thread in-process and replies, in
        # place of the next break, with the executed CIPs once it stops - then the session
        # carries on halted, as after a step. Flag 1 steps over CALLs; flag 2 stops on leaving
        # the allocation the trace started in (an image or shellcode alike).
        flags = (1 if step_over_calls else 0) | (2 if stop_on_module_change else 0)
        began = time.monotonic()
        payload = session.SendCommand(CMD_TRACE, f"{MCP_DUMP_TAG}|{maxSteps}|{stopAddr or 0:#x}|{flags}", timeout)
        if payload is None or payload.startswith("TIMEOUT"):
            return {"ok": True, "state": "running", "stop_reason": "running",
                    "message": "The trace did not report back within the timeout (a stepped-over call may not have returned)."}
        trace = self._dbg.ParseTrace(payload)
        if not trace["ok"]:
            return {"ok": False, "error": trace["error"]}
        session.cip = trace["halt"]

        # The path is decoded afterwards from the code as it stands at the halt, a page read per
        # page touched; code that rewrote itself during the trace decodes as it is now.
        pages = {}

        def BytesAt(address, count):
            out = b""
            while len(out) < count:
                cursor = address + len(out)
                base = cursor - cursor % self._dbg.PAGE_SIZE
                if base not in pages:
                    pages[base] = self._load_page(session, base)
                data = pages[base]
                offset = cursor - base
                if not data or offset >= len(data):
                    break
                out += data[offset:offset + count - len(out)]
            return out

        decoded = {}
        steps = []
        for cip in trace["cips"]:
            if cip not in decoded:
                ins = self._dbg.Disassemble(cip, BytesAt(cip, self._dbg.MAX_INSTRUCTION_LEN), session.bits, 1)
                decoded[cip] = (ins[0]["text"], len(ins[0]["bytes"]) // 2) if ins else (None, None)
            text, length = decoded[cip]
            over = bool(step_over_calls and text and text.upper().startswith("CALL"))
            steps.append({"address": cip, "length": length, "text": text, "module": self._dbg.ModuleOf(modules, cip), "over": over})

        result = {
            "ok": True,
            "state": "halted",
            "stop_reason": trace["reason"],
            "steps": trace["steps"],
            "steps_recorded": len(steps),
            "truncated": trace["truncated"],
            "elapsed_seconds": round(time.monotonic() - began, 2),
            "start": f"{start:#x}" if start is not None else None,
            "stopped_at": {"cip": f"{trace['halt']:#x}", "module": self._dbg.ModuleOf(modules, trace["halt"]), "tid": trace["tid"]},
            "pages_read": len(pages),
        }
        result.update(self._dbg.SummariseTrace(steps, last))
        return result

    def debugger_set_breakpoint(
        self, address: Any, slot: str = "next", type: str = "x", size: Any = 1, hits: Any = 1
    ) -> dict[str, Any]:
        addr = self._dbg.ParseAddress(address)
        if addr is None:
            return {"ok": False, "error": f"Invalid address: {address}"}
        if not isinstance(slot, str) or slot.strip().lower() not in DBG_BREAKPOINT_SLOTS:
            return {"ok": False, "error": f"slot must be one of {', '.join(DBG_BREAKPOINT_SLOTS)}."}

        bpType = type.strip().lower() if isinstance(type, str) else ""
        if bpType not in DBG_BREAKPOINT_TYPES:
            return {"ok": False, "error": f"type must be one of {', '.join(DBG_BREAKPOINT_TYPES)}."}

        try:
            width = int(size)
        except (TypeError, ValueError):
            width = 0

        if bpType == "x":
            width = 1
        elif slot.strip().lower() == "sw":
            return {"ok": False, "error": "A software breakpoint (slot sw) is execute only; use type x."}
        elif width not in DBG_BREAKPOINT_SIZES:
            return {"ok": False, "error": f"size must be one of {', '.join(str(s) for s in DBG_BREAKPOINT_SIZES)}."}
        elif addr % width:
            # x86 watches the wrong bytes for a misaligned data breakpoint rather than failing.
            return {"ok": False, "error": f"A {width}-byte watch needs a {width}-byte aligned address; {addr:#x} is not."}

        try:
            hits = int(hits)
        except (TypeError, ValueError):
            hits = 0
        if hits < 1:
            return {"ok": False, "error": "hits must be a whole number of 1 or more."}

        data = f"{slot.strip().lower()}|{addr:#X}|{bpType}|{width}" + (f"|{hits}" if hits > 1 else "")
        return self._simple_command(CMD_SET_BREAKPOINT, data)

    def debugger_search_memory(self, pattern: str, kind: str = "hex", start: Any = "", size: Any = 0) -> dict[str, Any]:
        """Search the target's memory for a pattern; all readable memory unless start and size are given."""
        session, error = self._require_debugger()
        if error:
            return error

        kind = (kind or "").strip().lower()
        if kind not in ("hex", "ascii", "utf16"):
            return {"ok": False, "error": "kind must be hex, ascii or utf16."}
        hexPattern = SearchPatternHex((pattern or "").strip(), kind)
        if not hexPattern or len(hexPattern) // 2 > 256:
            return {"ok": False, "error": "pattern must be 1 to 256 bytes; in hex, whole bytes or ?? only."}

        startAddr, length = 0, 0
        if start not in (None, ""):
            startAddr = self._dbg.ParseAddress(start)
            if startAddr is None:
                return {"ok": False, "error": f"Invalid start address: {start}"}
            length, error = self._validate_count(size, 1 << 48, "size")
            if error:
                return error

        payload = session.SendCommand(
            CMD_MEMORY_SEARCH, f"{MCP_DUMP_TAG}|{startAddr:#x}|{length:#x}|{hexPattern}", self._dbg.DEFAULT_BREAK_TIMEOUT
        )
        if payload is None:
            return {"ok": False, "error": f"Debugger command {CMD_MEMORY_SEARCH} timed out."}
        reply = self._dbg.ParseMemorySearch(payload)
        if not reply["ok"]:
            return {"ok": False, "error": reply["error"]}

        modules = self.debugger_list_modules().get("modules") or []
        return {
            "ok": True,
            "pattern": hexPattern,
            "count": reply["count"],
            "truncated": reply["truncated"],
            "matches": [{"address": f"{a:#x}", "module": self._dbg.ModuleOf(modules, a)} for a in reply["addresses"]],
        }

    def debugger_delete_breakpoint(self, index: Any = None, address: Any = None) -> dict[str, Any]:
        if address not in (None, ""):
            addr = self._dbg.ParseAddress(address)
            if addr is None:
                return {"ok": False, "error": f"Invalid address: {address}"}
            return self._simple_command(CMD_DELETE_BREAKPOINT, f"sw|{addr:#X}")

        error = {"ok": False, "error": "index must be a debug register number between 0 and 3, or give the address of a software breakpoint."}
        if isinstance(index, bool):
            return error
        try:
            index = int(index)
        except (TypeError, ValueError):
            return error
        if index < 0 or index > 3:
            return error
        return self._simple_command(CMD_DELETE_BREAKPOINT, str(index))

    def debugger_list_breakpoints(self) -> dict[str, Any]:
        return self._simple_command(CMD_BREAKPOINT_LIST, key="breakpoints", parser=self._dbg.ParseBreakpoints)

    def debugger_call_stack(self) -> dict[str, Any]:
        return self._simple_command(CMD_CALL_STACK, key="frames", parser=self._dbg.ParseCallStack)

    def debugger_get_stack(self) -> dict[str, Any]:
        return self._simple_command(CMD_STACK_UPDATE, key="stack", parser=self._dbg.ParseStack)

    def debugger_list_modules(self) -> dict[str, Any]:
        return self._simple_command(CMD_MODULE_LIST, key="modules", parser=self._dbg.ParseModules)

    def debugger_list_threads(self) -> dict[str, Any]:
        return self._simple_command(CMD_THREADS, key="threads", parser=self._dbg.ParseThreads)

    def debugger_set_register(self, name: Any, value: Any) -> dict[str, Any]:
        if not isinstance(name, str) or not name.strip().isalnum():
            return {"ok": False, "error": "name must be a register name such as RAX or EIP."}

        register = name.strip().upper()
        if isinstance(value, bool):
            return {"ok": False, "error": "value must be an integer or hex string."}
        if isinstance(value, str):
            try:
                value = int(value.strip(), 0)
            except ValueError:
                return {"ok": False, "error": f"Invalid register value: {value}"}
        elif not isinstance(value, int):
            return {"ok": False, "error": "value must be an integer or hex string."}

        session, error = self._require_debugger()
        if error:
            return error

        payload, error = self._command(session, CMD_SET_REGISTER, f"{register}|{value:#X}")
        if error:
            return error

        session.UpdateCip(payload)
        return {"ok": True, "cip": self._format_cip(session), "registers": self._dbg.ParseRegisters(payload), "raw": payload}

    def debugger_set_cip(self, address: Any) -> dict[str, Any]:
        session, error = self._require_debugger()
        if error:
            return error

        addr = self._dbg.ParseAddress(address)
        if addr is None:
            return {"ok": False, "error": f"Invalid address: {address}"}

        if not session.bits:
            registers = self._collect_registers(session)
            if not registers.get("ok"):
                return registers

        return self.debugger_set_register("EIP" if session.bits == 32 else "RIP", addr)

    def debugger_modify_flag(self, action: Any) -> dict[str, Any]:
        if not isinstance(action, str) or action.strip() not in DBG_FLAG_ACTIONS:
            return {"ok": False, "error": f"action must be one of {', '.join(DBG_FLAG_ACTIONS)}."}

        session, error = self._require_debugger()
        if error:
            return error

        payload, error = self._command(session, CMD_MOD_FLAG, action.strip())
        if error:
            return error

        return {"ok": True, "registers": self._dbg.ParseRegisters(payload), "raw": payload}

    def debugger_patch_bytes(self, address: Any, hex_bytes: Any) -> dict[str, Any]:
        addr = self._dbg.ParseAddress(address)
        if addr is None:
            return {"ok": False, "error": f"Invalid address: {address}"}

        if not isinstance(hex_bytes, str):
            return {"ok": False, "error": "hex_bytes must be a hex string."}

        code = hex_bytes.strip().replace(" ", "")
        try:
            patch = bytes.fromhex(code)
        except ValueError:
            return {"ok": False, "error": f"hex_bytes is not valid hex: {hex_bytes}"}
        if not patch:
            return {"ok": False, "error": "hex_bytes must contain at least one byte."}

        return self._simple_command(CMD_PATCH_BYTES, f"{addr:#x}|{code.upper()}")

    def debugger_nop_instruction(self, address: Any) -> dict[str, Any]:
        addr = self._dbg.ParseAddress(address)
        if addr is None:
            return {"ok": False, "error": f"Invalid address: {address}"}
        return self._simple_command(CMD_NOP_INSTRUCTION, f"{addr:016X}")


manager = AnalysisJobManager()
mcp = MCPServer("capesolo") if MCPServer else None

if mcp:
    @mcp.tool()
    def capesolo_analyze_sample(
        sample_path: str,
        package: str = "Auto-detect",
        options: str = "",
        timeout: int = 200,
        enforce_timeout: bool = False,
        run_from_current_directory: bool = True,
        interactive_debug: bool = False,
    ) -> dict[str, Any]:
        """Submit a sample for detonation and return immediately with a job_id.

        Set interactive_debug to halt the sample under the CAPEsolo debugger; that forces
        idbg=1 into the options and a 4 hour timeout, and enables the capesolo_dbg_* tools.
        Pair it with breakpoint options such as "bp0=ep".
        """
        return manager.submit(
            sample_path=sample_path,
            package=package,
            options=options,
            timeout=timeout,
            enforce_timeout=enforce_timeout,
            run_from_current_directory=run_from_current_directory,
            interactive_debug=interactive_debug,
        )


    @mcp.tool()
    def capesolo_analyze_password_zip(
        zip_path: str,
        zip_password: str = "infected",
        package: str = "Auto-detect",
        options: str = "",
        timeout: int = 200,
        enforce_timeout: bool = False,
        run_from_current_directory: bool = True,
        archive_member_path: str = "",
        interactive_debug: bool = False,
    ) -> dict[str, Any]:
        """Extract one file from a password-protected ZIP and submit it for detonation."""
        return manager.submit_password_zip(
            zip_path=zip_path,
            zip_password=zip_password,
            package=package,
            options=options,
            timeout=timeout,
            enforce_timeout=enforce_timeout,
            run_from_current_directory=run_from_current_directory,
            archive_member_path=archive_member_path,
            interactive_debug=interactive_debug,
        )


    @mcp.tool()
    def capesolo_get_job_status(job_id: str) -> dict[str, Any]:
        return manager.status(job_id)


    @mcp.tool()
    def capesolo_cancel_job(job_id: str) -> dict[str, Any]:
        return manager.cancel(job_id)


    @mcp.tool()
    def capesolo_get_results(
        job_id: str, include_strings: bool = True, write_file: bool = False
    ) -> dict[str, Any]:
        """Full analysis report: target, behavior, signatures, payloads, yara, configs.

        Computed once per job and cached, so calling this and capesolo_render_html_report
        does not rescan. include_strings=False skips string extraction rather than
        discarding it afterwards. write_file also saves the report the way the GUI's JSON
        button does.
        """
        return manager.get_results(
            job_id, include_strings=include_strings, write_file=write_file
        )


    @mcp.tool()
    def capesolo_query_calls(
        job_id: str, api: str = "", tid: str = "", process: str = "", argument: str = "",
        category: str = "all", regex: bool = False, offset: int = 0, limit: int = 100,
    ) -> dict[str, Any]:
        """API calls of a finished job that match a filter, across every process, paged.

        Every field given must match. api, process ("<pid> <name>") and argument (any
        argument value) are case-insensitive substrings; tid is exact; with regex=True each is
        a case-insensitive regular expression. category is a behaviour category or "all".
        Returns total, and per call pid, process, tid, api, arguments and cid (its index in
        the process, as signature evidence references it). limit is at most 1000.
        """
        return manager.query_calls(
            job_id, api=api, tid=tid, process=process, argument=argument,
            category=category, regex=regex, offset=offset, limit=limit,
        )


    @mcp.tool()
    def capesolo_process_view(job_id: str, pid: str) -> dict[str, Any]:
        """One process of a finished job: identity and command line, ancestors and children,
        call counts by category and top APIs, the files, registry keys and network endpoints
        its calls touched, and the signatures whose evidence names it."""
        return manager.process_view(job_id, pid)


    @mcp.tool()
    def capesolo_signature_evidence(job_id: str, name: str = "") -> dict[str, Any]:
        """Matched signatures of a finished job with their evidence; calls a signature marked
        are resolved to the calls themselves. name narrows it to one signature."""
        return manager.signature_evidence(job_id, name)


    @mcp.tool()
    def capesolo_diff_results(job_id: str, other: str) -> dict[str, Any]:
        """What differs between a finished job and another run: other is a job_id from this
        session, a report.json path, or a Zip Results bundle path. Compares signatures,
        detections, yara hits, payload hashes, processes, network domains/hosts/HTTP, mutexes,
        commands, written files and registry keys."""
        return manager.diff_results(job_id, other)


    @mcp.tool()
    def capesolo_get_job_log_tail(job_id: str, lines: int = 100) -> dict[str, Any]:
        return manager.get_job_log_tail(job_id=job_id, lines=lines)


    @mcp.tool()
    def capesolo_render_html_report(job_id: str) -> dict[str, Any]:
        return manager.render_html_report(job_id)


    @mcp.tool()
    def capesolo_list_payloads(job_id: str) -> dict[str, Any]:
        return manager.list_payloads(job_id)


    @mcp.tool()
    def capesolo_list_dropped_files(job_id: str) -> dict[str, Any]:
        return manager.list_dropped_files(job_id)


    @mcp.tool()
    def capesolo_list_debug_logs(job_id: str) -> dict[str, Any]:
        return manager.list_debug_logs(job_id)


    @mcp.tool()
    def capesolo_update_yara(
        capesolo: bool = True, capev2: bool = False, community: bool = False, community_signatures: bool = False
    ) -> dict[str, Any]:
        """Download YARA rules and community signatures, as the GUI's Update button does.

        capesolo / capev2 rebuild the packaged rules (CAPE rules and capemon's monitor rules)
        from the chosen repositories, CAPEsolo's copy winning where both have a file.
        community downloads CAPESandbox/community's rules into the user's yara/community
        folder beside cfg.ini; community_signatures its signatures into signatures/community
        there. Nothing is replaced unless every download succeeds.
        """
        sources = tuple(name for name, picked in (("capesolo", capesolo), ("capev2", capev2), ("community", community)) if picked)
        if not sources and not community_signatures:
            return {"updated": {}}
        return {"updated": Update(CAPESOLO_ROOT, sources, community_signatures) or {}}


    @mcp.tool()
    def capesolo_upload_file(
        filename: str,
        data_base64: str,
        destination: str = "desktop",
        append: bool = False,
        sha256: str = "",
    ) -> dict[str, Any]:
        """Upload a file into the analysis VM and return its guest path.

        destination "desktop" (default) takes samples and accepts any extension.
        destination "custom" writes to Desktop/custom, where CAPEsolo loads custom YARA
        rules (.yar/.yara) and config extractors (.py, named after the YARA rule that hits);
        only those extensions are accepted there.
        destination "scripts" writes .py files to Desktop/scripts for capesolo_run_python.

        For files larger than about 24 MB, split them: call once with append=False, then
        again with append=True for each remaining chunk. Pass sha256 on the final call to
        verify the assembled file; a mismatch discards it.

        Pass the returned path to capesolo_analyze_sample to detonate an uploaded sample.
        """
        return manager.upload_file(
            filename=filename,
            data_base64=data_base64,
            destination=destination,
            append=append,
            sha256=sha256,
        )


    @mcp.tool()
    def capesolo_list_uploads() -> dict[str, Any]:
        """List files on the VM Desktop and in Desktop/custom with sizes and SHA-256 hashes.

        Use it to confirm a chunked upload assembled correctly, or to see which custom YARA
        rules and extractors are currently installed.
        """
        return manager.list_uploads()


    @mcp.tool()
    def capesolo_list_files(path: str = "") -> dict[str, Any]:
        """List a folder on the VM Desktop, or the members of a ZIP there.

        path is relative to the Desktop (empty for the Desktop itself) or an absolute path
        inside it. A folder lists its subfolders and its files with sizes and SHA-256
        hashes; a ZIP lists its members with sizes and whether they are encrypted.
        """
        return manager.list_files(path)


    @mcp.tool()
    def capesolo_read_file(
        path: str,
        offset: int = 0,
        size: int = DEFAULT_READ_BYTES,
        archive_member_path: str = "",
        zip_password: str = "infected",
    ) -> dict[str, Any]:
        """Read bytes of a file on the VM Desktop and return them as base64.

        path is relative to the Desktop or an absolute path inside it. Reads size bytes
        (16 MB max) from offset; eof says the end was reached, file_size and sha256
        describe the whole file. With archive_member_path, path is a (password) ZIP and
        that member is read instead, extracted inside the VM only.
        """
        return manager.read_file(path, offset, size, archive_member_path, zip_password)


    @mcp.tool()
    def capesolo_static_scan(path: str, archive_member_path: str = "", zip_password: str = "infected") -> dict[str, Any]:
        """Run CAPEsolo's YARA and config extraction on a Desktop file, without detonating it.

        Uses the same rules (Desktop/custom first, then the user and packaged CAPE rules) and
        the same parser lookup as an analysis: a hit's cape_type names the family, and
        Desktop/custom/<family>.py is used, else its cape_parsers core parser, else the
        community one. parsers lists which of those exist for each family and
        which is used; configs gives each family's extracted fields or why there are none
        (a parser that raises reads as no config - call it from capesolo_run_python to see
        the traceback). cape_parsers modules stay imported in the server, so a reinstalled
        parser is only picked up after a restart. With archive_member_path, path is a
        (password) ZIP and that member is scanned.
        """
        return manager.static_scan(path, archive_member_path, zip_password)


    @mcp.tool()
    def capesolo_run_python(script: str, args: list[str] | None = None, timeout_seconds: int = 120) -> dict[str, Any]:
        """Run a script from Desktop/scripts with CAPEsolo's Python and return its output.

        Upload the script first with capesolo_upload_file destination "scripts". It runs in
        the VM with Desktop/scripts as its working directory, so it can import CAPEsolo,
        cape_parsers, yara and pefile and read the samples on the Desktop. Returns
        returncode, stdout and stderr (the last 1 MB of each).
        """
        return manager.run_python(script, args, timeout_seconds)


    @mcp.tool()
    def capesolo_dbg_status() -> dict[str, Any]:
        """Report whether an interactive debug session is active and where it is halted."""
        return manager.debugger_status()


    @mcp.tool()
    def capesolo_dbg_wait_break(timeout_seconds: float = 120) -> dict[str, Any]:
        """Wait for the target to halt at a breakpoint and return the break payload.

        Call this once after submitting with interactive_debug to catch the first break,
        and again after any tool that returns state "running".
        """
        return manager.debugger_wait_break(timeout_seconds)


    @mcp.tool()
    def capesolo_dbg_step(mode: str = "into", timeout_seconds: float = 120) -> dict[str, Any]:
        """Single-step the halted target. mode is one of into, over, out.

        Returns the new instruction pointer, registers and a short disassembly window.
        """
        return manager.debugger_step(mode, timeout_seconds)


    @mcp.tool()
    def capesolo_dbg_continue(timeout_seconds: float = 120) -> dict[str, Any]:
        """Resume the target until it hits the next breakpoint or the timeout expires."""
        return manager.debugger_continue(timeout_seconds)


    @mcp.tool()
    def capesolo_dbg_run_until(address: str, timeout_seconds: float = 120) -> dict[str, Any]:
        """Resume the target until it reaches address. Addresses are hex, 0x prefix optional."""
        return manager.debugger_run_until(address, timeout_seconds)


    @mcp.tool()
    def capesolo_dbg_get_registers() -> dict[str, Any]:
        """Read the register set of the halted target as both parsed values and raw text."""
        return manager.debugger_registers()


    @mcp.tool()
    def capesolo_dbg_call_stack() -> dict[str, Any]:
        """Walk the call stack from the current break and return one entry per frame.

        Each frame gives the address it returns to, its frame pointer, and call_bytes: the
        16 bytes ending at the return address, which contain the CALL that made the frame.
        x64 frames come from unwind data, x86 from the frame-pointer chain.
        """
        return manager.debugger_call_stack()


    @mcp.tool()
    def capesolo_dbg_get_stack() -> dict[str, Any]:
        """Read the stack window around the current stack pointer."""
        return manager.debugger_get_stack()


    @mcp.tool()
    def capesolo_dbg_read_memory(address: str, size: int = 256) -> dict[str, Any]:
        """Read up to 16384 bytes of target memory at address and return them as hex."""
        return manager.debugger_read_memory(address, size)


    @mcp.tool()
    def capesolo_dbg_disassemble(address: str = "", count: int = 32) -> dict[str, Any]:
        """Disassemble instructions at address, defaulting to the current instruction pointer."""
        return manager.debugger_disassemble(address, count)


    @mcp.tool()
    def capesolo_dbg_dump_region(address: str, size: int, type_string: str = "") -> dict[str, Any]:
        """Save a region of the halted target's memory as a CAPE payload of this analysis
        (CAPE/<sha256> plus a files.json entry, with the target's pid), so the Payloads, Yara
        and Configs processing examines it. The monitor copies it in-process in one command;
        unreadable pages are zero-filled and counted. size is at most 16 MB. type_string labels
        the payload's CAPE type ("|" becomes "/"). A report already built for the job is
        dropped so the next one includes the payload."""
        return manager.debugger_dump_region(address, size, type_string)


    @mcp.tool()
    def capesolo_dbg_cfg(address: str = "", max_blocks: int = 100, include_instructions: bool = True) -> dict[str, Any]:
        """The control-flow graph of the function starting at address (default: the current
        instruction pointer) - basic blocks and the edges between them, for reasoning about a
        function's structure rather than its linear disassembly.

        There are no symbols, so address is taken as the function entry: pass a call target or
        a known entry, not the middle of a function. Conditional and direct jumps are followed;
        calls fall through. Each block lists its successors (kind taken / fall for the two sides
        of a conditional jump, jump for an unconditional one, next for plain flow into a block
        something else also jumps to, case for each distinct target of a switch table - followed
        when a bounds check gives its size; loop marks the edge that closes a loop), why it ends
        when it has no successor (ret, indirect - a jump through a register or an unbounded
        table - stop, missing, limit), and its calls: direct targets, and indirect ones through a fixed slot
        such as the import table resolved by reading the slot. Addresses outside the graph carry
        where (module+offset). loops lists every loop's closing edge; unreadable lists addresses
        the graph could not read. At most max_blocks blocks (500 max), nearest the entry first;
        include_instructions=false returns the structure without instruction text.
        """
        return manager.debugger_cfg(address, max_blocks, include_instructions)


    @mcp.tool()
    def capesolo_dbg_xrefs(address: str, scope: str = "") -> dict[str, Any]:
        """Cross-references: every instruction that calls, jumps to, or reads/writes/loads
        address - a function, a global, an import slot.

        The monitor decodes the executable code of one module in-process in one command: the
        module containing scope, or address's own when scope is omitted. To find a sample's
        calls to an API in another module, pass the API (or its import slot) as address and any
        address inside the sample as scope. kind is call, jmp or jcc for control flow (a call
        through the import slot counts as call), data for a memory operand, imm for the address
        as an immediate (push / mov reg, offset). At most 1000; truncated says the cap was hit.
        A linear sweep, so code reached only through obfuscation may be missed.
        """
        return manager.debugger_xrefs(address, scope)


    @mcp.tool()
    def capesolo_dbg_search_memory(pattern: str, kind: str = "hex", start: str = "", size: int = 0) -> dict[str, Any]:
        """Search the halted target's memory for a byte pattern, in-process in one command.

        kind "hex" takes byte pairs with "??" for any byte (spaces allowed); "ascii" and "utf16"
        (UTF-16LE, as Windows stores wide strings) take text. With no start, every committed
        readable region is searched (the monitor's own image is skipped); otherwise size bytes
        from start. At most 1000 matches; truncated says the cap was hit. Matches carry their
        module, empty outside any module.
        """
        return manager.debugger_search_memory(pattern, kind, start, size)


    @mcp.tool()
    def capesolo_dbg_trace(
        max_steps: int = 1000, stop_at: str = "", step_over_calls: bool = False,
        stop_on_module_change: bool = False, last: int = 32, timeout_seconds: float = 120,
    ) -> dict[str, Any]:
        """Single-step the halted thread from the current instruction, recording the executed
        path, and return a summary: stop reason and step count, module transitions, unique
        blocks and call targets with hit counts, and the last `last` instructions disassembled.

        The monitor steps in-process in one command. It stops at stop_at, after max_steps (up
        to 65536), on leaving the allocation it started in when stop_on_module_change is set,
        on entering monitor code, or on a user breakpoint. step_over_calls runs each CALL
        through without tracing it (needs a free hardware breakpoint slot; a call that never
        returns leaves the thread running). Long paths are summarised from the first CIPs the
        monitor could fit in its reply (truncated=true).
        """
        return manager.debugger_trace(
            max_steps=max_steps, stop_at=stop_at, step_over_calls=step_over_calls,
            stop_on_module_change=stop_on_module_change, last=last, timeout_seconds=timeout_seconds,
        )


    @mcp.tool()
    def capesolo_dbg_set_breakpoint(address: str, slot: str = "next", type: str = "x", size: int = 1, hits: int = 1) -> dict[str, Any]:
        """Set a breakpoint at address. slot is next or a debug register 0-3 for a hardware
        breakpoint, or "sw" for a software (int3) breakpoint.

        type is "x" to break on execute, "w" on write, or "rw" on read or write. A data
        breakpoint reads size bytes (1, 2, 4 or 8) and its address must be aligned to that
        width. size is ignored for "x", which is always one byte.

        A software breakpoint is execute only but unlimited in number and stops every thread,
        where a hardware one is per thread. It is refused in system DLLs and monitor code (use a
        hardware breakpoint for APIs), and is visible to code that checksums itself.

        hits breaks on that hit instead of the first: the first hits-1 are passed over, then it
        breaks every time. list_breakpoints reports the hits still to pass over as skip.
        """
        return manager.debugger_set_breakpoint(address, slot, type, size, hits)


    @mcp.tool()
    def capesolo_dbg_delete_breakpoint(index: int = -1, address: str = "") -> dict[str, Any]:
        """Delete the hardware breakpoint held in debug register index (0-3), or, given address,
        the software breakpoint there."""
        return manager.debugger_delete_breakpoint(index, address)


    @mcp.tool()
    def capesolo_dbg_list_breakpoints() -> dict[str, Any]:
        """List the breakpoints currently set: hardware ones with their debug register slot,
        software ones with slot "sw"."""
        return manager.debugger_list_breakpoints()


    @mcp.tool()
    def capesolo_dbg_list_modules() -> dict[str, Any]:
        """List the modules loaded in the target with their base addresses, sizes and paths."""
        return manager.debugger_list_modules()


    @mcp.tool()
    def capesolo_dbg_list_threads() -> dict[str, Any]:
        """List the target threads with their start addresses; the current thread is flagged."""
        return manager.debugger_list_threads()


    @mcp.tool()
    def capesolo_dbg_set_register(name: str, value: str) -> dict[str, Any]:
        """Set a register such as RAX or EIP. value accepts decimal or 0x-prefixed hex."""
        return manager.debugger_set_register(name, value)


    @mcp.tool()
    def capesolo_dbg_set_cip(address: str) -> dict[str, Any]:
        """Move the instruction pointer to address, picking EIP or RIP by target bitness."""
        return manager.debugger_set_cip(address)


    @mcp.tool()
    def capesolo_dbg_modify_flag(action: str) -> dict[str, Any]:
        """Set, clear or flip a status flag.

        action is one of SetZeroFlag, ClearZeroFlag, FlipZeroFlag, SetSignFlag,
        ClearSignFlag, FlipSignFlag, SetCarryFlag, ClearCarryFlag, FlipCarryFlag.
        """
        return manager.debugger_modify_flag(action)


    @mcp.tool()
    def capesolo_dbg_patch_bytes(address: str, hex_bytes: str) -> dict[str, Any]:
        """Overwrite target memory at address with the given hex byte string."""
        return manager.debugger_patch_bytes(address, hex_bytes)


    @mcp.tool()
    def capesolo_dbg_nop_instruction(address: str) -> dict[str, Any]:
        """Replace the instruction at address with NOPs."""
        return manager.debugger_nop_instruction(address)


class BearerTokenMiddleware:
    """ASGI middleware requiring a shared bearer token on every request."""

    def __init__(self, app: Any, token: str):
        self.app = app
        self.expected = f"Bearer {token}".encode()

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        supplied = b""
        for name, value in scope.get("headers", []):
            if name.lower() == b"authorization":
                supplied = value
                break

        if not hmac.compare_digest(supplied, self.expected):
            log.warning("Rejected unauthenticated MCP request to %s", scope.get("path", ""))
            await send({"type": "http.response.start", "status": 401, "headers": [(b"content-type", b"text/plain")]})
            await send({"type": "http.response.body", "body": b"Unauthorized"})
            return

        await self.app(scope, receive, send)


def _run_streamable_http(host: str, port: int, path: str, allowed_hosts: list[str], allowed_origins: list[str]) -> None:
    import uvicorn
    from mcp.server.transport_security import TransportSecuritySettings

    token = os.environ.get(MCP_TOKEN_ENV, "").strip()
    if host not in LOOPBACK_HOSTS and not token:
        log.warning(
            "MCP server is bound to %s without %s set. Use a host-only VM network and "
            "never expose this port beyond it: these tools detonate samples and can read "
            "and patch process memory.",
            host,
            MCP_TOKEN_ENV,
        )

    if not allowed_hosts:
        if host == "0.0.0.0":
            log.warning(
                "Binding 0.0.0.0 without [mcp_server] allowed_hosts; the Host header cannot be "
                "derived, so requests will be rejected. Set allowed_hosts to the address clients use."
            )
        else:
            allowed_hosts = [f"{host}:{port}", f"{host}:*"]

    app = mcp.streamable_http_app(
        streamable_http_path=path,
        max_request_body_size=MAX_REQUEST_BODY_SIZE,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=allowed_hosts,
            allowed_origins=allowed_origins,
        ),
        host=host,
    )
    if token:
        app = BearerTokenMiddleware(app, token)

    log.info("MCP server listening on http://%s:%s%s (auth: %s)", host, port, path, "bearer token" if token else "none")
    # log_config=None keeps uvicorn from installing its own colorizing formatter, which emits
    # raw ANSI escapes on consoles without VT processing. Its loggers then propagate to the
    # root handler and match the CAPEsolo log format.
    uvicorn.run(app, host=host, port=port, log_level="info", log_config=None)


def main() -> None:
    if not mcp:
        raise ImportError("MCP server requires the 'mcp' package. Install dependencies and retry.")

    settings = _read_mcp_settings()
    parser = argparse.ArgumentParser(description="CAPEsolo MCP server.")
    parser.add_argument(
        "--transport",
        choices=MCP_TRANSPORTS,
        default=settings["transport"],
        help="Transport to serve on (default: %(default)s)",
    )
    parser.add_argument("--host", default=settings["host"], help="Bind address for streamable-http (default: %(default)s)")
    parser.add_argument("--port", type=int, default=settings["port"], help="Bind port for streamable-http (default: %(default)s)")
    parser.add_argument("--path", default=settings["path"], help="HTTP path for streamable-http (default: %(default)s)")
    args = parser.parse_args()

    if not settings["enabled"]:
        msg = "MCP server is disabled. Set [mcp_server] enabled = true in cfg.ini to enable it."
        log.warning(msg)
        print(msg, file=sys.stderr)
        return

    if args.transport == "stdio":
        mcp.run()
        return

    _run_streamable_http(
        host=args.host,
        port=args.port,
        path=args.path,
        allowed_hosts=settings["allowed_hosts"],
        allowed_origins=settings["allowed_origins"],
    )


if __name__ == "__main__":
    main()
