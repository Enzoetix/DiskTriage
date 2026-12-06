"""Sleuth Kit adapter. Commands receive argument lists and never a shell."""
from pathlib import Path
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time

from .models import AnalysisCancelled, FileEntry, Partition, timestamp


class BackendError(RuntimeError):
    pass


class ExtractionError(BackendError):
    def __init__(self, message, bytes_read=0):
        super().__init__(message)
        self.bytes_read = bytes_read


class OutputLimitError(ExtractionError):
    pass


def find_tools(directory=None):
    candidates = []
    if directory:
        candidates.append(Path(directory))
    else:
        root = Path(__file__).resolve().parent.parent / ".tools"
        candidates.extend(sorted(root.glob("*/bin"), reverse=True))
    tools = {}
    for name in ("mmls", "fsstat", "fls", "icat"):
        found = None
        for folder in candidates:
            for suffix in (".exe", ""):
                if (folder / (name + suffix)).is_file():
                    found = str((folder / (name + suffix)).resolve())
                    break
            if found:
                break
        if not found and not directory:
            found = shutil.which(name)
        if not found:
            raise BackendError(f"Missing {name}. Install Sleuth Kit or use --tsk-bin PATH (see README).")
        tools[name] = found
    return tools


class SleuthKit:
    def __init__(self, image, directory=None, sector_size=512, timeout=120):
        self.image = str(Path(image).resolve())
        self.tools = find_tools(directory)
        self.sector_size = sector_size
        self.timeout = timeout
        self.warnings = []
        self.audit = lambda *args, **kwargs: None
        self.max_listing_bytes = 64 * 1024 * 1024
        self.max_entries = 250000
        self.cancel_check = lambda: None

    def command(self, tool, *args):
        filesystem = ["-f", self.filesystem] if tool != "mmls" and getattr(self, "filesystem", None) else []
        return [self.tools[tool], "-i", "raw", "-b", str(self.sector_size), *filesystem, *map(str, args), self.image]

    def run(self, tool, *args):
        self.audit("tsk_command", tool=tool, arguments=list(map(str, args)))
        with tempfile.TemporaryFile() as output:
            self._copy_process(self.command(tool, *args), output, self.max_listing_bytes)
            output.seek(0)
            return output.read().decode("utf-8", "replace")

    def version(self):
        result = subprocess.run([self.tools["fls"], "-V"], capture_output=True, timeout=10,
                                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        return (result.stdout + result.stderr).decode("utf-8", "replace").strip()

    def partitions(self, offset=None):
        if offset is not None:
            candidates = [Partition(offset, "Explicit filesystem offset")]
        else:
            candidates = []
            try:
                listing = self.run("mmls", "-a")
                for line in listing.splitlines():
                    match = re.match(r"\s*\d+:\s+\S+\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+)", line)
                    if match:
                        start, _, length, description = match.groups()
                        candidates.append(Partition(int(start), description, sectors=int(length)))
            except OutputLimitError:
                raise  # Resource-limit failures must not masquerade as absent partitions.
            except BackendError:
                pass  # Partition images have no partition table; probe sector zero.
            if not candidates:
                candidates = [Partition(0, "Unpartitioned filesystem image")]
        supported = []
        for partition in candidates:
            try:
                info = self.run("fsstat", "-o", partition.offset)
                match = re.search(r"File System Type:\s*(.+)", info)
                partition.filesystem = match.group(1).strip() if match else "unknown"
                supported.append(partition)
            except BackendError as exc:
                self.warnings.append(f"Partition {partition.offset} could not be read: {exc}")
        if not supported:
            raise BackendError("No readable filesystem found. Check raw image format, --offset, --sector-size, and encryption. " + " ".join(self.warnings))
        return supported

    def entries(self, partition):
        # Body format uses integer Unix times independent of local timezone.
        output = self.run("fls", "-r", "-m", "/", "-o", partition.offset)
        entries = []
        for line in output.splitlines():
            if len(entries) >= getattr(self, "max_entries", 250000):
                self.warnings.append(f"Inventory entry limit reached at partition {partition.offset}; listing is incomplete.")
                break
            try:
                prefix, inode, mode, uid, gid, size, atime, mtime, ctime, crtime = line.rsplit("|", 9)
                _, name = prefix.split("|", 1)
                deleted = name.endswith(" (deleted)") or name.endswith(" (deleted-realloc)")
                reallocated = name.endswith(" (deleted-realloc)")
                if deleted:
                    name = re.sub(r" \(deleted(?:-realloc)?\)$", "", name)
                if not re.fullmatch(r"\d+(?:-\d+)*", inode):
                    raise ValueError("invalid inode")
                entries.append(FileEntry(
                    id=f"p{partition.offset}:{inode}:{len(entries)}", partition=partition.offset,
                    inode=inode, path=name, size=max(0, int(size)), deleted=deleted,
                    reallocated=reallocated, mode=mode, accessed=timestamp(atime),
                    modified=timestamp(mtime), changed=timestamp(ctime), created=timestamp(crtime),
                ))
            except ValueError:
                self.warnings.append(f"Unparsed fls record: {line[:200]}")
        return entries

    def extract(self, entry, destination, max_bytes):
        """Write bounded content; failures never leave a success-looking output."""
        destination = Path(destination)
        if destination.exists():
            raise FileExistsError(f"Extraction destination already exists: {destination}")
        args = ["-o", str(entry.partition)]
        if entry.deleted:
            args.append("-r")
        command = self.command("icat", *args) + [entry.inode]
        self.audit("tsk_command", tool="icat", arguments=args + [entry.inode])
        try:
            with destination.open("xb") as output:
                return self._copy_process(command, output, max_bytes)
        except BaseException:
            destination.unlink(missing_ok=True)
            raise

    def _copy_process(self, command, output, max_bytes):
        if max_bytes < 0:
            raise ValueError("Byte limit cannot be negative")
        expired = threading.Event()
        cancelled = threading.Event()
        finished = threading.Event()
        with tempfile.TemporaryFile() as errors:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=errors,
                                       creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            def watch():
                deadline = time.monotonic() + self.timeout
                while not finished.wait(.05):
                    try:
                        getattr(self, "cancel_check", lambda: None)()
                    except AnalysisCancelled:
                        cancelled.set()
                    if time.monotonic() >= deadline:
                        expired.set()
                    if cancelled.is_set() or expired.is_set():
                        if process.poll() is None:
                            try:
                                process.kill()
                            except OSError:
                                pass
                        return
            watcher = threading.Thread(target=watch, daemon=True)
            watcher.start()
            size = 0
            try:
                while True:
                    chunk = process.stdout.read(min(1024 * 1024, max_bytes - size + 1))
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        raise OutputLimitError(f"Command output exceeds {max_bytes} bytes", size)
                    output.write(chunk)
                process.wait()
                errors.seek(0)
                detail = errors.read(4096).decode("utf-8", "replace").strip()
                if cancelled.is_set():
                    raise AnalysisCancelled("Analysis cancelled by the user")
                if expired.is_set() or process.returncode:
                    raise ExtractionError(f"Command failed or timed out: {detail}", size)
                return size
            finally:
                finished.set()
                if process.poll() is None:
                    process.kill()
                process.wait()
                process.stdout.close()
                watcher.join(timeout=1)
