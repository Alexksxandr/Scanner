from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict

from core.commands import CommandExecutor, LocalCommandExecutor
from core.filesystem import FilesystemAdapter, LocalFilesystemAdapter


@dataclass
class ScanContext:
    host: str
    root: Path | str
    config: Dict[str, Any]
    config_path: Path
    target_mode: str = "local"
    fs: FilesystemAdapter | None = None
    executor: CommandExecutor | None = None
    target_metadata: Dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.fs is None:
            self.fs = LocalFilesystemAdapter()
        if self.executor is None:
            self.executor = LocalCommandExecutor()
        if self.target_metadata is None:
            self.target_metadata = {}
