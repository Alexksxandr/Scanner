from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict


@dataclass
class ScanContext:
    host: str
    root: Path
    config: Dict[str, Any]
    config_path: Path
