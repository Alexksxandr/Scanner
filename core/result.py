from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class Result:
    status: str
    host: Optional[str] = None
    root: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    moodle: Optional[Dict[str, Any]] = None

    def to_json(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "host": self.host,
            "root": self.root,
            "details": self.details or {},
            "moodle": self.moodle or {},
        }
