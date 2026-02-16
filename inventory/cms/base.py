from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Protocol
from abc import abstractmethod

from core.context import ScanContext


@dataclass
class Component:
    """Unified component model used across CMS modules.

    Fields: `type`, `name`, `version`, `path`.
    """
    type: Optional[str]
    name: Optional[str]
    version: Optional[str]
    path: Optional[str]

    def to_dict(self) -> dict:
        return {
            "type": self.type,
            "name": self.name,
            "version": self.version,
            "path": self.path,
        }


@dataclass
class Instance:
    """Unified instance model for a discovered CMS instance.

    Fields: `cms_name` (e.g. 'moodle'), `root_path`, `components`.
    """
    cms_name: str
    root_path: str
    components: List[Component] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "cms_name": self.cms_name,
            "root_path": self.root_path,
            "components": [c.to_dict() for c in self.components],
        }


class CMSInventoryInterface(Protocol):
    @abstractmethod
    def discover(self, ctx: ScanContext) -> List[Instance]:
        """Discover CMS instances in the provided scan context."""

    @abstractmethod
    def inventory(self, instance: Instance) -> List[Component]:
        """Collect components/plugins for the provided instance."""


__all__ = ["Component", "Instance", "CMSInventoryInterface"]
