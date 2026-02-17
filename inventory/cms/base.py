from __future__ import annotations

from abc import abstractmethod
from typing import List, Protocol

from core.context import ScanContext
from core.models import Component, Instance


class CMSInventoryInterface(Protocol):
    @abstractmethod
    def discover(self, ctx: ScanContext) -> List[Instance]:
        """Discover CMS instances in the provided scan context."""

    @abstractmethod
    def inventory(self, instance: Instance) -> List[Component]:
        """Collect components/plugins for the provided instance."""


__all__ = ["Component", "Instance", "CMSInventoryInterface"]

