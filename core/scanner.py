import logging
from typing import Any

from core.context import ScanContext
from core.models import Result

logger = logging.getLogger("core.scanner")


# Заглушка сканера на случай, если реальная реализация недоступна.
# Всегда возвращает статус "skipped" и пишет сообщение в лог.
class ScannerStub:
    def run(self, ctx: ScanContext) -> Result:
        logger.info("Using ScannerStub: no real scanner available")
        return Result(
            status="skipped",
            host=ctx.host,
            root=str(ctx.root),
            details={},
            target_mode=str(getattr(ctx, "target_mode", "local") or "local"),
            target_metadata=dict(getattr(ctx, "target_metadata", None) or {}),
        )


# Фабрика сканера: пытается загрузить реальную реализацию, иначе возвращает заглушку.
# Это позволяет менять реализацию сканера без правок CLI-кода (main.py).
def create_scanner() -> Any:
    """Фабрика сканера: возвращает реальную реализацию или заглушку.

    Порядок:
    - core.engine.Scanner
    - fallback: ScannerStub
    """
    try:
        # Основная реализация сканера
        from core.engine import Scanner as RealScanner  # type: ignore

        return RealScanner()
    except Exception:
        return ScannerStub()
