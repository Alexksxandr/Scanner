from typing import Any
from core.result import Result
from core.context import ScanContext
import logging

logger = logging.getLogger("core.scanner")

# Заглушка для сканера, если реальная реализация не найдется. Всегда возвращает статус "skipped" и логирует предупреждение.
class ScannerStub:
	def run(self, ctx: ScanContext) -> Result:
		logger.info("Using ScannerStub: no real scanner available")
		return Result(status="skipped", host=ctx.host, root=str(ctx.root), details={})

# Поиск реализации сканера в нескольких местах, с fallback на заглушку. Это позволяет легко подменять реализацию сканера без изменения кода CLI.
def create_scanner() -> Any:
	"""Factory: try to locate a real Scanner implementation, otherwise return stub.

	Search order:
	- core.scanner_impl.Scanner
	- modules.scanner.Scanner
	- fallback: ScannerStub
	"""
	try:
		# Preferred override location inside core
		from core.scanner_impl import Scanner as RealScanner  # type: ignore

		return RealScanner()
	except Exception:
		pass

	try:
		# Alternative location in modules/ for pluggable implementations
		from modules.scanner import Scanner as RealScanner  # type: ignore

		return RealScanner()
	except Exception:
		pass

	return ScannerStub()
