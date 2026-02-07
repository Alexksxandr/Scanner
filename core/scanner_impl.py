import logging
from typing import Any, Dict

from core.context import ScanContext
from core.result import Result
from modules.moodle_discovery.discovery import MoodleDiscovery

logger = logging.getLogger("core.scanner_impl")


class Scanner:
    """Concrete Scanner implementation.

    Currently this scanner delegates Moodle detection to `MoodleDiscovery` and
    returns a `Result` with discovery data placed in `result.moodle`.
    """

    def run(self, ctx: ScanContext) -> Result:
        logger.info(f"Scanner started for host={ctx.host} root={ctx.root}")

        result = Result(status="ok", host=ctx.host, root=str(ctx.root), details={})

        try:
            moodle_data: Dict[str, Any] = MoodleDiscovery.run(ctx)
            result.moodle = moodle_data
            if moodle_data and moodle_data.get("moodle"):
                logger.info(f"Moodle discovery found {len(moodle_data.get('moodle'))} instances")
            else:
                logger.info("Moodle discovery found no instances")
        except Exception as e:
            logger.error(f"Moodle discovery failed: {e}")
            result.status = "error"
            result.details = {"error": str(e)}

        return result
