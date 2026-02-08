import logging
from typing import Any, Dict

from core.context import ScanContext
from core.result import Result
from modules.moodle_discovery.discovery import MoodleDiscovery
from modules.moodle_inventory.plugins import MoodlePluginInventory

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
            # enrich each discovered instance with plugin inventory
            instances = moodle_data.get("moodle", []) if isinstance(moodle_data, dict) else []
            total_plugins = 0
            for inst in instances:
                try:
                    root = inst.get("root")
                    plugins = MoodlePluginInventory.inventory(root)
                    inst["plugins"] = plugins
                    count = len(plugins) if plugins else 0
                    total_plugins += count
                    logger.info(f"Found {count} plugin(s) in {root}")
                except Exception as e:
                    logger.info(f"Failed to inventory plugins for {inst.get('root')}: {e}")

            result.moodle = moodle_data
            if instances:
                logger.info(f"Moodle discovery found {len(instances)} instances")
                logger.info(f"Total plugins discovered: {total_plugins}")
            else:
                logger.info("Moodle discovery found no instances")
        except Exception as e:
            logger.error(f"Moodle discovery failed: {e}")
            result.status = "error"
            result.details = {"error": str(e)}

        return result
