from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class Result:
    """Модель результата сканирования.

    Этот объект возвращает сканер (`core.engine.Scanner.run`) и затем CLI сохраняет его в JSON.

    Поля:
    - status: итоговый статус выполнения ("ok", "error", "skipped", ...)
    - host: метка цели сканирования (для отчётов/агрегации)
    - root: путь, который сканировали (обычно ctx.root)
    - details: произвольные дополнительные данные/ошибки
    - moodle: legacy-поле для обратной совместимости (старый формат вывода)
    """
    status: str
    host: Optional[str] = None
    root: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    moodle: Optional[Dict[str, Any]] = None

    def to_json(self) -> Dict[str, Any]:
        """Сериализация в JSON-совместимый dict (для записи в файл)."""
        return {
            "status": self.status,
            "host": self.host,
            "root": self.root,
            "details": self.details or {},
            "moodle": self.moodle or {},
        }
