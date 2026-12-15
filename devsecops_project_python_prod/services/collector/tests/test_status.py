"""Тесты для модуля status."""

from src.status import get_health_status


def test_get_health_status():
    """Проверяем, что функция возвращает корректный статус."""
    result = get_health_status()
    assert result == "healthy", f"Ожидалось 'healthy', получено '{result}'"
