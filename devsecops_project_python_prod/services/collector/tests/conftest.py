import pytest


@pytest.fixture(autouse=True)
def override_settings(tmp_path, monkeypatch):
    monkeypatch.setattr("src.config.settings.logs_path", str(tmp_path))
    monkeypatch.setattr("src.config.settings.use_mock_data", True)
