from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    service_name: str = "svc"
    service_port: int = 8000
    redis_url: str = "redis://threat-monitor-redis:6379/0"
    collector_url: str = "http://threat-monitor-collector:8000"
    analyzer_url: str = "http://threat-monitor-analyzer:8000"
    responder_url: str = "http://threat-monitor-responder:8000"
    reporter_url: str = "http://threat-monitor-reporter:8000"
    jwt_secret: str = "change-me-in-prod"
    admin_user: str = "admin"
    admin_password: str = "admin-demo"
    use_mock_data: bool = True
    virustotal_api_key: str | None = None
    logs_path: str = "/data/logs"
    api_timeout: int = 10


settings = Settings()
