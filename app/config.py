from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    gateway_api_key: str = "CHANGE_ME_TO_A_STRONG_64_CHAR_HEX_KEY"

    upstream_llm_url: str = "http://localhost:11434/v1/chat/completions"
    upstream_llm_api_key: str = "local"
    upstream_timeout_seconds: int = 60

    block_risk_threshold: int = 50
    redact_pii_input: bool = True
    redact_pii_output: bool = True
    max_prompt_chars: int = 16000

    sqlite_db_path: str = "./data/firewall_audit.db"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
