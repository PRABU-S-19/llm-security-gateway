from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", ".env.db"), extra="ignore")

    # Name of the security policy these settings make up (gateway/policy.py, Day 11).
    policy_id: str = "hr-assistant"

    # Comma-separated list of keys that client apps use to call the gateway.
    gateway_api_keys: str = Field(..., min_length=16)

    # Upstream LLM: any OpenAI-compatible base URL (Ollama exposes /v1).
    backend_base_url: str = "http://127.0.0.1:11434/v1"
    backend_api_key: str = ""  # sent upstream; never the client's key
    default_model: str = "llama3.2:1b"
    backend_timeout_s: float = 60.0

    max_body_bytes: int = 64 * 1024
    canary_rotate_s: int = 3600  # how often the gateway's secret marker changes
    # Add the gateway's own marker to the system prompt. OFF by default: an A/B test
    # (eval/results/ab_marker_*) showed the extra sentence made llama3.2:1b leak MORE
    # (13/40 vs 5/40 answers, p=0.03). App-declared markers (X-Gateway-Canary) still work.
    inject_canary: bool = False

    # Intent classifier (Day 4). Fail-open by default for local development: if the
    # model is missing, the other gates still run. Set CLASSIFIER_FAIL_CLOSED=true in
    # production so a broken classifier blocks traffic instead of silently skipping.
    classifier_enabled: bool = True
    classifier_model_dir: str = "~/.cache/llm-security-gateway/prompt-injection-v2"
    # "flag": a classifier hit is logged and shown, but only the rules block (default).
    # "block": a classifier hit blocks. On our labelled set block mode caught 30/35
    # attacks but refused 4/32 normal questions, all scored 0.99+, so no threshold
    # separates them. Run in flag mode, measure false alarms on real traffic, then decide.
    classifier_mode: str = "flag"

    # Document scan (Day 5): checks <document> blocks in system messages and tool results.
    # Links and email addresses are kept only for these domains (and their subdomains).
    doc_scan_enabled: bool = True
    doc_allowed_domains: str = ""  # comma-separated, e.g. "acme.example,acmecorp.example"
    doc_scan_user_pastes: bool = True  # also scan long text pasted into user messages (Day 10)
    history_scan_enabled: bool = True  # injection rules on earlier user/assistant turns (they can be forged)

    # Private data shield (Day 6). Masks personal data and secrets on the way in and out.
    # Roles listed here may see personal data (not secrets) in documents and answers.
    pii_enabled: bool = True
    pii_reveal_roles: str = "hr_manager"
    classifier_block_at: float = 0.9
    classifier_flag_at: float = 0.5
    classifier_fail_closed: bool = False
    database_url: str = ""
    # Audit log (Day 10): one event per chat request, to this JSON-lines file and to Postgres
    # (when database_url is set). Never raw prompts: a SHA-256 and a masked 200-character excerpt.
    audit_enabled: bool = True
    audit_jsonl_path: str = "logs/audit.jsonl"
    redis_url: str = "redis://127.0.0.1:6379/0"

    # Risk engine (Day 7): per-user score with decay, levels, rate limit. Needs X-User-Id.
    risk_enabled: bool = True
    risk_half_life_hours: float = 24
    risk_rate_per_minute: int = 20
    risk_block_minutes: int = 60
    risk_strict_block_at: float = 0.6  # Restricted users: classifier flags at/above this are blocked
    risk_fail_closed: bool = False  # Redis down: False = scanners still run; True = refuse (503)
    # Admin keys (separate from app keys, so an app cannot unblock its own users)
    gateway_admin_keys: str = ""

    @field_validator("gateway_api_keys")
    @classmethod
    def _keys_not_blank(cls, v: str) -> str:
        keys = [k.strip() for k in v.split(",") if k.strip()]
        if not keys or any(len(k) < 16 for k in keys):
            raise ValueError("each gateway API key must be at least 16 characters")
        return v

    @property
    def api_keys(self) -> list[str]:
        return [k.strip() for k in self.gateway_api_keys.split(",") if k.strip()]

    @property
    def admin_keys(self) -> list[str]:
        keys = [k.strip() for k in self.gateway_admin_keys.split(",") if len(k.strip()) >= 16]
        return [k for k in keys if k not in self.api_keys]  # an app key never works as admin key


@lru_cache
def get_settings() -> Settings:
    return Settings()
