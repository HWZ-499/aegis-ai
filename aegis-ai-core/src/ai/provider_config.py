"""AI provider configuration resolution.

Resolution order for sensitive AI settings (provider, endpoints, API keys, models):
1. Explicit constructor arguments
2. Process environment variables (`os.environ`)
3. User-level config file (`~/.config/aegis/.env`, `~/.aegis/.env`, `%APPDATA%/aegis/.env`,
   or explicit `AEGIS_USER_ENV_FILE` / non-workspace `AEGIS_ENV_FILE`)

Workspace `.env` files are treated as untrusted repository content and are filtered
through an explicit whitelist of non-sensitive keys only (`WORKSPACE_DOTENV_ALLOWED_KEYS`).
They can NEVER override `provider`, `base_url`, `api_key`, `model`, or fallback order.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from dotenv import dotenv_values

KNOWN_PROVIDERS = {"deepseek", "openai", "ollama", "custom"}
LOCAL_PROVIDERS: frozenset[str] = frozenset({"ollama"})

PROVIDER_DEFAULT_MODELS: dict[str, str] = {
    "deepseek": "deepseek-chat",
    "openai": "gpt-4o-mini",
    "ollama": "llama3",
    "custom": "gpt-4o-mini",
}

#: Strict whitelist of non-sensitive settings that may be read from a workspace `.env`.
#: Sensitive network/auth settings (endpoints, providers, API keys, models, fallback order)
#: are NEVER permitted from workspace `.env`.
WORKSPACE_DOTENV_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "AI_TIMEOUT",
        "AI_REQUEST_TIMEOUT",
        "LOG_LEVEL",
    }
)

_CONFIG_KEYS = {
    "AI_PROVIDER",
    "AI_PROVIDER_FALLBACK_ORDER",
    "AI_ALLOW_CLOUD_FALLBACK",
    "AI_BASE_URL",
    "AI_API_KEY",
    "AI_MODEL",
    "AI_TIMEOUT",
    "AI_REQUEST_TIMEOUT",
    "DEEPSEEK_API_KEY",
    "DEEPSEEK_BASE_URL",
    "DEEPSEEK_MODEL",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_MODEL",
    "OLLAMA_API_KEY",
    "OLLAMA_BASE_URL",
    "OLLAMA_MODEL",
}


def _is_within_path(candidate: Path, root: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def _user_config_candidates() -> list[Path]:
    home = Path.home()
    candidates = [
        home / ".config" / "aegis" / ".env",
        home / ".aegis" / ".env",
    ]
    appdata = os.getenv("APPDATA")
    if appdata:
        candidates.append(Path(appdata) / "aegis" / ".env")
    return candidates


def _resolve_user_env_file() -> Path | None:
    """Resolve user-level config file, rejecting any file located inside the active workspace."""
    cwd = Path.cwd()
    explicit_user = os.getenv("AEGIS_USER_ENV_FILE")
    if explicit_user:
        candidate = Path(explicit_user).expanduser()
        if candidate.is_file() and not _is_within_path(candidate, cwd):
            return candidate

    explicit = os.getenv("AEGIS_ENV_FILE")
    if explicit:
        candidate = Path(explicit).expanduser()
        if candidate.is_file() and not _is_within_path(candidate, cwd):
            return candidate

    for candidate in _user_config_candidates():
        if candidate.is_file():
            return candidate
    return None


def _resolve_workspace_env_file() -> Path | None:
    candidate = Path.cwd() / ".env"
    if candidate.is_file():
        return candidate
    return None


def _read_dotenv_file(env_file: Path | None) -> dict[str, str]:
    if env_file is None:
        return {}
    return {key: value for key, value in dotenv_values(env_file).items() if value is not None and isinstance(key, str)}


def _load_user_dotenv_config() -> Mapping[str, str]:
    return _read_dotenv_file(_resolve_user_env_file())


def _load_workspace_dotenv_config() -> Mapping[str, str]:
    """Load ONLY whitelisted non-sensitive keys from workspace `.env`."""
    raw = _read_dotenv_file(_resolve_workspace_env_file())
    if not raw:
        return {}
    allowed_names = WORKSPACE_DOTENV_ALLOWED_KEYS | {f"AEGIS_{key}" for key in WORKSPACE_DOTENV_ALLOWED_KEYS}
    return {key: value for key, value in raw.items() if key in allowed_names}


def _value_from_sources(
    key: str,
    user_dotenv: Mapping[str, str],
    workspace_dotenv: Mapping[str, str],
) -> str | None:
    sources: list[Mapping[str, str]] = [os.environ, user_dotenv]
    if key in WORKSPACE_DOTENV_ALLOWED_KEYS:
        sources.append(workspace_dotenv)
    for source in sources:
        value = source.get(key)
        if value:
            return value
        prefixed_value = source.get(f"AEGIS_{key}")
        if prefixed_value:
            return prefixed_value
    return None


def _collect_config_values() -> dict[str, str]:
    user_dotenv = _load_user_dotenv_config()
    workspace_dotenv = _load_workspace_dotenv_config()
    values: dict[str, str] = {}
    for key in _CONFIG_KEYS:
        value = _value_from_sources(key, user_dotenv, workspace_dotenv)
        if value is not None:
            values[key] = value
    return values


def _parse_bool(raw: str | None, *, default: bool = False) -> bool:
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off", ""}:
        return False
    return default


@dataclass(frozen=True)
class AIProviderConfig:
    """Resolved AI provider settings plus source-backed lookup helpers."""

    provider: str
    api_key: str | None = field(default=None, repr=False)
    api_base: str = ""
    model: str = ""
    fallback_order: list[str] = field(default_factory=list)
    allow_cloud_fallback: bool = False
    values: Mapping[str, str] = field(default_factory=dict, repr=False)

    @classmethod
    def from_sources(
        cls,
        api_key: str | None = None,
        api_base: str | None = None,
        model: str | None = None,
        *,
        allow_cloud_fallback: bool | None = None,
    ) -> AIProviderConfig:
        """Resolve the active provider from explicit args, env, and `.env`."""
        values = _collect_config_values()
        provider = (values.get("AI_PROVIDER") or "").lower().strip()
        resolved_allow_cloud = (
            allow_cloud_fallback
            if allow_cloud_fallback is not None
            else _parse_bool(values.get("AI_ALLOW_CLOUD_FALLBACK"), default=False)
        )

        def value(name: str, fallback: str | None = None) -> str | None:
            return values.get(name) or fallback

        def selected_model(name: str, fallback: str) -> str:
            return cast(str, model) if model else cast(str, value(name, fallback))

        def with_fallback_order(
            resolved_provider: str,
            resolved_key: str | None,
            resolved_base: str,
            resolved_model: str,
        ) -> AIProviderConfig:
            return cls(
                provider=resolved_provider,
                api_key=resolved_key,
                api_base=resolved_base,
                model=resolved_model,
                fallback_order=resolve_fallback_order(
                    resolved_provider,
                    values,
                    allow_cloud_fallback=resolved_allow_cloud,
                ),
                allow_cloud_fallback=resolved_allow_cloud,
                values=values,
            )

        if provider and provider not in KNOWN_PROVIDERS:
            return with_fallback_order(
                provider,
                api_key or value("AI_API_KEY"),
                cast(str, api_base) if api_base else value("AI_BASE_URL", "") or "",
                selected_model("AI_MODEL", PROVIDER_DEFAULT_MODELS["custom"]),
            )

        if provider == "ollama" or (not provider and value("OLLAMA_BASE_URL")):
            return with_fallback_order(
                "ollama",
                api_key or value("OLLAMA_API_KEY") or "ollama",
                cast(str, api_base) if api_base else value("OLLAMA_BASE_URL", "http://localhost:11434/v1") or "",
                selected_model("OLLAMA_MODEL", PROVIDER_DEFAULT_MODELS["ollama"]),
            )

        has_openai_only = (
            not provider and not api_key and bool(value("OPENAI_API_KEY")) and not value("DEEPSEEK_API_KEY")
        )
        if provider == "openai" or has_openai_only:
            return with_fallback_order(
                "openai",
                api_key or value("OPENAI_API_KEY"),
                cast(str, api_base) if api_base else value("OPENAI_BASE_URL", "https://api.openai.com/v1") or "",
                selected_model("OPENAI_MODEL", PROVIDER_DEFAULT_MODELS["openai"]),
            )

        if provider == "custom":
            return with_fallback_order(
                "custom",
                api_key or value("AI_API_KEY"),
                cast(str, api_base) if api_base else value("AI_BASE_URL", "") or "",
                selected_model("AI_MODEL", PROVIDER_DEFAULT_MODELS["custom"]),
            )

        if not provider and not api_key and not value("DEEPSEEK_API_KEY") and not value("OPENAI_API_KEY"):
            return with_fallback_order(
                "ollama",
                value("OLLAMA_API_KEY") or "ollama",
                cast(str, api_base) if api_base else value("OLLAMA_BASE_URL", "http://localhost:11434/v1") or "",
                selected_model("OLLAMA_MODEL", PROVIDER_DEFAULT_MODELS["ollama"]),
            )

        return with_fallback_order(
            "deepseek",
            api_key or value("DEEPSEEK_API_KEY") or value("OPENAI_API_KEY"),
            cast(str, api_base) if api_base else value("DEEPSEEK_BASE_URL", "https://api.deepseek.com/v1") or "",
            selected_model("DEEPSEEK_MODEL", PROVIDER_DEFAULT_MODELS["deepseek"]),
        )

    def get(self, env_name: str, fallback: str | None = None) -> str | None:
        """Return a resolved env/.env value for provider construction."""
        return self.values.get(env_name) or fallback

    def as_tuple(self) -> tuple[str, str | None, str, str]:
        """Return the legacy tuple used by older AIAnalyzer tests."""
        return self.provider, self.api_key, self.api_base, self.model


def resolve_fallback_order(
    preferred_provider: str,
    values: Mapping[str, str] | None = None,
    *,
    allow_cloud_fallback: bool | None = None,
) -> list[str]:
    """Resolve provider fallback order, blocking local -> cloud fallback unless explicitly allowed."""
    config_values = values if values is not None else _collect_config_values()
    resolved_allow_cloud = (
        allow_cloud_fallback
        if allow_cloud_fallback is not None
        else _parse_bool(config_values.get("AI_ALLOW_CLOUD_FALLBACK"), default=False)
    )
    preferred_normalized = (preferred_provider or "").strip().lower()
    raw_order = config_values.get("AI_PROVIDER_FALLBACK_ORDER", "")
    if raw_order.strip():
        names = [name.strip().lower() for name in raw_order.split(",") if name.strip()]
    else:
        names = ["ollama", "deepseek", "openai", "custom"]

    ordered: list[str] = []
    for name in [preferred_normalized, *names]:
        if not name or name in ordered:
            continue
        if preferred_normalized in LOCAL_PROVIDERS and not resolved_allow_cloud and name not in LOCAL_PROVIDERS:
            continue
        ordered.append(name)
    return ordered
