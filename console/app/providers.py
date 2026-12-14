"""Abstraction du fournisseur LLM : Claude (API Anthropic) ou Ollama (local).

Les deux renvoient un JSON conforme au schéma demandé (sortie structurée).
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

from .config import Settings


class ProviderError(Exception):
    pass


class RefusalError(ProviderError):
    pass


class ConfigError(ProviderError):
    """Problème de configuration (identifiants, service absent) : inutile de réessayer alerte par alerte."""


class LLMProvider:
    name = "none"
    model = ""

    def complete_json(self, system: str, user: str, schema: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError


class ClaudeProvider(LLMProvider):
    name = "claude"

    def __init__(self, model: str, effort: str) -> None:
        import anthropic  # import paresseux : inutile si on utilise Ollama

        self.anthropic = anthropic
        self.client = anthropic.Anthropic()  # ANTHROPIC_API_KEY ou profil `ant auth login`
        self.model = model
        self.effort = effort

    def complete_json(self, system: str, user: str, schema: Dict[str, Any]) -> Dict[str, Any]:
        try:
            # Les classifieurs de sécurité peuvent refuser des contenus cyber, même défensifs :
            # le repli côté serveur relance alors automatiquement la requête sur un autre modèle.
            response = self.client.beta.messages.create(
                model=self.model,
                max_tokens=16000,
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={
                    "effort": self.effort,
                    "format": {"type": "json_schema", "schema": schema},
                },
            )
        except TypeError as exc:
            if "authentication" in str(exc).lower():
                raise ConfigError("Aucun identifiant Anthropic : lance `ant auth login` ou définis ANTHROPIC_API_KEY") from exc
            raise
        except self.anthropic.AuthenticationError as exc:
            raise ConfigError("Authentification Anthropic invalide (ANTHROPIC_API_KEY ?)") from exc
        except self.anthropic.PermissionDeniedError as exc:
            raise ConfigError(f"Accès refusé par l'API Anthropic : {exc.message}") from exc
        except self.anthropic.BadRequestError as exc:
            if "credit balance" in str(exc.message).lower():
                raise ConfigError("Crédits API épuisés sur l'organisation Console (Plans & Billing)") from exc
            raise ProviderError(f"Requête refusée par l'API Anthropic : {exc.message}") from exc
        except self.anthropic.RateLimitError as exc:
            raise ProviderError("Limite de débit Anthropic atteinte") from exc
        except self.anthropic.APIStatusError as exc:
            raise ProviderError(f"Erreur API Anthropic {exc.status_code}: {exc.message}") from exc
        except self.anthropic.APIConnectionError as exc:
            raise ProviderError("API Anthropic injoignable") from exc

        if response.stop_reason == "refusal":
            category = getattr(response.stop_details, "category", None) if response.stop_details else None
            raise RefusalError(f"Analyse refusée par le modèle (catégorie : {category})")
        if response.stop_reason == "max_tokens":
            raise ProviderError("Réponse tronquée (max_tokens)")
        text = next((b.text for b in response.content if b.type == "text"), None)
        if text is None:
            raise ProviderError("Réponse sans bloc texte")
        self.model = response.model  # reflète un éventuel modèle de repli
        return json.loads(text)


class OllamaProvider(LLMProvider):
    name = "ollama"

    def __init__(self, url: str, model: str) -> None:
        self.url = url.rstrip("/") + "/api/chat"
        self.model = model

    def complete_json(self, system: str, user: str, schema: Dict[str, Any]) -> Dict[str, Any]:
        body = json.dumps({
            "model": self.model,
            "stream": False,
            "format": schema,  # Ollama >= 0.5 : sortie structurée par schéma JSON
            "options": {"temperature": 0},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                payload = json.loads(r.read())
        except urllib.error.HTTPError as exc:
            raise ProviderError(f"Ollama a répondu {exc.code} (modèle {self.model} installé ?)") from exc
        except OSError as exc:
            raise ConfigError(f"Ollama injoignable sur {self.url} ({exc})") from exc
        try:
            return json.loads(payload["message"]["content"])
        except (KeyError, ValueError) as exc:
            raise ProviderError("Réponse Ollama non conforme au schéma") from exc


def build_provider(s: Settings) -> Optional[LLMProvider]:
    if s.ai_provider == "claude":
        return ClaudeProvider(s.claude_model, s.claude_effort)
    if s.ai_provider == "ollama":
        return OllamaProvider(s.ollama_url, s.ollama_model)
    return None
