import asyncio
from collections import deque
import datetime
import json
import logging
import time
from typing import Any, Deque, Dict, Optional
from pydantic import BaseModel, Field

logger = logging.getLogger("sentinel.gemini")

class DomainClassification(BaseModel):
    classification: str = Field(description="TELEMETRY, DGA_MALWARE, BENIGN, or SUSPICIOUS")
    risk_score: float = Field(description="Risk score between 0.0 and 1.0")
    summary: str = Field(description="Brief explanation of the domain purpose and threat")
    suggested_rule: str = Field(description="AdGuard Home filtering rule syntax")

class GeminiClassifier:
    def __init__(
        self,
        api_key: str,
        model: str = "gemini-4-hydrogen",
        timeout_sec: float = 15.0,
        thinking_budget: int = 0,
        max_calls_per_minute: int = 10,
        max_calls_per_day: int = 150,
        circuit_breaker_sec: int = 900,
    ):
        self.api_key = api_key
        self.model = model
        self.timeout_sec = timeout_sec
        self.thinking_budget = thinking_budget
        self.max_calls_per_minute = max(1, int(max_calls_per_minute))
        self.max_calls_per_day = max(1, int(max_calls_per_day))
        self.circuit_breaker_sec = max(60, int(circuit_breaker_sec))
        self._call_timestamps: Deque[float] = deque()
        self._usage_day: str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        self._calls_today: int = 0
        self._tokens_today: int = 0
        self._budget_blocked_calls: int = 0
        self._circuit_open_until: float = 0.0
        self._client = None
        if self.api_key:
            try:
                from google import genai
                self._client = genai.Client(api_key=self.api_key)
            except Exception as e:
                logger.warning(f"Could not initialize google-genai client: {e}")

    def _roll_day_if_needed(self) -> None:
        today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        if today != self._usage_day:
            self._usage_day = today
            self._calls_today = 0
            self._tokens_today = 0
            self._budget_blocked_calls = 0

    def _can_invoke_api(self) -> Optional[str]:
        """Checks rate limit, daily call cap, and 429 circuit breaker. Returns block reason or None."""
        now = time.time()
        self._roll_day_if_needed()

        if now < self._circuit_open_until:
            return "circuit_breaker_open"

        if self._calls_today >= self.max_calls_per_day:
            return "daily_cap_reached"

        cutoff = now - 60.0
        while self._call_timestamps and self._call_timestamps[0] < cutoff:
            self._call_timestamps.popleft()
        if len(self._call_timestamps) >= self.max_calls_per_minute:
            return "per_minute_cap_reached"

        return None

    def get_usage_stats(self) -> Dict[str, Any]:
        self._roll_day_if_needed()
        now = time.time()
        return {
            "model": self.model,
            "day_utc": self._usage_day,
            "calls_today": self._calls_today,
            "max_calls_per_day": self.max_calls_per_day,
            "max_calls_per_minute": self.max_calls_per_minute,
            "tokens_today": self._tokens_today,
            "budget_blocked_calls": self._budget_blocked_calls,
            "circuit_open": now < self._circuit_open_until,
        }

    async def classify_domain(self, domain: str, client_ip: str, entropy: float, 
                              burst_count: int, is_dga: bool,
                              device_name: str = "", device_category: str = "",
                              trigger: str = "", baseline_context: str = "") -> DomainClassification:
        """
        Classifies domain using Gemini API with timeout and robust heuristic fallback.
        """
        device_ctx = f"- Source Device: {device_name} ({device_category})" if device_name else f"- Source Client IP: {client_ip}"
        triggers = []
        if trigger:
            triggers.append("First-ever destination for a device with a stable, learned profile"
                            if trigger == "NEW_DESTINATION" else "Many new destinations today for a normally stable device")
        if is_dga:
            triggers.append("High-Entropy DGA")
        elif burst_count and not trigger:
            triggers.append("Velocity Beacon Burst")
        baseline_ctx = f"\n- Behavioural baseline: {baseline_context}" if baseline_context else ""
        baseline_rules = (
            "\n- For a first-ever destination: a domain of the same vendor/ecosystem as the device's known profile "
            "(firmware update, CDN or cloud of that manufacturer) is BENIGN; an unrelated third party contacted by a "
            "fixed-function IoT device (camera, plug, speaker, TV, appliance) is SUSPICIOUS or worse."
            if trigger else ""
        )
        prompt = f"""You are a DNS threat intelligence and privacy auditor for a smart home network.
Analyze the following flagged domain observed on the home network:
- Target Domain: {domain}
{device_ctx}
- Shannon Entropy Score: {entropy}
- Query Velocity: {burst_count} queries in last minute
- Heuristic Trigger: {' + '.join(triggers) or 'Velocity Beacon Burst'}{baseline_ctx}

Classification rules:
- "BENIGN" (risk_score < 0.35): legitimate corporate VPN/ZTNA (e.g. Zscaler/GlobalProtect), Windows AD/LDAP/WPAD discovery, OS connectivity checks, CDN/streaming/update traffic, or normal work PC domains.
- "TELEMETRY" (risk_score 0.40-0.65): genuine consumer privacy-invasive tracking, Smart TV ACR, ad SDKs, or device analytics.
- "DGA_MALWARE" (risk_score >= 0.75): algorithmic C2 domains, malware beaconing, or phishing.
- "SUSPICIOUS": unclear anomaly worth user review.{baseline_rules}

Return JSON with:
- classification: "TELEMETRY", "DGA_MALWARE", "BENIGN", or "SUSPICIOUS"
- risk_score: float 0.0 to 1.0
- summary: concise description (1-2 sentences in Italian or English)
- suggested_rule: standard AdGuard Home rule syntax (e.g. ||domain.com^ or ||domain.com^$client={client_ip})
"""

        block_reason = self._can_invoke_api()
        if block_reason:
            self._budget_blocked_calls += 1
            logger.warning(f"Gemini quota/rate guard active ({block_reason}) for {domain}. Falling back to local heuristics.")
            return self._heuristic_fallback(domain, client_ip, entropy, burst_count, is_dga, trigger)

        self._call_timestamps.append(time.time())
        self._calls_today += 1

        try:
            return await asyncio.wait_for(
                self._call_gemini_api(prompt, domain, client_ip, is_dga),
                timeout=self.timeout_sec
            )
        except (asyncio.TimeoutError, Exception) as e:
            err_msg = str(e)
            if "429" in err_msg or "RESOURCE_EXHAUSTED" in err_msg or "quota" in err_msg.lower():
                self._circuit_open_until = time.time() + self.circuit_breaker_sec
                logger.error(
                    f"Gemini quota/rate-limit hit ({type(e).__name__}); opening circuit breaker for {self.circuit_breaker_sec}s."
                )
            else:
                logger.warning(f"Gemini evaluation failed or timed out for {domain}: {type(e).__name__}: {e}. Falling back to local heuristics.")
            return self._heuristic_fallback(domain, client_ip, entropy, burst_count, is_dga, trigger)

    async def _call_gemini_api(self, prompt: str, domain: str, client_ip: str, is_dga: bool) -> DomainClassification:
        if not self._client:
            raise RuntimeError("Gemini client not initialized")

        from google.genai import types

        cfg_kwargs: Dict[str, Any] = {
            "response_mime_type": "application/json",
            "response_schema": DomainClassification,
            "temperature": 0.2,
            "max_output_tokens": 1536,
            "automatic_function_calling": types.AutomaticFunctionCallingConfig(disable=True),
        }
        if self.thinking_budget is not None and self.thinking_budget >= 0:
            cfg_kwargs["thinking_config"] = types.ThinkingConfig(thinking_budget=self.thinking_budget)

        # Use native async client to prevent thread pool exhaustion and zombie threads on timeout
        response = await self._client.aio.models.generate_content(
            model=self.model,
            contents=prompt,
            config=types.GenerateContentConfig(**cfg_kwargs),
        )
        usage = getattr(response, "usage_metadata", None)
        if usage is not None:
            total_tok = getattr(usage, "total_token_count", None) or 0
            self._tokens_today += int(total_tok)
        data = json.loads(response.text)
        return DomainClassification(**data)

    def _heuristic_fallback(self, domain: str, client_ip: str, entropy: float,
                            burst_count: int, is_dga: bool, trigger: str = "") -> DomainClassification:
        if trigger and not is_dga:
            return DomainClassification(
                classification="SUSPICIOUS",
                risk_score=0.55,
                summary="Destinazione mai contattata prima da questo dispositivo (valutazione AI non disponibile). Verificare se attesa.",
                suggested_rule=f"||{domain}^$client={client_ip}",
            )
        if is_dga:
            if entropy >= 4.20:
                return DomainClassification(
                    classification="DGA_MALWARE",
                    risk_score=0.85,
                    summary=f"Dominio algoritmico ad altissima entropia (H={entropy:.2f}). Possibile DGA / C2.",
                    suggested_rule=f"||{domain}^"
                )
            return DomainClassification(
                classification="SUSPICIOUS",
                risk_score=0.60,
                summary=f"Dominio insolito (Entropia H={entropy:.2f}, fallback locale). Verificare prima di bloccare.",
                suggested_rule=f"||{domain}^"
            )
        else:
            return DomainClassification(
                classification="TELEMETRY",
                risk_score=0.50,
                summary=f"Raffica di query anomala ({burst_count} query/min) rilevata dal dispositivo {client_ip}.",
                suggested_rule=f"||{domain}^$client={client_ip}"
            )
