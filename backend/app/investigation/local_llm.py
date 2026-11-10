"""Local & Air-Gapped LLM Provider for EVIDENCEOS.

Connects to local OpenAI-compatible endpoints (Ollama, vLLM, llama.cpp, LocalAI)
for 100% offline, confidential forensic question refinement and analysis.
Ensures sensitive internal telemetry never leaves air-gapped environments.
"""

import json
import urllib.request
import urllib.error
from typing import Any, Dict, List, Optional, Tuple


class LocalLLMQuestionRefiner:
    """Local LLM Provider using Ollama / vLLM / OpenAI-compatible /v1/chat/completions."""

    CATEGORIES = {"malicious", "benign", "configuration"}

    def __init__(
        self,
        base_url: str = "http://localhost:11434/v1",
        model: str = "llama3.2",
        timeout: float = 3.0,
    ):
        self.base_url = (base_url or "http://localhost:11434/v1").rstrip("/")
        self.model = model or "llama3.2"
        self.timeout = timeout

    def refine(self, event: Any, questions: List[Any]) -> Tuple[List[Any], Dict[str, Any]]:
        """
        Refines question clarity using local LLM.
        Falls back safely to deterministic local questions on timeout or connection error.
        """
        if not questions:
            return questions, {"provider": "local_llm", "state": "no_questions"}

        endpoint = f"{self.base_url}/chat/completions"
        system_prompt = (
            "You are a digital forensics assistant. Refine the given investigative questions "
            "for clarity and conciseness. Respond ONLY with valid JSON in this format: "
            '{"questions": [{"category": "...", "text": "..."}]}. Do not answer the questions.'
        )

        user_content = json.dumps({
            "event": {
                "protocol": getattr(event, "protocol", "TCP"),
                "src_port": getattr(event, "src_port", 0),
                "dst_port": getattr(event, "dst_port", 0),
                "detector_label": getattr(event, "model_prediction", "Unknown"),
            },
            "questions": [
                {"category": getattr(q, "targeted_hypothesis_category", "malicious"), "text": q.question_text}
                for q in questions
            ],
        })

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ],
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
        }

        try:
            req_data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                endpoint,
                data=req_data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                res_json = json.loads(resp.read().decode("utf-8"))
                choice = res_json.get("choices", [{}])[0]
                msg_content = choice.get("message", {}).get("content", "")
                parsed = json.loads(msg_content)
                rows = parsed.get("questions", [])

                if len(rows) != len(questions):
                    raise ValueError(f"Local LLM returned {len(rows)} questions; expected {len(questions)}.")

                by_cat = {}
                for r in rows:
                    cat = r.get("category")
                    txt = r.get("text")
                    if cat in self.CATEGORIES and txt and len(txt) > 10:
                        by_cat[cat] = txt

                refined = []
                for q in questions:
                    cat = getattr(q, "targeted_hypothesis_category", None)
                    if cat in by_cat:
                        q.question_text = by_cat[cat]
                    refined.append(q)

                return refined, {
                    "provider": "local_llm",
                    "model": self.model,
                    "endpoint": endpoint,
                    "state": "refined_successfully",
                }

        except Exception as exc:
            # Deterministic fallback on connection refusal or timeout
            return questions, {
                "provider": "deterministic_local",
                "local_llm_state": "offline_fallback",
                "error": str(exc),
            }
