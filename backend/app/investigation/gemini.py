"""Minimized, schema-validated Gemini wording refinement for investigative questions."""

import json


class GeminiQuestionRefiner:
    CATEGORIES = {"malicious", "benign", "configuration"}

    def __init__(self, api_key, model, client=None):
        self.api_key = (api_key or "").strip()
        self.model = model
        self._client = client

    def refine(self, event, questions):
        """Return (questions, telemetry); deterministic questions are the safe fallback."""
        if not self.api_key:
            return questions, {"provider": "deterministic_local", "state": "offline_no_key"}
        try:
            client = self._client
            if client is None:
                from google import genai
                client = genai.Client(api_key=self.api_key)
            prompt = {
                "task": "Refine these investigative questions for clarity. Do not answer them. Do not add facts or evidence.",
                "event_context": {
                    "protocol": event.protocol,
                    "source_port": event.src_port,
                    "destination_port": event.dst_port,
                    "detector_label": event.model_prediction,
                },
                "questions": [{"category": q.targeted_hypothesis_category,
                               "text": q.question_text} for q in questions],
                "privacy": "Do not request raw payloads, secrets, or unrelated host data.",
            }
            response = client.models.generate_content(
                model=self.model,
                contents=json.dumps(prompt, separators=(",", ":")),
                config={
                    "response_mime_type": "application/json",
                    "response_schema": {
                        "type": "OBJECT",
                        "properties": {"questions": {
                            "type": "ARRAY", "items": {"type": "OBJECT", "properties": {
                                "category": {"type": "STRING"}, "text": {"type": "STRING"}
                            }, "required": ["category", "text"]}
                        }},
                        "required": ["questions"],
                    },
                    "temperature": 0.1,
                },
            )
            parsed = json.loads(response.text or "")
            rows = parsed.get("questions")
            if not isinstance(rows, list) or len(rows) != len(questions):
                raise ValueError("Gemini returned an unexpected question count.")
            by_category = {}
            for row in rows:
                if not isinstance(row, dict):
                    raise ValueError("Gemini returned a malformed question.")
                category = row.get("category")
                text = row.get("text")
                if category not in self.CATEGORIES or category in by_category:
                    raise ValueError("Gemini returned an unknown or duplicate question category.")
                if not isinstance(text, str) or not text.strip() or len(text) > 600:
                    raise ValueError("Gemini returned invalid question text.")
                by_category[category] = text.strip()
            if set(by_category) != {q.targeted_hypothesis_category for q in questions}:
                raise ValueError("Gemini did not preserve the deterministic question categories.")
            for question in questions:
                question.question_text = by_category[question.targeted_hypothesis_category]
                question.result_summary = "Question wording refined by Gemini; no evidence produced."
            return questions, {"provider": "gemini", "state": "completed", "model": self.model}
        except Exception as exc:
            return questions, {
                "provider": "deterministic_local",
                "state": "provider_failure_fallback",
                "error": str(exc)[:300],
            }
