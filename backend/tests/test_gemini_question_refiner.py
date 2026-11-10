import json
from types import SimpleNamespace

from app.investigation.gemini import GeminiQuestionRefiner
from app.investigation.models import InvestigationEvent
from app.investigation.agents import ContextualQuestionGenerator


class _Models:
    def __init__(self, text):
        self.text = text
        self.prompt = None

    def generate_content(self, **kwargs):
        self.prompt = kwargs["contents"]
        return SimpleNamespace(text=self.text)


def _event():
    return InvestigationEvent(
        event_id="EVT-1", src_ip="192.0.2.1", dst_ip="198.51.100.2",
        src_port=40000, dst_port=443, protocol="TCP", timestamp="2026-01-01T00:00:00Z",
        raw_features={"secret_payload": "must-not-be-sent"}, model_prediction="Anomaly",
    )


def test_gemini_question_refinement_validates_structured_output_and_minimizes_prompt():
    event = _event()
    questions = ContextualQuestionGenerator().generate_questions(event)
    output = {"questions": [
        {"category": "malicious", "text": "Which observed flow metrics support this concern?"},
        {"category": "benign", "text": "Is there a recorded authorization for this communication?"},
        {"category": "configuration", "text": "Are session errors recorded for this connection?"},
    ]}
    models = _Models(json.dumps(output))
    refined, state = GeminiQuestionRefiner("test-key", "test-model", SimpleNamespace(models=models)).refine(event, questions)
    assert state == {"provider": "gemini", "state": "completed", "model": "test-model"}
    assert refined[0].question_text == output["questions"][0]["text"]
    assert "must-not-be-sent" not in models.prompt
    assert "raw_features" not in models.prompt


def test_gemini_invalid_output_uses_deterministic_fallback():
    event = _event()
    questions = ContextualQuestionGenerator().generate_questions(event)
    original = [question.question_text for question in questions]
    models = _Models('{"questions": [{"category":"malicious","text":"Only one."}]}')
    refined, state = GeminiQuestionRefiner("test-key", "test-model", SimpleNamespace(models=models)).refine(event, questions)
    assert [question.question_text for question in refined] == original
    assert state["provider"] == "deterministic_local"
    assert state["state"] == "provider_failure_fallback"
