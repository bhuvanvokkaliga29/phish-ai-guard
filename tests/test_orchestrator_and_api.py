"""Unit and API tests for PhishAI Guard orchestrator and Flask server."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents.orchestrator import (
    AgentSignal,
    AMLTransactionAgent,
    AnalysisRequest,
    KeywordNLPAgent,
    PhishAIOrchestrator,
    URLIntelligenceAgent,
    result_to_dict,
)
import api.server as server


def _mock_domain_signal(self, request: AnalysisRequest) -> AgentSignal:
    """Deterministic offline stub for DomainIntelAgent during unit tests."""
    return AgentSignal(
        agent="DomainIntel",
        score=0.0,
        confidence=0.0,
        findings=[],
        evidence={"mocked": True},
        weight=1.3,
    )


class TestPhishAIOrchestrator(unittest.TestCase):
    def setUp(self):
        self.orchestrator = PhishAIOrchestrator()

    def test_keyword_nlp_detects_high_risk_phishing_text(self):
        agent = KeywordNLPAgent()
        req = AnalysisRequest(
            text=(
                "URGENT: Verify your account immediately! Your account will be suspended "
                "within 24 hours. Click here immediately to update your payment and password."
            )
        )
        sig = agent.analyze(req)
        self.assertGreaterEqual(sig.score, 0.5)
        self.assertTrue(len(sig.findings) > 0)

    def test_url_intelligence_flags_ip_and_suspicious_tld(self):
        agent = URLIntelligenceAgent()
        req = AnalysisRequest(url="http://paypa1-secure-verify.xyz/login?redirect=account")
        sig = agent.analyze(req)
        self.assertGreater(sig.score, 0.3)

    def test_aml_transaction_flags_structured_high_frequency_transfers(self):
        agent = AMLTransactionAgent()
        req = AnalysisRequest(transaction_amount=9500.0, transaction_frequency=8)
        sig = agent.analyze(req)
        self.assertGreater(sig.score, 0.4)

    def test_orchestrator_scores_phishing_higher_than_benign_email(self):
        phishing_req = AnalysisRequest(
            text="URGENT: Your PayPal account has been suspended! Verify your account immediately or lose access within 24 hours.",
            url="http://paypa1-secure-verify.xyz/login?redirect=account",
            sender_email="security@paypa1-accounts.xyz",
        )
        benign_req = AnalysisRequest(
            text="Hi John, please find attached the Q3 summary for our weekly review. Thanks, Sarah.",
            url="https://docs.google.com/spreadsheets/d/abc123",
            sender_email="sarah.jones@company.com",
            transaction_amount=100.0,
            transaction_frequency=1,
        )
        with patch("agents.orchestrator.DomainIntelligenceAgent.analyze", new=_mock_domain_signal):
            phish_res = self.orchestrator.analyze(phishing_req)
            benign_res = self.orchestrator.analyze(benign_req)

        self.assertGreater(phish_res.final_score, benign_res.final_score)
        self.assertGreaterEqual(phish_res.final_score, 30)
        self.assertLess(benign_res.final_score, 20)
        self.assertEqual(benign_res.risk_level, "Safe")
        serialized = result_to_dict(phish_res)
        self.assertIn("agent_signals", serialized)
        self.assertEqual(len(serialized["agent_signals"]), len(self.orchestrator.agents))


class TestPhishAIFlaskAPI(unittest.TestCase):
    def setUp(self):
        self._tmp_dir = tempfile.TemporaryDirectory()
        self._orig_db_path = server.DB_PATH
        server.DB_PATH = Path(self._tmp_dir.name) / "test_history.db"
        server.init_db()
        server.app.config["TESTING"] = True
        self.client = server.app.test_client()

    def tearDown(self):
        server.DB_PATH = self._orig_db_path
        self._tmp_dir.cleanup()

    def test_health_and_test_cases_endpoints(self):
        health = self.client.get("/health")
        self.assertEqual(health.status_code, 200)
        body = health.get_json()
        self.assertEqual(body["status"], "ok")
        self.assertGreaterEqual(body["agents"], 6)

        cases = self.client.get("/api/test-cases")
        self.assertEqual(cases.status_code, 200)
        self.assertTrue(cases.get_json()["success"])
        self.assertGreaterEqual(len(cases.get_json()["data"]), 4)

    def test_analyze_persists_history_stats_and_csv_export(self):
        payload = {
            "text": "URGENT: Verify your account immediately to avoid suspension!",
            "url": "http://paypa1-login.xyz/verify",
            "sender_email": "alert@paypa1-login.xyz",
            "transaction": {"amount": 0, "frequency": 0},
        }
        with patch("agents.orchestrator.DomainIntelligenceAgent.analyze", new=_mock_domain_signal):
            resp = self.client.post("/api/analyze", json=payload)

        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertIn("final_score", data["data"])

        history = self.client.get("/api/history").get_json()
        self.assertEqual(len(history["data"]), 1)

        stats = self.client.get("/api/stats").get_json()
        self.assertEqual(stats["data"]["total"], 1)

        export = self.client.get("/api/export")
        self.assertEqual(export.status_code, 200)
        self.assertIn("text/csv", export.content_type)
        self.assertIn("Timestamp,Score,Risk Level", export.get_data(as_text=True))

    def test_analyze_rejects_malformed_payloads_with_400(self):
        resp_empty = self.client.post("/api/analyze", data="not-json", content_type="application/json")
        self.assertEqual(resp_empty.status_code, 400)

        resp_bad_tx = self.client.post(
            "/api/analyze", json={"text": "hello", "transaction": {"amount": -50, "frequency": 1}}
        )
        self.assertEqual(resp_bad_tx.status_code, 400)

        with patch("agents.orchestrator.DomainIntelligenceAgent.analyze", new=_mock_domain_signal):
            resp_null_tx = self.client.post(
                "/api/analyze", json={"text": "Normal hello message", "transaction": None}
            )
        self.assertEqual(resp_null_tx.status_code, 200)


if __name__ == "__main__":
    unittest.main()
