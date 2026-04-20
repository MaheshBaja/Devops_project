"""
tests/test_ids.py
-----------------
Basic unit and integration tests for the AI Mini IDS.
"""

import pytest
from app.log_parser import parse_log_line, parse_log_text
from app.model import detect_anomalies, train_model, _generate_seed_logs


# ── Log Parser Tests ──────────────────────────────────────────────────────────

class TestLogParser:
    VALID_LINE = (
        '203.0.113.5 - frank [10/Apr/2024:13:55:36 +0000] '
        '"GET /index.html HTTP/1.1" 200 2326 "-" "Mozilla/5.0"'
    )

    def test_valid_line_parsed(self):
        result = parse_log_line(self.VALID_LINE)
        assert result is not None
        assert result["ip"] == "203.0.113.5"
        assert result["status"] == 200
        assert result["method"] == "GET"
        assert result["path"] == "/index.html"
        assert result["size"] == 2326

    def test_invalid_line_returns_none(self):
        assert parse_log_line("this is not a log line") is None
        assert parse_log_line("") is None

    def test_parse_multiple_lines(self):
        text = "\n".join([self.VALID_LINE] * 5 + ["garbage line"])
        results = parse_log_text(text)
        assert len(results) == 5

    def test_404_status_parsed(self):
        line = (
            '10.0.0.1 - - [10/Apr/2024:09:00:00 +0000] '
            '"GET /missing HTTP/1.1" 404 0 "-" "curl/7"'
        )
        r = parse_log_line(line)
        assert r["status"] == 404

    def test_timestamp_extracted(self):
        r = parse_log_line(self.VALID_LINE)
        assert "T" in r["timestamp"]   # ISO 8601
        assert r["hour"] == 13


# ── Model Tests ────────────────────────────────────────────────────────────────

class TestModel:
    def _make_logs(self, n=50):
        from app.log_parser import parse_log_line
        line_tpl = (
            '192.168.1.{i} - - [10/Apr/2024:09:00:00 +0000] '
            '"GET /page HTTP/1.1" {status} 1000 "-" "Mozilla/5.0"'
        )
        logs = []
        for i in range(n):
            status = 200 if i % 10 != 0 else 500
            parsed = parse_log_line(line_tpl.format(i=i % 200 + 1, status=status))
            if parsed:
                logs.append(parsed)
        return logs

    def test_train_model(self):
        logs = _generate_seed_logs(100)
        model = train_model(logs)
        assert model is not None

    def test_detect_returns_list(self):
        logs = self._make_logs(50)
        model = train_model(_generate_seed_logs(200))
        anomalies = detect_anomalies(logs, model)
        assert isinstance(anomalies, list)

    def test_anomaly_has_required_fields(self):
        logs = self._make_logs(50)
        model = train_model(_generate_seed_logs(200))
        anomalies = detect_anomalies(logs, model)
        for a in anomalies:
            assert "ip" in a
            assert "anomaly_score" in a
            assert "anomaly_reason" in a

    def test_empty_logs_returns_empty(self):
        model = train_model(_generate_seed_logs(100))
        result = detect_anomalies([], model)
        assert result == []

    def test_too_few_logs_raises(self):
        with pytest.raises(ValueError):
            train_model([{"ip": "1.2.3.4", "status": 200}])


# ── Seed data test ────────────────────────────────────────────────────────────

def test_seed_logs_generated():
    logs = _generate_seed_logs(100)
    assert len(logs) == 100
    assert all("ip" in l and "status" in l for l in logs)
