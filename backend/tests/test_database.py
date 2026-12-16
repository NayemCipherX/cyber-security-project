import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import database


@pytest.fixture()
def isolated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "cybershield-test.db")
    database.init_db()
    yield


def make_event(is_attack=True):
    return database.save_event(
        "Test network event",
        "TEST-ATTACK" if is_attack else "BENIGN",
        is_attack,
        "High" if is_attack else "Info",
        "Unit Test"
    )


def test_event_and_statistics(isolated_db):
    make_event(True)
    make_event(False)
    assert database.get_statistics() == {
        "total_events": 2, "attacks_detected": 1, "benign_events": 1
    }


def test_alert_status_lifecycle(isolated_db):
    event_id = make_event(True)
    alert, error = database.set_alert_status(event_id, "ACKNOWLEDGED", "Reviewed")
    assert error is None
    assert alert["status"] == "ACKNOWLEDGED"
    assert database.get_alerts()[0]["alert_note"] == "Reviewed"
    alert, error = database.set_alert_status(event_id, "RESOLVED", "Closed")
    assert error is None and alert["status"] == "RESOLVED"
    alert, error = database.set_alert_status(event_id, "OPEN")
    assert error is None and alert["status"] == "OPEN"


def test_alert_requires_attack_event(isolated_db):
    event_id = make_event(False)
    alert, error = database.set_alert_status(event_id, "ACKNOWLEDGED")
    assert alert is None and error == "event_not_attack"


def test_prevention_transitions_and_rejects_benign(isolated_db):
    attack_id = make_event(True)
    action, error = database.create_prevention_action(attack_id, "Unit test")
    assert error is None and action["status"] == "PENDING"
    action, error = database.update_prevention_action(action["id"], "PENDING", "SIMULATED_BLOCKED")
    assert error is None and action["status"] == "SIMULATED_BLOCKED"
    action, error = database.update_prevention_action(action["id"], "PENDING", "ROLLED_BACK")
    assert error == "invalid_transition" and action["status"] == "SIMULATED_BLOCKED"
    action, error = database.update_prevention_action(action["id"], "SIMULATED_BLOCKED", "ROLLED_BACK")
    assert error is None and action["status"] == "ROLLED_BACK"
    benign_id = make_event(False)
    action, error = database.create_prevention_action(benign_id, "Should fail")
    assert action is None and error == "event_not_attack"


def test_analytics_empty_and_counts(isolated_db):
    empty = database.get_analytics(7)
    assert len(empty["days"]) == 7
    assert sum(day["total"] for day in empty["days"]) == 0
    make_event(True)
    make_event(False)
    report = database.get_analytics(7)
    assert sum(day["total"] for day in report["days"]) == 2
    assert report["class_distribution"][0]["total"] >= 1


def test_clear_events_cleans_dependent_rows(isolated_db):
    event_id = make_event(True)
    database.set_alert_status(event_id, "ACKNOWLEDGED")
    database.create_prevention_action(event_id, "Clear test")
    database.clear_events()
    assert database.get_events() == []
    assert database.get_alerts() == []
    assert database.get_prevention_actions() == []
