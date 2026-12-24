import tempfile
import unittest
from pathlib import Path

from helix.storage.alerts import AlertMatch, AlertStore
from helix.storage.database import Database


class AlertStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp_dir.name) / "alerts.db")
        self.store = AlertStore(self.db)

    def tearDown(self):
        self.db.close()
        self.temp_dir.cleanup()

    def test_deduplicates_open_alerts_for_same_rule_and_unit(self):
        m1 = AlertMatch(
            rule_id="kernel.hardware",
            severity=3,
            title="Thermal Throttling",
            summary="CPU0 throttled",
            timestamp_us=1_000,
            unit="kernel",
        )
        m2 = AlertMatch(
            rule_id="kernel.hardware",
            severity=2,
            title="Thermal Throttling",
            summary="CPU0 critical temp",
            timestamp_us=2_000,
            unit="kernel",
        )

        id1, is_new1 = self.store.record_alert(m1)
        id2, is_new2 = self.store.record_alert(m2)

        self.assertTrue(is_new1)
        self.assertFalse(is_new2)
        self.assertEqual(id1, id2)

        alert = self.store.get_alert(id1)
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert["occurrence_count"], 2)
        self.assertEqual(alert["severity"], 2)
        self.assertEqual(alert["first_seen_us"], 1_000)
        self.assertEqual(alert["last_seen_us"], 2_000)

    def test_resolved_alert_creates_new_row_on_recurrence(self):
        match = AlertMatch(
            rule_id="journal.high_severity",
            severity=3,
            title="Error in nginx.service",
            summary="Worker crashed",
            timestamp_us=1_000,
            unit="nginx.service",
        )
        id1, _ = self.store.record_alert(match)
        self.assertTrue(self.store.update_status(id1, "resolved"))

        id2, is_new2 = self.store.record_alert(match)
        self.assertTrue(is_new2)
        self.assertNotEqual(id1, id2)
        self.assertEqual(
            self.store.get_status_counts(),
            {"open": 1, "resolved": 1},
        )

    def test_alert_match_validation(self):
        with self.assertRaises(ValueError):
            AlertMatch(rule_id="  ", severity=2, title="t", summary="s", timestamp_us=0)
        with self.assertRaises(ValueError):
            AlertMatch(rule_id="r", severity=8, title="t", summary="s", timestamp_us=0)
        with self.assertRaises(ValueError):
            AlertMatch(rule_id="r", severity=2, title="t", summary="s", timestamp_us=-1)

    def test_list_filters_validation_and_missing_updates(self):
        self.assertIsNone(self.store.get_alert(999))
        self.assertFalse(self.store.update_status(999, "resolved"))

        with self.assertRaises(ValueError):
            self.store.update_status(1, "invalid")
        with self.assertRaises(ValueError):
            self.store.list_alerts(status="invalid")
        with self.assertRaises(ValueError):
            self.store.list_alerts(limit=0)
        with self.assertRaises(ValueError):
            self.store.list_alerts(limit=1001)
        with self.assertRaises(ValueError):
            self.store.list_alerts(max_severity=8)
        with self.assertRaises(ValueError):
            self.store.list_alerts(max_severity=True)

        self.store.record_alert(AlertMatch(
            rule_id="r1", severity=1, title="t1", summary="s1",
            timestamp_us=1_000, unit="kernel",
        ))
        self.store.record_alert(AlertMatch(
            rule_id="r2", severity=4, title="t2", summary="s2",
            timestamp_us=2_000, unit="sshd.service",
        ))
        self.assertEqual(len(self.store.list_alerts(max_severity=2)), 1)
        self.assertEqual(len(self.store.list_alerts(unit="sshd.service")), 1)
        self.assertEqual(len(self.store.list_alerts(limit=1)), 1)

    def test_acknowledged_alert_creates_new_row_on_recurrence_and_preserves_sample_event_id(self):
        # Insert a real event row to satisfy FK on sample_event_id.
        from helix.core.events import SystemEvent
        self.db.store_event(SystemEvent(
            source="journald.system",
            event_type="journal.entry",
            timestamp_us=1_000,
            message="oom",
            journal_cursor="c-fk",
        ))

        m1 = AlertMatch(
            rule_id="r1", severity=3, title="t", summary="s1",
            timestamp_us=1_000, unit="kernel", sample_event_id=1,
        )
        m2 = AlertMatch(
            rule_id="r1", severity=3, title="t", summary="s2",
            timestamp_us=2_000, unit="kernel", sample_event_id=None,
        )
        id1, is_new1 = self.store.record_alert(m1)
        self.assertTrue(is_new1)
        id2, is_new2 = self.store.record_alert(m2)
        self.assertFalse(is_new2)
        self.assertEqual(id1, id2)
        alert = self.store.get_alert(id1)
        assert alert is not None
        self.assertEqual(alert["sample_event_id"], 1)

        self.assertTrue(self.store.update_status(id1, "acknowledged"))
        id3, is_new3 = self.store.record_alert(m1)
        self.assertTrue(is_new3)
        self.assertNotEqual(id1, id3)


if __name__ == "__main__":
    unittest.main()