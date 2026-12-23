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


if __name__ == "__main__":
    unittest.main()