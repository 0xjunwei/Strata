"""Background reviews must never publish jobs that did not start."""
import threading
import unittest
from unittest.mock import Mock, patch

from strata import jobs


class WorkerStart(unittest.TestCase):
    def test_refusal_can_be_retried_without_a_stale_token_or_result(self):
        reviews = jobs.Searches()
        operation = Mock(return_value={"complete": True})
        with patch.object(jobs, "threading") as threads:
            threads.Thread.side_effect = OSError("OMIT_DETAIL")
            with self.assertRaises(jobs.WorkerUnavailable) as refused:
                reviews.start("first", operation)
        self.assertNotIn("OMIT_", str(refused.exception))
        operation.assert_not_called()
        self.assertIsNone(reviews.state)
        self.assertIsNone(reviews.view)
        self.assertIsNone(reviews.job)
        self.assertIsNone(reviews.result)
        with self.assertRaises(ValueError):
            reviews.action("first", None, "cancel")
        self.assertEqual(self.complete(reviews, "first", operation), {"complete": True})
        operation.assert_called_once()

    def complete(self, reviews, view, operation):
        workers = []

        def start(**options):
            worker = launch(**options)
            workers.append(worker)
            return worker

        launch = jobs.start_worker
        with patch.object(jobs, "start_worker", start):
            entry = reviews.start(view, operation)
        self.assertEqual(entry["status"], "running")
        worker, = workers
        self.assertTrue(worker.daemon)
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(reviews.action(view, entry["job"], "status")["status"], "complete")
        return reviews.report(view, entry["job"])

    def test_rejected_replacement_preserves_only_the_previous_views_report(self):
        reviews = jobs.Searches()
        self.complete(reviews, "first", lambda **kwargs: "first report")
        original = reviews.job
        with patch.object(threading.Thread, "start", side_effect=RuntimeError):
            with self.assertRaises(jobs.WorkerUnavailable):
                reviews.start("second", lambda **kwargs: "never")
        self.assertEqual(reviews.report("first", original), "first report")
        with self.assertRaises(ValueError):
            reviews.report("second", original)
        result = self.complete(reviews, "second", lambda **kwargs: "second report")
        self.assertEqual(result, "second report")
        with self.assertRaises(ValueError):
            reviews.report("first", original)
