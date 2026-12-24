import json
import unittest
from unittest.mock import Mock

from benchmark.classroom_advisor import DIGEST, MODEL, QUESTIONS, advise


class AdvisorTest(unittest.TestCase):
    def setUp(self):
        self.review = {"decision": "deferred", "priority": "error",
                       "evidence": [{"severity": "warning", "file": "private.java"}, {"severity": "error"}],
                       "asvs": [{"status": "insufficient_evidence"}]}
        self.tags = {"models": [{"name": MODEL, "digest": DIGEST}]}

    def answer(self, choice):
        return {"model": MODEL, "done": True, "done_reason": "stop", "eval_count": 10,
                "response": json.dumps({"choice": choice})}

    def test_second_role_only_receives_selected_view_and_feedback(self):
        for view, options in QUESTIONS.items():
            action = next(iter(options))
            send = Mock(side_effect=[self.tags, self.answer(view), self.answer(action)])
            review = self.review
            if view == "provenance":
                review = dict(review, asvs=[], artifacts={"a": "1", "b": "2"})
            result = advise(review, send)
            self.assertEqual(result["model_requests"], 2)
            self.assertEqual(result["question"], options[action])
            prompt = send.call_args.args[1]["prompt"]
            self.assertIn("reports" if view == "provenance" else view, prompt)
            self.assertIn("deferred", prompt)
            self.assertNotIn("private.java", str(send.call_args_list))
            self.assertNotIn("warning" if view == "coverage" else "insufficient_evidence", prompt)

    def test_wrong_model_or_invalid_action_stops(self):
        for responses in ([{"models": []}], [self.tags, self.answer("overwrite")],
                          [self.tags, self.answer("coverage"), self.answer("retain_both")]):
            with self.assertRaises(ValueError):
                advise(self.review, Mock(side_effect=responses))
