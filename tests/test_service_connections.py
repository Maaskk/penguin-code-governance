from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi import HTTPException

import service_connections as vendor
import store


class ServiceConnections(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.object(store, "DB", Path(directory) / "test.sqlite"))
        self.mapping = vendor.DojoMapping(
            id="java-pmd", repo="example/java", product_type=1,
            product=2, engagement=3, test=4, publishers=["reviewer"],
        )
        self.origin = "https://dojo.example.test"
        self.target = vendor.target_key(self.origin, self.mapping)

    def test_simultaneous_same_preview_has_one_sender(self):
        plan = "1" * 64
        def send(index):
            return vendor.new_reservation("defectdojo", self.mapping, self.target, plan, f"user{index}")
        with ThreadPoolExecutor(max_workers=6) as workers:
            results = list(workers.map(send, range(6)))
        self.assertEqual(sum(eligible for _, eligible in results), 1)
        self.assertEqual(len({result["id"] for result, _ in results}), 1)
        with self.assertRaises(HTTPException) as blocked:
            vendor.new_reservation("defectdojo", self.mapping, self.target, "2" * 64, "reviewer")
        self.assertEqual(blocked.exception.status_code, 409)

    def test_expired_dispatch_becomes_uncertain_and_cannot_send_again(self):
        with patch.object(vendor.time, "time", return_value=1000):
            before, send = vendor.new_reservation("defectdojo", self.mapping, self.target, "1" * 64, "reviewer")
        self.assertTrue(send)
        with patch.object(vendor.time, "time", return_value=1200):
            after, resend = vendor.new_reservation("defectdojo", self.mapping, self.target, "1" * 64, "reviewer")
        self.assertFalse(resend)
        self.assertEqual(after, {"id":before["id"], "state":"uncertain"})

    def test_operation_history_filters_by_repository_and_discards_poll_token(self):
        result, _ = vendor.new_reservation("defectdojo", self.mapping, self.target, "1" * 64, "reviewer")
        vendor.save(result["id"], "dispatching", "processing",
                    {"token":"private-upstream", "poll_deadline":900,"previous_import":"old", "components":3})
        for repos, expected in ((["example/java"], True), ([], False), (["example/other"], False)):
            context = store.repo_scope.set(repos)
            try:
                rows = vendor.list_operations("defectdojo", 0)
            finally:
                store.repo_scope.reset(context)
            self.assertEqual(bool(rows), expected)
            if expected:
                self.assertEqual(rows[0]["components"], 3)
                self.assertNotIn("private-upstream", json.dumps(rows))

    def test_connection_only_advertises_scoped_publication_grant(self):
        config = vendor.Dojo(origin=self.origin, label="Example", mappings=[self.mapping])
        for repos, user, token, expected in (
            (["example/java"], "reviewer", "token", ["java-pmd"]),
            (["example/java"], "viewer", "token", []),
            (["example/other"], "reviewer", "token", []),
            (["example/java"], "reviewer", None, []),
        ):
            with self.subTest(repos=repos, user=user, configured=token is not None):
                scope = store.repo_scope.set(repos)
                try:
                    with patch.object(vendor, "connection_state", return_value=(config, token, "API v2")):
                        result = vendor.connection_data("defectdojo", user)
                finally:
                    store.repo_scope.reset(scope)
                self.assertEqual(result["publishable_mappings"], expected)

    def test_prohibits_unprotected_remote_and_non_origin_urls(self):
        for origin in ("http://example.test", "https://user@example.test", "https://example.test/export", "https://example.test?a=1"):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                vendor.Vendor(vendor.Destination(origin=origin, label="Example"), "example-private-token", "defectdojo")
        service = vendor.Vendor(vendor.Destination(origin="https://example.test", label="Example"), "example-private-token", "defectdojo")
        self.assertEqual(service.origin, "https://example.test")
        self.assertIsNone(vendor.NoRedirect().redirect_request(None, None, 307, "", {}, "https://other.test"))
