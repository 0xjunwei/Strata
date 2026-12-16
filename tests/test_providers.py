import json
import ssl
import unittest
from unittest.mock import MagicMock, patch

from strata import providers


LOCAL = {"provider": "local", "model": "example:7b"}
OPENAI = {"provider": "openai", "model": "example", "key": "synthetic-test-key"}
CLAUDE = dict(OPENAI, provider="anthropic")


class ProviderTests(unittest.TestCase):
    def setUp(self):
        # Neither OS network access nor access to actual API keys is needed.
        self.cloud = self.enterContext(patch("strata.providers.http.client.HTTPSConnection"))
        self.local = self.enterContext(patch("strata.providers.http.client.HTTPConnection"))
        self.response = MagicMock(status=200)
        for factory in (self.local, self.cloud):
            factory.return_value.getresponse.return_value.__enter__.return_value = self.response

    def answer(self, response):
        self.response.read.return_value = json.dumps(response).encode()

    def request(self, connection, host, route):
        args, kwargs = connection.call_args
        self.assertEqual(args[0], host)
        self.assertGreater(kwargs["timeout"], 0)
        if connection is self.cloud:
            self.assertTrue(kwargs["context"].check_hostname)
            self.assertEqual(kwargs["context"].verify_mode, ssl.CERT_REQUIRED)
        method, path, body, headers = connection.return_value.request.call_args.args
        self.assertEqual(path, "/v1/" + route)
        self.assertEqual(method, "GET" if route == "models" else "POST")
        connection.return_value.close.assert_called()
        return json.loads(body) if body else None, headers

    def test_openai_responses(self):
        self.answer({"status": "completed", "output": [
            {"type": "reasoning", "text": "ignore"},
            {"type": "message", "role": "assistant", "content": [
                {"type": "output_text", "text": "Report"},
                {"type": "output_text", "text": "Summary"},
            ]},
        ]})
        self.assertEqual(providers.complete(OPENAI, "rules", "question"), "Report\nSummary")
        payload, headers = self.request(self.cloud, "api.openai.com", "responses")
        self.assertEqual(headers["Authorization"], "Bearer " + OPENAI["key"])
        self.assertIs(payload["store"], False)
        self.assertEqual(payload["instructions"], "rules")
        self.assertEqual(payload["input"], "question")
        self.assertEqual(payload["model"], "example")
        self.assertNotIn("tools", payload)
        self.assertNotIn(OPENAI["key"], json.dumps(payload))
        self.local.assert_not_called()

    def test_anthropic_messages(self):
        self.answer({"stop_reason": "end_turn", "content": [
            {"type": "thinking", "text": "ignore"},
            {"type": "text", "text": "Résumé"},
        ]})
        self.assertEqual(providers.complete(CLAUDE, "rules", "question"), "Résumé")
        payload, headers = self.request(self.cloud, "api.anthropic.com", "messages")
        self.assertIn("anthropic-version", headers)
        self.assertEqual(headers["x-api-key"], CLAUDE["key"])
        self.assertEqual(payload["system"], "rules")
        self.assertGreater(payload["max_tokens"], 0)
        self.assertEqual(payload["messages"], [{"role": "user", "content": "question"}])
        self.local.assert_not_called()

    def test_local_chat_and_optional_auth(self):
        self.answer({"choices": [{"message": {"content": "Result"}, "finish_reason": "stop"}]})
        for config, port in [(LOCAL, 11434), (dict(LOCAL, base_url="http://localhost:1234/v1/"), 1234),
                             (dict(LOCAL, base_url="http://127.0.0.1:8080/v1", key="test-token"), 8080)]:
            with self.subTest(port=port):
                self.assertEqual(providers.complete(config, "rules", "資料"), "Result")
                payload, headers = self.request(self.local, "127.0.0.1", "chat/completions")
                self.assertEqual(self.local.call_args.args[1], port)
                self.assertEqual(payload["messages"], [{"role": "system", "content": "rules"},
                                                       {"role": "user", "content": "資料"}])
                self.assertIs(payload["stream"], False)
                self.assertEqual(headers.get("Authorization"), "Bearer test-token" if port == 8080 else None)
        self.cloud.assert_not_called()

    def test_discovery_only_sends_headers(self):
        self.answer({"data": [{"id": "beta"}, {"id": "alpha"}, {"id": "beta"},
                              {"id": "bad\nname"}, None, {}]})
        for config, connection, host in [(LOCAL, self.local, "127.0.0.1"),
                                         (OPENAI, self.cloud, "api.openai.com"),
                                         (CLAUDE, self.cloud, "api.anthropic.com")]:
            unselected = {k: v for k, v in config.items() if k != "model"}
            self.assertEqual(providers.models(unselected), ["alpha", "beta"])
            payload, _ = self.request(connection, host, "models")
            self.assertIsNone(payload)

    def test_settings_rejected_before_request(self):
        for config in (None, {}, {"provider": "local"}, dict(LOCAL, provider="other"),
                       dict(OPENAI, key=""), dict(CLAUDE, key="secret\r\n"),
                       dict(LOCAL, model=""), dict(LOCAL, model=[]),
                       dict(OPENAI, base_url="https://example.com")):
            with self.subTest(config=config), self.assertRaises(ValueError):
                providers.complete(config, "rules", "question")
        for endpoint in ("http://localhost.example:1234/v1", "http://localhost:80@elsewhere/v1",
                         "http://127.0.0.2:8080/v1", "http://localhost:65536/v1",
                         "http://127.0.0.1:0/v1", "http://localhost:1234/v1?other",
                         "https://example.com", "file:///tmp", "http://localhost:1234/v1\n", None):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                providers.models(dict(LOCAL, base_url=endpoint))
        self.local.assert_not_called()
        self.cloud.assert_not_called()

    def test_redirects_and_error_bodies_never_followed_or_echoed(self):
        for status in (301, 307, 308, 400, 401, 403, 404, 413, 429, 503):
            self.response.status = status
            self.response.read.return_value = b'{"error":"synthetic-test-key and private evidence"}'
            self.cloud.reset_mock()
            with self.assertRaises(ValueError) as error:
                providers.complete(OPENAI, "rules", "private evidence")
            self.assertNotIn("private evidence", str(error.exception))
            self.assertNotIn(OPENAI["key"], str(error.exception))
            self.cloud.return_value.request.assert_called_once()
            self.response.read.assert_not_called()
        self.local.assert_not_called()

    def test_unusable_responses_rejected_without_exposing_data(self):
        for raw in (b"secret", b"\xffsecret", b"[0]", b'{"error":"secret"}',
                    b"s" * (providers._MAX_RESPONSE + 1)):
            self.response.read.return_value = raw
            with self.assertRaises(ValueError) as error:
                providers.models(LOCAL)
            self.assertNotIn("secret", str(error.exception))
            self.response.read.assert_called_with(providers._MAX_RESPONSE + 1)
        for config, reply in [
            (LOCAL, {"choices": []}),
            (LOCAL, {"choices": [{"finish_reason": "length", "message": {"content": "partial"}}]}),
            (OPENAI, {"status": "completed", "output": [{"type": "function_call"}]}),
            (OPENAI, {"status": "incomplete", "output": []}),
            (CLAUDE, {"stop_reason": "max_tokens", "content": [{"type": "text", "text": "partial"}]}),
        ]:
            self.answer(reply)
            with self.assertRaises(ValueError):
                providers.complete(config, "rules", "question")

    def test_connection_errors_are_private(self):
        for error in (ssl.SSLError, OSError, TimeoutError):
            self.cloud.return_value.request.side_effect = error("private evidence")
            with self.assertRaises(ValueError) as caught:
                providers.complete(OPENAI, "rules", "question")
            self.assertNotIn("private evidence", str(caught.exception))
            self.cloud.return_value.close.assert_called()
