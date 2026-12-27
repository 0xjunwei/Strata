"""Exercise the printable report with synthetic comparisons and adversarial text."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import connection_report, connections
from tests.test_connections import ACCOUNT, CLIENT, SERVER, rdp, winrm, write_case
from tests.test_report import Document


class ConnectionReportTests(unittest.TestCase):
    def compare(self, client, server):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            return connections.compare(write_case(root / "left.sqlite", CLIENT, client),
                                       write_case(root / "right.sqlite", SERVER, server))

    def render(self, data):
        # The comparison databases have already been closed and removed.
        html = connection_report.render(data).decode("utf-8")
        parsed = Document(html)
        ids, links = [], []
        for tag, attrs in parsed.tags:
            self.assertNotIn(tag, {"script", "iframe", "img", "object", "form", "base", "link"})
            for key, value in attrs:
                self.assertFalse(key.startswith("on") or key in {"src", "action", "srcdoc"})
                if key == "href":
                    self.assertEqual(tag, "a")
                    self.assertTrue(value.startswith("#"))
                    links.append(value[1:])
                elif key == "id":
                    ids.append(value)
        self.assertEqual(len(set(ids)), len(ids))
        self.assertFalse(set(links) - set(ids))
        self.assertIn("default-src 'none'", html)
        self.assertIn("@media print", html)
        return html

    def test_rdp_account_support_is_visible_in_index_and_explanation(self):
        data = self.compare(*rdp())
        html = self.render(data)
        self.assertIn("1149 · Domain conflict", html)
        self.assertIn("cannot corroborate the session account", html)
        self.assertNotIn("1149 ·", self.render(self.compare(*winrm())))

    def test_signed_delta_and_evtx_verification_fields(self):
        for fixture, delta in ((rdp, "-500.000 ms"), (winrm, "+1250.000 ms")):
            with self.subTest(protocol=fixture.__name__):
                data = self.compare(*fixture())
                match, = data["matches"]
                data["exported_utc"] = "2026-01-02T10:45:00Z"
                html = self.render(data)
                self.assertIn(delta, html)
                self.assertIn("±3 s", html)
                self.assertIn(ACCOUNT, html)
                self.assertIn(data["exported_utc"], html)
                self.assertIn('href="#pair-1"', html)
                self.assertEqual(html.count("Time anchor"), 2)
                self.assertIn("No unmatched client anchors.", html)
                self.assertIn("SHA-256 unavailable", html)
                for row in match["client"] + match["server"]:
                    self.assertIn(f"EVTX record {row['record']} · Case row {row['id']}", html)
                    for key in ("time", "provider", "computer", "source", "role"):
                        self.assertIn(row[key], html)
                    for key, value in row["fields"].items():
                        self.assertIn(key, html)
                        self.assertIn(str(value), html)
                if fixture is winrm:
                    self.assertIn("Server IP unavailable", html)

    def test_citations_preserve_side_path_and_digest(self):
        data = self.compare(*rdp())
        pair, = data["matches"]
        for row in pair["client"] + pair["server"]:
            row.update(source="Shared.evtx", sha256="a" * 64)
        pair["server"][-1]["sha256"] = "b" * 64
        html = self.render(data)
        self.assertEqual(html.count('class="source"'), 3)
        self.assertEqual(html.count('href="#source-1"'), len(pair["client"]))
        self.assertEqual(html.count('href="#source-2"'), len(pair["server"]) - 1)
        self.assertEqual(html.count('href="#source-3"'), 1)
        self.assertEqual(html.count("a" * 64), 2)
        self.assertEqual(html.count("b" * 64), 1)

    def test_ambiguity_and_unmatched_events_keep_their_own_citations(self):
        client, server = winrm()
        server[88] = dict(server[43], time="2025-03-04T12:00:00.1000000Z")
        data = self.compare(client, server)
        entry, = data["unmatched"]
        html = self.render(data)
        self.assertIn("Ambiguous", html)
        self.assertIn(", ".join(str(i) for i in entry["candidate_ids"]), html)
        self.assertIn("EVTX record 5032 · Case row 32", html)
        self.assertIn("Provider creation recorded after the shell", html)
        for row in server:
            self.assertEqual(html.count(f"EVTX record {row + 5000} · Case row {row}"), 1)
        entry["candidates"][0]["conflict"] = "<img>"
        self.assertIn("&lt;img&gt;", self.render(data))
        self.assertIn('href="#source-1"', html)
        self.assertNotIn('href="#pair-', html)
        self.assertIn("Insufficient corroboration", self.render(self.compare(client, {})))
        empty = self.render(self.compare({}, {}))
        self.assertIn("No source files cited.", empty)
        self.assertIn("No mutually unique pair", empty)

    def test_untrusted_strings_cannot_change_the_document_structure(self):
        data = self.compare(*winrm())
        pair, = data["matches"]
        record = pair["client"][0]
        record["fields"] = {"key": "value"}
        record["sha256"] = "d" * 64
        baseline = Document(self.render(data))
        attack = '</a><script>bad()</script><img src="file:///tmp/file"><a href="https://example.org">'
        data.update(strata=attack, limits=attack)
        data["server"]["title"] = attack
        pair.update(account=attack, client_host=attack, outcome=attack, basis=attack, protocol=attack)
        record.update(fields={attack: attack}, sha256=attack, source=attack, role=attack,
                      record=attack, computer=attack, provider="host\u202eX\u0000")
        parsed = Document(self.render(data))
        self.assertEqual(parsed.tags, baseline.tags)
        self.assertIn(attack, parsed.words)
        self.assertIn(r"host\u202eX\u0000", "".join(parsed.words))
