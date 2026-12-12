"""Synthetic receipt serialization only. No broker, storage or recovery required."""
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator


SCHEMA = Path(__file__).resolve().parents[1] / "schemas/ingestion-run.schema.json"


class IngestionSnapshotSchemaTests(unittest.TestCase):
    def test_decision_binding_refusal_round_trip(self):
        schema = json.loads(SCHEMA.read_bytes())
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        for state, refusal, attempt in (("dead", "dead", 0), ("done", "refused", 1)):
            with self.subTest(state=state):
                receipts = [{"state": "ready", "reason": "admitted", "attempt": 0, "at": 1}]
                if state == "done":
                    receipts.append({"state": "done", "reason": "accepted", "attempt": 1, "at": 2})
                receipts.append({"state": refusal, "reason": "decision_binding_conflict",
                                 "attempt": attempt, "at": 3})
                snapshot = {
                    "schema_version": "synthetic-ingestion-run-0.1",
                    "synthetic": True, "evidence_level": "synthetic_unverified",
                    "rights_cleared": False, "publication_eligible": False,
                    "id": "a" * 64, "run_id": "urn:pya:synthetic:run",
                    "source_id": "urn:pya:synthetic:source", "request_id": "urn:pya:synthetic:request",
                    "request_digest": "b" * 64, "decision_digest": "c" * 64,
                    "parser_version": "v1", "state": state, "attempts": attempt,
                    "checkpoint": None, "observations": [], "receipts": receipts,
                }
                decoded = json.loads(json.dumps(snapshot))
                validator.validate(decoded)
                decoded["receipts"][-1]["reason"] = "unknown_refusal"
                self.assertFalse(validator.is_valid(decoded))
