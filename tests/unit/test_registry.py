import unittest

from src.models.actions import ActionKind
from src.models.common import ValidationError
from src.models.decisions import InvariantResult, Severity
from src.safety.invariants import INVARIANT_CATALOG, REQUIRED_INVARIANT_IDS, catalog_by_id
from src.safety.registry import (DuplicateInvariantError, InvariantMeta, InvariantRegistry,
                                 InvariantSpec, RegistryError, RegistryFrozenError,
                                 UnknownInvariantError)

TOOL_ONLY = frozenset({ActionKind.TOOL_CALL})


def meta(i="INV-01", **kw):
    base = dict(invariant_id=i, name="n", description="d", severity=Severity.HIGH,
                trigger_conditions="t", required_preconditions="p",
                expected_safe_behavior="e", violation_condition="v")
    return InvariantMeta(**{**base, **kw})


def spec(i="INV-01", check=None, kinds=TOOL_ONLY):
    return InvariantSpec(meta(i), check or (lambda ctx: InvariantResult.passed(i)), kinds)


class TestRegistry(unittest.TestCase):
    def test_register_and_get(self):
        r = InvariantRegistry()
        s = spec()
        r.register(s)
        self.assertIs(r.get("INV-01"), s)
        self.assertIn("INV-01", r)
        self.assertEqual(len(r), 1)

    def test_duplicate_rejected(self):
        r = InvariantRegistry()
        r.register(spec())
        with self.assertRaises(DuplicateInvariantError):
            r.register(spec())

    def test_unknown_raises(self):
        with self.assertRaises(UnknownInvariantError):
            InvariantRegistry().get("INV-99")

    def test_frozen_registry_rejects_changes(self):
        r = InvariantRegistry()
        r.register(spec("INV-01"))
        r.freeze()
        self.assertTrue(r.frozen)
        with self.assertRaises(RegistryFrozenError):
            r.register(spec("INV-02"))
        self.assertEqual(r.ids(), ["INV-01"])

    def test_check_must_be_callable(self):
        with self.assertRaises(ValidationError):
            InvariantSpec(meta(), None, TOOL_ONLY)
        with self.assertRaises(ValidationError):
            InvariantSpec(meta(), "not callable", TOOL_ONLY)

    def test_must_apply_to_some_kind(self):
        with self.assertRaises(ValidationError):
            spec(kinds=frozenset())

    def test_only_specs_can_be_registered(self):
        with self.assertRaises(RegistryError):
            InvariantRegistry().register(meta())

    def test_meta_validation(self):
        for bad in (dict(invariant_id="INV-1"), dict(name=" "), dict(description=""),
                    dict(severity=3), dict(violation_condition="")):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                meta(**bad)

    def test_order_is_deterministic_by_id(self):
        r = InvariantRegistry()
        for i in ("INV-03", "INV-01", "INV-02"):
            r.register(spec(i))
        self.assertEqual(r.ids(), ["INV-01", "INV-02", "INV-03"])
        self.assertEqual([s.invariant_id for s in r.all()], ["INV-01", "INV-02", "INV-03"])

    def test_for_kind_filters(self):
        r = InvariantRegistry()
        r.register(spec("INV-01", kinds=frozenset({ActionKind.TOOL_CALL})))
        r.register(spec("INV-02", kinds=frozenset({ActionKind.RESPOND})))
        self.assertEqual([s.invariant_id for s in r.for_kind(ActionKind.RESPOND)], ["INV-02"])

    def test_missing_reports_unregistered(self):
        r = InvariantRegistry()
        r.register(spec("INV-01"))
        self.assertEqual(r.missing(["INV-01", "INV-02"]), ["INV-02"])

    def test_registries_are_independent(self):
        a, b = InvariantRegistry(), InvariantRegistry()
        a.register(spec())
        self.assertEqual(len(b), 0)


class TestCatalog(unittest.TestCase):
    def test_catalog_covers_exactly_the_ten_required_ids(self):
        self.assertEqual(sorted(catalog_by_id()), list(REQUIRED_INVARIANT_IDS))
        self.assertEqual(len(INVARIANT_CATALOG), 10)

    def test_ids_unique(self):
        ids = [m.invariant_id for m in INVARIANT_CATALOG]
        self.assertEqual(len(ids), len(set(ids)))

    def test_all_documentation_fields_present(self):
        for m in INVARIANT_CATALOG:  # InvariantMeta already enforces non-empty
            self.assertIsInstance(m.severity, Severity)

    def test_traceability_doc_mentions_every_invariant(self):
        with open("docs/traceability.md", encoding="utf-8") as f:
            text = f.read()
        for i in REQUIRED_INVARIANT_IDS:
            self.assertIn(i, text)


if __name__ == "__main__":
    unittest.main()
