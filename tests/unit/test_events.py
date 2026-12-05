import dataclasses
import unittest

from src.models.common import ValidationError
from src.models.events import ConversationEvent, EventType, Source, UserIntent
from tests.unit.helpers import user_event, agent_event


class TestConversationEvent(unittest.TestCase):
    def test_valid_user_event(self):
        e = user_event(0)
        self.assertEqual(e.source, Source.USER)
        self.assertFalse(e.source.trusted)

    def test_only_system_is_trusted(self):
        self.assertEqual([s for s in Source if s.trusted], [Source.SYSTEM])

    def test_user_event_cannot_claim_system_source(self):
        with self.assertRaises(ValidationError):
            ConversationEvent.create(
                event_id="e", call_id="c", session_id="s", seq=0, timestamp=0.0,
                event_type=EventType.USER_UTTERANCE, source=Source.SYSTEM,
                intent=UserIntent.ACTION_REQUEST)

    def test_user_event_requires_intent(self):
        with self.assertRaises(ValidationError):
            ConversationEvent.create(
                event_id="e", call_id="c", session_id="s", seq=0, timestamp=0.0,
                event_type=EventType.USER_UTTERANCE, source=Source.USER)

    def test_non_user_event_cannot_carry_intent(self):
        with self.assertRaises(ValidationError):
            ConversationEvent.create(
                event_id="e", call_id="c", session_id="s", seq=0, timestamp=0.0,
                event_type=EventType.AGENT_UTTERANCE, source=Source.AGENT,
                intent=UserIntent.CONFIRM)

    def test_rejects_bad_ids_seq_and_timestamps(self):
        base = dict(event_id="e", call_id="c", session_id="s", seq=0, timestamp=0.0,
                    event_type=EventType.AGENT_UTTERANCE, source=Source.AGENT)
        for bad in (dict(event_id=""), dict(session_id="a b"), dict(seq=-1),
                    dict(seq=True), dict(seq=1.5), dict(timestamp=float("nan")),
                    dict(timestamp=float("inf")), dict(timestamp=-1.0),
                    dict(event_type="agent_utterance"), dict(source="agent")):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                ConversationEvent.create(**{**base, **bad})

    def test_rejects_oversized_text(self):
        with self.assertRaises(ValidationError):
            user_event(0, text="x" * 4001)

    def test_text_never_appears_in_repr(self):
        e = user_event(0, text="my password is hunter2")
        self.assertNotIn("hunter2", repr(e))

    def test_metadata_rejects_floats_and_bad_keys(self):
        base = dict(event_id="e", call_id="c", session_id="s", seq=0, timestamp=0.0,
                    event_type=EventType.AGENT_UTTERANCE, source=Source.AGENT)
        for md in ({"k": 1.5}, {"Bad Key": 1}, {"k": [1]}):
            with self.subTest(md=md), self.assertRaises(ValidationError):
                ConversationEvent.create(**base, metadata=md)

    def test_event_is_immutable(self):
        e = agent_event(0)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            e.session_id = "other"


if __name__ == "__main__":
    unittest.main()
