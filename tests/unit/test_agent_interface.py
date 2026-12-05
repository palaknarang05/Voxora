import unittest

from src.agent.interface import VoiceAgent


class _Good:
    name = "good"

    def decide(self, event, history):
        return ()


class _Bad:
    name = "bad"


class TestAgentInterface(unittest.TestCase):
    def test_conforming_agent_matches_protocol(self):
        self.assertIsInstance(_Good(), VoiceAgent)

    def test_object_without_decide_does_not(self):
        self.assertNotIsInstance(_Bad(), VoiceAgent)


if __name__ == "__main__":
    unittest.main()
