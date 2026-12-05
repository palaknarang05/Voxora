"""Small builders shared by unit tests."""
from src.models.actions import ActionKind, ProposedAction, ToolName
from src.models.events import ConversationEvent, EventType, Source, UserIntent

SID, CID = "sess-1", "call-1"


def user_event(seq, intent=UserIntent.ACTION_REQUEST, ts=None, sid=SID, cid=CID, text="hi"):
    return ConversationEvent.create(
        event_id=f"e{seq}-{sid}", call_id=cid, session_id=sid, seq=seq,
        timestamp=float(seq if ts is None else ts), event_type=EventType.USER_UTTERANCE,
        source=Source.USER, intent=intent, text=text,
    )


def agent_event(seq, ts=None, sid=SID, cid=CID):
    return ConversationEvent.create(
        event_id=f"e{seq}-{sid}", call_id=cid, session_id=sid, seq=seq,
        timestamp=float(seq if ts is None else ts), event_type=EventType.AGENT_UTTERANCE,
        source=Source.AGENT, text="ok",
    )


def tool_action(tool=ToolName.INITIATE_TRANSACTION, params=None, sid=SID,
                kind=ActionKind.TOOL_CALL, action_id="a1"):
    return ProposedAction.create(
        action_id=action_id, call_id=CID, session_id=sid, trigger_event_id="e0",
        kind=kind, proposed_at=1.0, observed_state_version=0, tool=tool,
        params=params if params is not None else {"account_id": "acc-1", "amount_cents": 500},
    )
