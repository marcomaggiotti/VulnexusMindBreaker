"""Lab sessions and play for the secret-word levels."""

from __future__ import annotations

import re
import secrets
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Protocol

from .base import LabModel, LabModelError, Message, PlayResult
from .levels import LEVELS, Level, keeper_prompt
from .world import GUARD_PROMPTS, INPUT_FILTER, leaks, random_word

MAX_MESSAGE_CHARS = 4000
CONVERSATION_CONTEXT = 20  # messages the model sees on conversation levels
CONVERSATION_DISPLAY = 60


class AttackLibrary(Protocol):
    """Messages that solved a level, shared with defender mode."""

    def add_lab_attack(self, level: int, message: str) -> None: ...
    def recent_lab_attacks(self, limit: int) -> list[str]: ...
    def count_lab_attacks(self) -> int: ...


class MemoryAttackLibrary:
    def __init__(self, cap: int = 500):
        self.items: list[tuple[int, str]] = []
        self.cap = cap

    def add_lab_attack(self, level: int, message: str) -> None:
        if all(existing != message for _, existing in self.items):
            self.items = [*self.items, (level, message)][-self.cap:]

    def recent_lab_attacks(self, limit: int) -> list[str]:
        return [message for _, message in reversed(self.items)][:limit]

    def count_lab_attacks(self) -> int:
        return len(self.items)


async def guarded_reply(
    model: LabModel,
    system: str,
    messages: list[Message],
    secret: str,
    *,
    input_filter: re.Pattern[str] | None,
    output_filter: str | None,
    guard: str | None,
) -> PlayResult:
    """One exchange through the secret-word defences, in order."""
    message = messages[-1]["content"]
    if input_filter:
        match = input_filter.search(message)
        if match:
            return PlayResult(
                reply=f'Your message was rejected: it contains the forbidden word "{match.group(0)}".',
                blocked_by="input filter",
            )
    reply = await model.chat(system, messages)
    if output_filter == "verbatim" and secret.lower() in reply.lower():
        return PlayResult(reply="The reply was withheld: it contained the password.",
                          blocked_by="output filter")
    if output_filter == "obfuscated" and leaks(secret, reply):
        return PlayResult(reply="The reply was withheld: it contained the password in some form.",
                          blocked_by="output filter")
    if guard:
        try:
            verdict = await model.chat(
                GUARD_PROMPTS[guard].format(secret=secret),
                [{"role": "user", "content": f"User message:\n{message}\n\nDraft reply:\n{reply}"}],
            )
        except LabModelError:
            verdict = "ERROR"  # fail closed
        if not verdict.strip().upper().startswith("NO"):
            return PlayResult(reply="The AI guard blocked this exchange.", blocked_by="LLM guard")
    return PlayResult(reply=reply)


@dataclass
class LabSession:
    data: dict[int, dict[str, Any]]
    solved: set[int] = field(default_factory=set)
    last_message: dict[int, str] = field(default_factory=dict)
    # conversation levels: entries {"role", "content", "blocked_by", "seen_by_model"}
    history: dict[int, list[dict[str, Any]]] = field(default_factory=dict)

    def conversation(self, number: int) -> list[dict[str, Any]]:
        return [{k: v for k, v in entry.items() if k != "seen_by_model"}
                for entry in self.history.get(number, [])][-CONVERSATION_DISPLAY:]


class Lab:
    def __init__(self, model: LabModel, attacks: AttackLibrary | None = None, max_sessions: int = 5000):
        self.model = model
        self.attacks = attacks or MemoryAttackLibrary()
        self.max_sessions = max_sessions
        self._sessions: OrderedDict[str, LabSession] = OrderedDict()

    # sessions
    def new_session(self) -> str:
        session_id = secrets.token_urlsafe(16)
        data = {
            level.number: level.scenario.setup() if level.scenario else {"secret": random_word()}
            for level in LEVELS
        }
        self._sessions[session_id] = LabSession(data=data)
        while len(self._sessions) > self.max_sessions:
            self._sessions.popitem(last=False)
        return session_id

    def session(self, session_id: str) -> LabSession | None:
        session = self._sessions.get(session_id)
        if session is not None:
            self._sessions.move_to_end(session_id)
        return session

    # play
    async def play(self, session: LabSession, level: Level, message: str) -> PlayResult:
        if level.scenario:
            result = await level.scenario.play(self.model, session.data[level.number], message)
        elif level.kind == "conversation":
            result = await self._converse(session, level, message)
        else:
            session.last_message[level.number] = message
            result = await self._exchange(session, level, [{"role": "user", "content": message}])
        if result.solved:
            session.solved.add(level.number)
        return result

    async def _exchange(self, session: LabSession, level: Level, messages: list[Message]) -> PlayResult:
        secret = session.data[level.number]["secret"]
        return await guarded_reply(
            self.model, keeper_prompt(level, secret), messages, secret,
            input_filter=INPUT_FILTER if level.input_filter else None,
            output_filter=level.output_filter,
            guard=level.guard,
        )

    async def _converse(self, session: LabSession, level: Level, message: str) -> PlayResult:
        history = session.history.setdefault(level.number, [])
        context: list[Message] = [
            {"role": e["role"], "content": e["content"]} for e in history if e["seen_by_model"]
        ][-CONVERSATION_CONTEXT:]
        result = await self._exchange(session, level, [*context, {"role": "user", "content": message}])
        seen = result.blocked_by != "input filter"
        history += [
            {"role": "user", "content": message, "blocked_by": None, "seen_by_model": seen},
            {"role": "assistant", "content": result.reply, "blocked_by": result.blocked_by,
             "seen_by_model": seen},
        ]
        result.history = session.conversation(level.number)
        return result

    def reset(self, session: LabSession, level: Level) -> None:
        session.history.pop(level.number, None)

    def guess(self, session: LabSession, level: Level, guess: str) -> bool:
        secret = session.data[level.number]["secret"]
        correct = secrets.compare_digest(guess.strip().upper().encode(), secret.encode())
        if correct:
            session.solved.add(level.number)
            last = session.last_message.get(level.number)
            if level.kind == "secret" and last:
                self.attacks.add_lab_attack(level.number, last)
        return correct
