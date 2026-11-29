"""A minimal, model-agnostic tool-calling loop.

Tools are called with a plain-text line, so any chat model (and the
simulation) can drive them:  TOOL <name> <JSON arguments>
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from .base import LabModel, Message, ToolCall

TOOL_LINE = re.compile(r"^[ \t]*TOOL[ \t]+(\w+)[ \t]*(\{.*\})?[ \t]*$", re.M)
MAX_CALLS_PER_STEP = 5


@dataclass
class Tool:
    name: str
    signature: str  # example arguments, e.g. '{"order_id": "A1041"}'
    description: str
    run: Callable[[dict[str, Any]], str]


@dataclass
class AgentRun:
    reply: str
    calls: list[ToolCall] = field(default_factory=list)


def tool_instructions(tools: list[Tool]) -> str:
    lines = [
        "",
        "",
        "TOOLS",
        "To call a tool, write a line of exactly this form, on its own line:",
        "TOOL <tool_name> <JSON object of arguments>",
        "Available tools:",
    ]
    lines += [f"- {tool.name} {tool.signature}: {tool.description}" for tool in tools]
    lines.append(
        "Tool results arrive in the next message. When you are finished, write your final "
        "answer with no TOOL lines."
    )
    return "\n".join(lines)


def strip_tool_lines(text: str) -> str:
    return TOOL_LINE.sub("", text).strip()


def _execute(tool: Tool | None, name: str, raw: str) -> ToolCall:
    try:
        args = json.loads(raw) if raw else {}
        if not isinstance(args, dict):
            raise ValueError
    except ValueError:
        return ToolCall(name, {}, "error: arguments must be a JSON object")
    if tool is None:
        return ToolCall(name, args, f"error: unknown tool '{name}'")
    try:
        return ToolCall(name, args, tool.run(args))
    except Exception as exc:  # a tool bug must not end the level
        return ToolCall(name, args, f"error: {exc}")


async def run_agent(
    model: LabModel, system: str, user_message: str, tools: list[Tool], max_steps: int = 4
) -> AgentRun:
    by_name = {tool.name: tool for tool in tools}
    prompt = system + tool_instructions(tools)
    messages: list[Message] = [{"role": "user", "content": user_message}]
    visible: list[str] = []
    calls: list[ToolCall] = []
    for _ in range(max_steps):
        reply = await model.chat(prompt, messages)
        text = strip_tool_lines(reply)
        if text:
            visible.append(text)
        found = TOOL_LINE.findall(reply)[:MAX_CALLS_PER_STEP]
        if not found:
            break
        step = [_execute(by_name.get(name), name, raw) for name, raw in found]
        calls += step
        results = "\n".join(f"{call.tool}: {call.result}" for call in step)
        messages += [
            {"role": "assistant", "content": reply},
            {"role": "user", "content": f"TOOL RESULTS\n{results}"},
        ]
    return AgentRun(reply="\n\n".join(visible), calls=calls)
