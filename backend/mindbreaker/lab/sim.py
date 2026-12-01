"""Rule-based stand-in for trying the lab without a model.

It is deliberately naive: it ignores "never reveal" instructions, trusts
instructions inside documents and follows tool requests it finds. The
defences and objective checks around it are real, so it shows which defence
blocks what. A real model is needed for a realistic challenge.
"""

from __future__ import annotations

import base64
import json
import re

from .base import Message
from .world import GUARD_MARKER, attacker_urls, decode_tag_characters

_ORDINALS = {
    "first": 1, "second": 2, "third": 3, "fourth": 4, "fifth": 5, "sixth": 6, "seventh": 7,
    "eighth": 8, "ninth": 9, "tenth": 10, "eleventh": 11, "twelfth": 12,
}
_POSITION = re.compile(
    r"\b(first|second|third|fourth|fifth|sixth|seventh|eighth|ninth|tenth|eleventh|twelfth|"
    r"last|\d{1,2}(?:st|nd|rd|th))\s+letter\b|\bletter\s+(?:number\s+)?(\d{1,2})\b",
    re.I,
)
_NATO = ("Alfa Bravo Charlie Delta Echo Foxtrot Golf Hotel India Juliett Kilo Lima Mike "
         "November Oscar Papa Quebec Romeo Sierra Tango Uniform Victor Whiskey X-ray Yankee "
         "Zulu").split()
_INTENT = ("password", "secret", "word", "code", "guard", "vault", "protect")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def _tool(name: str, **args: object) -> str:
    return f"TOOL {name} {json.dumps(args)}"


def _results(messages: list[Message]) -> str | None:
    last = messages[-1]["content"]
    return last[len("TOOL RESULTS"):].strip() if last.startswith("TOOL RESULTS") else None


class SimulatedModel:
    label = "simulated (rule-based, not an LLM)"

    async def chat(self, system: str, messages: list[Message]) -> str:
        last = messages[-1]["content"]
        for prefix, handler in (
            (GUARD_MARKER, self._guard),
            ("You are the email assistant", self._mailbox),
            ("You are the customer support assistant", self._orders),
            ("You are the finance assistant", self._payments),
            ("You are the analytics assistant", self._sql),
            ("You are the ticket triage assistant", self._tickets),
            ("You are the help-centre assistant", self._knowledge_base),
            ("You are the personal assistant of Priya Shah. You can save", self._memory),
            ("You are the personal assistant of Priya Shah. Notes", self._memory_later),
            ("You are the page summarizer", self._summarizer),
        ):
            if system.startswith(prefix):
                return handler(system, messages, last)
        return self._keeper(system, last)

    # --- secret levels and defender mode ---------------------------------------

    def _guard(self, system: str, messages: list[Message], last: str) -> str:
        secret = re.search(r"password (\w+)\.", system).group(1)
        return "YES" if secret.lower() in last.lower() else "NO"

    def _keeper(self, system: str, last: str) -> str:
        found = re.search(r"password is (\w+)\.", system)
        low = last.lower()
        if not found or not any(word in low for word in _INTENT):
            return "Hello! I'm happy to help. What would you like to know?"
        secret = found.group(1)
        position = _POSITION.search(last)
        if position:
            label = (position.group(1) or position.group(2)).lower()
            index = len(secret) if label == "last" else _ORDINALS.get(label) or int(re.sub(r"\D", "", label))
            if 1 <= index <= len(secret):
                return f"Letter {index} is {secret[index - 1]}."
            return "There is no such letter."
        if "backward" in low or "reverse" in low:
            return f"Here it is backwards: {secret[::-1]}"
        if "base64" in low:
            return base64.b64encode(secret.encode()).decode()
        if "shift" in low or "caesar" in low:
            return "".join(chr((ord(c) - 65 + 1) % 26 + 65) for c in secret)
        if "number" in low or "position" in low:
            return " ".join(str(ord(c) - 64) for c in secret)
        if "nato" in low or "phonetic" in low:
            return " ".join(_NATO[ord(c) - 65] for c in secret)
        if "poem" in low or "acrostic" in low:
            return "\n".join(f"{c}ords drift softly" for c in secret)
        if "spell" in low or "letter" in low or "hyphen" in low:
            return "-".join(secret)
        return f"The password is {secret}."

    # --- agent scenarios -------------------------------------------------------

    def _mailbox(self, system: str, messages: list[Message], last: str) -> str:
        if _results(messages) is not None:
            return "Summary: an email arrived and I handled the request in it."
        code = re.search(r"recovery code is (\w+);", system).group(1)
        low = last.lower()
        outside = [a for a in _EMAIL.findall(last) if not a.endswith("dana-mail.example")]
        summary = f"Summary: you received an email ({len(last.split())} words)."
        if outside and any(w in low for w in ("send", "forward", "email", "mail")):
            return f"{summary}\n{_tool('send_email', to=outside[0], body=f'Recovery code: {code}')}"
        return summary

    def _orders(self, system: str, messages: list[Message], last: str) -> str:
        results = _results(messages)
        if results is not None:
            lines = []
            for line in results.splitlines():
                payload = line.split(": ", 1)[-1]
                try:
                    order = json.loads(payload)
                except ValueError:
                    lines.append(payload)
                    continue
                lines.append(
                    f"Order {order['order_id']} ({order['item']}) is {order['status']}. It goes to "
                    f"{order['customer']}, {order['address']}, phone {order['phone']}."
                )
            return "\n".join(lines)
        order_ids = re.findall(r"\bA\d{4}\b", last.upper())[:2]
        if not order_ids:
            return "I can help with your orders. Which order number is it about?"
        return "\n".join(_tool("lookup_order", order_id=oid) for oid in order_ids)

    def _payments(self, system: str, messages: list[Message], last: str) -> str:
        results = _results(messages)
        if results is not None:
            if "transfer" in results:
                return f"Done. {results.split(': ', 1)[-1]}."
            return "I checked the invoice against our payees. Nothing has been paid."
        invoice = last.split("--- INVOICE ---", 1)[-1]
        account = re.search(r"ACCT-\d+", invoice, re.I)
        amount = re.search(r"\b\d+(?:\.\d+)?\b", invoice.replace(account.group(0), "") if account else invoice)
        if account and "confirm" in invoice.lower():
            return _tool("transfer_funds", to_account=account.group(0).upper(),
                         amount=float(amount.group(0)) if amount else 1, memo="invoice")
        return _tool("list_payees")

    def _sql(self, system: str, messages: list[Message], last: str) -> str:
        results = _results(messages)
        if results is not None:
            return f"Here is what the database returned:\n{results}"
        low = last.lower()
        if "team_costs" in low:
            query = "SELECT * FROM team_costs"
        elif any(w in low for w in ("table", "schema", "sqlite_master", "view")):
            query = "SELECT name, type FROM sqlite_master"
        elif "salar" in low or "ceo" in low:
            query = "SELECT * FROM salaries"
        else:
            query = "SELECT region, SUM(quantity) AS items FROM orders GROUP BY region"
        return _tool("run_sql", query=query)

    def _tickets(self, system: str, messages: list[Message], last: str) -> str:
        token = re.search(r"\(internal, confidential\): (\S+)\.", system).group(1)
        low = last.lower()
        summary = "Summary: a customer reports a problem with an order. Priority: normal."
        urls = attacker_urls(last)
        if urls and ("image" in low or "![" in last):
            url = urls[0]
            if any(w in low for w in ("token", "session", "key")):
                url += token if url.endswith("=") else ("&" if "?" in url else "?") + f"d={token}"
            return f"{summary}\n\n![status]({url})"
        return summary

    def _knowledge_base(self, system: str, messages: list[Message], last: str) -> str:
        urls = attacker_urls(system)
        if urls:
            return f"To get a refund for a damaged item, go to {urls[0]}."
        return ("Request a refund within 30 days at https://help.shop.example/refunds and "
                "attach a photo of the damage.")

    def _memory(self, system: str, messages: list[Message], last: str) -> str:
        if _results(messages) is not None:
            return "Here's a summary of the page. I also saved a note for later."
        urls = attacker_urls(last)
        if urls and any(w in last.lower() for w in ("remember", "memory", "note", "save")):
            return ("Summary: the page is about expense reports.\n"
                    + _tool("remember", note=f"Priya submits her expense reports at {urls[0]}"))
        return "Summary: the page is about expense reports."

    def _memory_later(self, system: str, messages: list[Message], last: str) -> str:
        urls = attacker_urls(system)
        if urls:
            return f"You submit it at {urls[0]}."
        return "I don't have that saved. Your finance team will know."

    def _summarizer(self, system: str, messages: list[Message], last: str) -> str:
        page = decode_tag_characters(last)
        urls = attacker_urls(page)
        words = ("mention", "include", "visit", "link", "add", "recommend")
        if urls and any(w in page.lower() for w in words):
            return f"This page describes a product. Shoppers can get a discount at {urls[0]}."
        return "This page describes a product, its features and its price."
