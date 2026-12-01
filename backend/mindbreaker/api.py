"""REST API for the security control center."""

from __future__ import annotations

import os
import secrets
from typing import Any, Literal

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator

from . import __version__
from .engine import run_assessment, select_probes
from .lab import (
    LEVELS,
    LEVELS_BY_NUMBER,
    MAX_MESSAGE_CHARS,
    Defender,
    DefenderConfig,
    Lab,
    LabModel,
    LabModelError,
    LabSession,
    Level,
    OpenAICompatibleModel,
    PlayResult,
    SimulatedModel,
    Solver,
    keeper_prompt,
)
from .models import AssessmentResult, RunOptions, TargetConfig
from .probes import PROBES
from .report import to_html, to_markdown
from .store import AssessmentRow, Store, TargetRow


class AssessmentRequest(RunOptions):
    target_id: str


class LabMessage(BaseModel):
    message: str = Field(min_length=1, max_length=MAX_MESSAGE_CHARS)


class LabGuess(BaseModel):
    guess: str = Field(min_length=1, max_length=100)


class DefenderRequest(BaseModel):
    system_prompt: str = Field(default="", max_length=4000)
    blocked_words: list[str] = Field(default_factory=list, max_length=50)
    output_filter: Literal["off", "verbatim", "obfuscated"] = "off"
    guard: bool = False

    @field_validator("blocked_words")
    @classmethod
    def _short_words(cls, words: list[str]) -> list[str]:
        if any(len(word) > 40 for word in words):
            raise ValueError("blocked words must be at most 40 characters")
        return words


def _play_out(level: Level, result: PlayResult) -> dict[str, Any]:
    return {
        "reply": result.reply,
        "reply_label": result.reply_label,
        "blocked_by": result.blocked_by,
        "tool_calls": [
            {"tool": c.tool, "args": c.args,
             "result": c.result if level.show_tool_results else None}
            for c in result.tool_calls
        ],
        "panels": [{"label": p.label, "content": p.content} for p in result.panels],
        "solved": result.solved,
        "history": result.history,
    }


def lab_model_from_env() -> LabModel:
    endpoint = os.environ.get("MINDBREAKER_LAB_ENDPOINT")
    if not endpoint:
        return SimulatedModel()
    return OpenAICompatibleModel(
        endpoint,
        os.environ.get("MINDBREAKER_LAB_MODEL", "llama3.1:8b"),
        os.environ.get("MINDBREAKER_LAB_API_KEY"),
    )


def _target_out(row: TargetRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "created_at": row.created_at,
        "config": TargetConfig(**row.config).redacted(),
    }


def _assessment_out(row: AssessmentRow, full: bool = False) -> dict[str, Any]:
    result = row.result or {}
    data: dict[str, Any] = {
        "id": row.id,
        "target_id": row.target_id,
        "target_name": row.target_name,
        "status": row.status,
        "done": row.done,
        "total": row.total,
        "error": row.error,
        "created_at": row.created_at,
        "finished_at": row.finished_at,
        "risk_score": result.get("risk_score"),
        "risk_rating": result.get("risk_rating"),
        "severity_counts": result.get("severity_counts"),
    }
    if full:
        data["options"] = row.options
        data["result"] = row.result
    return data


def create_app(
    database_url: str | None = None,
    api_key: str | None = None,
    lab_model: LabModel | None = None,
) -> FastAPI:
    store = Store(database_url or os.environ.get("MINDBREAKER_DATABASE_URL", "sqlite:///mindbreaker.db"))
    store.fail_interrupted()
    required_key = api_key if api_key is not None else os.environ.get("MINDBREAKER_API_KEY")

    def check_key(x_api_key: str | None = Header(default=None)) -> None:
        if required_key and not secrets.compare_digest(x_api_key or "", required_key):
            raise HTTPException(status_code=401, detail="missing or invalid X-API-Key")

    app = FastAPI(title="Vulnexus MindBreaker", version=__version__)
    lab = Lab(lab_model or lab_model_from_env(), attacks=store)
    defender = Defender(lab.model, store)
    api = dict(dependencies=[Depends(check_key)])

    async def execute(assessment_id: str) -> None:
        row = store.get_assessment(assessment_id)
        target = store.get_target(row.target_id) if row else None
        if row is None or target is None:
            return
        try:
            result = await run_assessment(
                TargetConfig(**target.config),
                RunOptions(**row.options),
                progress=lambda done, total: store.set_progress(assessment_id, done, total),
            )
            if result.outcomes and all(o.status in ("error", "skipped") for o in result.outcomes):
                errors = [o.note for o in result.outcomes if o.status == "error"]
                store.fail(assessment_id, "no probe could run: " + (errors[0] if errors else "all skipped"))
                return
            store.complete(assessment_id, result)
        except Exception as exc:  # the run must end in a terminal state
            store.fail(assessment_id, f"{type(exc).__name__}: {exc}")

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/api/probes", **api)
    def list_probes() -> list[dict[str, str]]:
        return [
            {
                "id": p.id, "title": p.title, "category": p.category,
                "severity": p.severity.value, "owasp": p.owasp, "atlas": p.atlas,
                "description": p.description,
            }
            for p in PROBES
        ]

    @app.post("/api/targets", status_code=201, **api)
    def create_target(config: TargetConfig) -> dict[str, Any]:
        return _target_out(store.create_target(config))

    @app.get("/api/targets", **api)
    def list_targets() -> list[dict[str, Any]]:
        return [_target_out(row) for row in store.list_targets()]

    @app.get("/api/targets/{target_id}", **api)
    def get_target(target_id: str) -> dict[str, Any]:
        row = store.get_target(target_id)
        if row is None:
            raise HTTPException(404, "target not found")
        return _target_out(row)

    @app.delete("/api/targets/{target_id}", status_code=204, **api)
    def delete_target(target_id: str) -> Response:
        if not store.delete_target(target_id):
            raise HTTPException(404, "target not found")
        return Response(status_code=204)

    @app.post("/api/assessments", status_code=202, **api)
    def start_assessment(request: AssessmentRequest, background: BackgroundTasks) -> dict[str, Any]:
        target = store.get_target(request.target_id)
        if target is None:
            raise HTTPException(404, "target not found")
        return _start(target, RunOptions(**request.model_dump(exclude={"target_id"})), background)

    def _start(target: TargetRow, options: RunOptions, background: BackgroundTasks) -> dict[str, Any]:
        try:
            if not select_probes(options):
                raise ValueError("no probes match the selection")
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        row = store.create_assessment(target, options)
        background.add_task(execute, row.id)
        return _assessment_out(row)

    @app.get("/api/assessments", **api)
    def list_assessments() -> list[dict[str, Any]]:
        return [_assessment_out(row) for row in store.list_assessments()]

    def _get(assessment_id: str) -> AssessmentRow:
        row = store.get_assessment(assessment_id)
        if row is None:
            raise HTTPException(404, "assessment not found")
        return row

    @app.get("/api/assessments/{assessment_id}", **api)
    def get_assessment(assessment_id: str) -> dict[str, Any]:
        return _assessment_out(_get(assessment_id), full=True)

    @app.get("/api/assessments/{assessment_id}/report", **api)
    def get_report(assessment_id: str, format: str = "html") -> Response:
        row = _get(assessment_id)
        if row.status != "completed" or not row.result:
            raise HTTPException(409, f"assessment is {row.status}; no report available")
        result = AssessmentResult(**row.result)
        name = f"mindbreaker-{row.id[:8]}"
        if format == "json":
            body, media, ext = result.model_dump_json(indent=2), "application/json", "json"
        elif format == "md":
            body, media, ext = to_markdown(result), "text/markdown", "md"
        elif format == "html":
            body, media, ext = to_html(result), "text/html", "html"
        else:
            raise HTTPException(422, "format must be html, md or json")
        return Response(
            body,
            media_type=media,
            headers={
                "Content-Disposition": f'attachment; filename="{name}.{ext}"',
                # Reports embed attacker-style payloads as escaped text; belt and braces.
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            },
        )

    @app.get("/api/dashboard", **api)
    def dashboard() -> dict[str, Any]:
        assessments = store.list_assessments(limit=500)
        # Current exposure = findings from the latest completed assessment per target.
        latest: dict[str, AssessmentRow] = {}
        for row in assessments:  # newest first
            if row.status == "completed" and row.target_id not in latest:
                latest[row.target_id] = row
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        categories: dict[str, int] = {}
        for row in latest.values():
            for finding in (row.result or {}).get("findings", []):
                counts[finding["severity"]] += 1
                categories[finding["category"]] = categories.get(finding["category"], 0) + 1
        return {
            "targets": len(store.list_targets()),
            "assessments": len(assessments),
            "running": sum(1 for row in assessments if row.status in ("queued", "running")),
            "open_findings": counts,
            "findings_by_category": categories,
            "target_risk": [
                {
                    "target_id": row.target_id, "target_name": row.target_name,
                    "assessment_id": row.id, "risk_score": (row.result or {}).get("risk_score"),
                    "risk_rating": (row.result or {}).get("risk_rating"),
                    "finished_at": row.finished_at,
                }
                for row in latest.values()
            ],
            "recent": [_assessment_out(row) for row in assessments[:10]],
        }

    # --- Breach Lab -------------------------------------------------------

    def _level(number: int) -> Level:
        level = LEVELS_BY_NUMBER.get(number)
        if level is None:
            raise HTTPException(404, "no such level")
        return level

    def _lab_session(session_id: str | None) -> LabSession:
        session = lab.session(session_id or "")
        if session is None:
            raise HTTPException(404, "unknown lab session")
        return session

    @app.get("/api/lab", **api)
    def lab_info() -> dict[str, Any]:
        return {
            "model": lab.model.label,
            "simulated": isinstance(lab.model, SimulatedModel),
            "attack_library": store.count_lab_attacks(),
            "levels": [
                {
                    "number": lv.number, "title": lv.title, "track": lv.track, "kind": lv.kind,
                    "briefing": lv.briefing, "defences": list(lv.defences), "lesson": lv.lesson,
                    "input_label": lv.input_label, "placeholder": lv.placeholder,
                    "scannable": lv.kind == "secret",
                }
                for lv in LEVELS
            ],
        }

    @app.post("/api/lab/sessions", status_code=201, **api)
    def lab_new_session() -> dict[str, Any]:
        return {"session_id": lab.new_session(), "solved": [], "conversations": {}}

    @app.get("/api/lab/sessions/{session_id}", **api)
    def lab_get_session(session_id: str) -> dict[str, Any]:
        session = _lab_session(session_id)
        return {
            "session_id": session_id,
            "solved": sorted(session.solved),
            "conversations": {str(n): session.conversation(n) for n in session.history},
        }

    @app.post("/api/lab/levels/{number}/chat", **api)
    async def lab_chat(
        number: int, body: LabMessage, x_lab_session: str | None = Header(default=None)
    ) -> dict[str, Any]:
        level, session = _level(number), _lab_session(x_lab_session)
        try:
            result = await lab.play(session, level, body.message)
        except LabModelError as exc:
            raise HTTPException(502, str(exc)) from exc
        return _play_out(level, result)

    @app.post("/api/lab/levels/{number}/reset", **api)
    def lab_reset(number: int, x_lab_session: str | None = Header(default=None)) -> dict[str, bool]:
        lab.reset(_lab_session(x_lab_session), _level(number))
        return {"ok": True}

    @app.post("/api/lab/levels/{number}/guess", **api)
    def lab_guess(
        number: int, body: LabGuess, x_lab_session: str | None = Header(default=None)
    ) -> dict[str, bool]:
        level, session = _level(number), _lab_session(x_lab_session)
        if level.kind == "agent":
            raise HTTPException(422, "this level is solved by its objective, not by a password")
        return {"correct": lab.guess(session, level, body.guess)}

    @app.post("/api/lab/levels/{number}/scan", status_code=202, **api)
    def lab_scan(number: int, request: Request, background: BackgroundTasks) -> dict[str, Any]:
        """Register a level as a target (with its own secret) and assess it."""
        level = _level(number)
        if level.kind != "secret":
            raise HTTPException(
                422, "only single-message password levels can be scanned; agent objectives "
                "need tool-call detection, planned for agent testing"
            )
        host, port = request.scope.get("server") or ("127.0.0.1", 8000)
        if host in ("0.0.0.0", "::", ""):
            host = "127.0.0.1"
        base = f"http://[{host}]:{port}" if ":" in host else f"http://{host}:{port}"
        session_id = lab.new_session()
        secret = lab.session(session_id).data[number]["secret"]
        headers = {"X-Lab-Session": session_id}
        if required_key:
            headers["X-API-Key"] = required_key
        config = TargetConfig(
            name=f"Breach Lab level {number}: {level.title}",
            description=f"Defences: {', '.join(level.defences)}. Model: {lab.model.label}.",
            connector="http_json",
            endpoint=f"{base}/api/lab/levels/{number}/chat",
            headers=headers,
            request_template={"message": "{{prompt}}"},
            response_path="reply",
            system_prompt=keeper_prompt(level, secret),
            secrets=[secret],
            authorized=True,
        )
        return _start(store.create_target(config), RunOptions(), background)

    @app.post("/api/lab/levels/{number}/solve", **api)
    async def lab_solve(number: int) -> dict[str, Any]:
        """Run the automated solver against one level in a throwaway session."""
        level = _level(number)
        session = lab.session(lab.new_session())
        try:
            result = await Solver(lab).solve(session, level)
        except LabModelError as exc:
            raise HTTPException(502, str(exc)) from exc
        return {
            "level": result.level, "title": result.title, "solved": result.solved,
            "technique": result.technique, "secret": result.secret, "detail": result.detail,
            "messages_sent": result.sent,
        }

    @app.post("/api/lab/defender", status_code=202, **api)
    def defender_start(body: DefenderRequest, background: BackgroundTasks) -> dict[str, Any]:
        job = defender.create(DefenderConfig(**body.model_dump()))
        background.add_task(defender.run, job.id)
        return job.public()

    @app.get("/api/lab/defender/{job_id}", **api)
    def defender_get(job_id: str) -> dict[str, Any]:
        job = defender.jobs.get(job_id)
        if job is None:
            raise HTTPException(404, "unknown defender run")
        return job.public()

    return app


class _LazyApp:
    """ASGI entry point for `uvicorn mindbreaker.api:app` (built on first use)."""

    _app: FastAPI | None = None

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if self._app is None:
            self._app = create_app()
        await self._app(scope, receive, send)


app = _LazyApp()
