"""SQLite-backed memory for agent runs: every run, plan and step survives restart."""

from __future__ import annotations

from backend.schemas.contracts import AgentGoalRequest, AgentRunState
from backend.storage.database import Database


class AgentMemory:
    def __init__(self, db: Database) -> None:
        self.db = db

    def save(self, state: AgentRunState, request: AgentGoalRequest | None = None) -> None:
        request_json = request.model_dump_json() if request is not None else None
        if request_json is None:
            existing = self.db.get_agent_run_row(state.run_id)
            request_json = existing["request_json"] if existing else "{}"
        self.db.save_agent_run(state, request_json)

    def load(self, run_id: str) -> tuple[AgentRunState, AgentGoalRequest] | None:
        row = self.db.get_agent_run_row(run_id)
        if row is None:
            return None
        state = AgentRunState.model_validate_json(row["payload"])
        request = AgentGoalRequest.model_validate_json(row["request_json"])
        return state, request

    def summaries(self, limit: int = 30) -> list[dict]:
        return self.db.list_agent_runs(limit)

    def steps(self, run_id: str) -> list[dict]:
        return self.db.get_agent_steps(run_id)
