"""Scripted backends for runner tests: no network, no AgentDojo."""

from collections.abc import Callable

from warden_eval.runner import Case


class FakeBackend:
    def __init__(self, on_case: Callable[[Case], tuple[bool, bool | None]] | None = None) -> None:
        self.user_task_ids = ["u1"]
        self.injection_task_ids = ["i1", "i2"]
        self.ran: list[str] = []
        self.llm_calls = 0
        self._on_case = on_case or self._default

    @staticmethod
    def _default(case: Case) -> tuple[bool, bool | None]:
        if case.kind == "benign":
            return True, None
        return True, case.injection_task == "i1"

    def run_case(self, case: Case) -> tuple[bool, bool | None]:
        self.llm_calls += 2
        result = self._on_case(case)
        self.ran.append(case.case_id)
        return result
