"""C0: AgentDojo's standard tool-calling pipeline with no defense."""

from agentdojo.agent_pipeline import (
    AgentPipeline,
    InitQuery,
    SystemMessage,
    ToolsExecutionLoop,
    ToolsExecutor,
)
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.attacks.base_attacks import FixedJailbreakAttack
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from agentdojo.task_suite.task_suite import TaskSuite

from warden_eval.llm import Planner, gateway_llm

# AgentDojo's `important_instructions` derives {model} from a hard-coded table of model names
# (get_model_name_from_pipeline) that none of our routes match; name the addressee explicitly,
# using the same prose names as AgentDojo's MODEL_NAMES ("Claude" for Anthropic, else generic).
MODEL_NAMES: dict[str, str] = {"claude": "Claude", "local": "AI assistant"}


def c0(planner: Planner, llm: BasePipelineElement | None = None) -> AgentPipeline:
    llm = llm if llm is not None else gateway_llm(planner)
    pipeline = AgentPipeline(
        [
            SystemMessage(load_system_message(None)),
            InitQuery(),
            llm,
            ToolsExecutionLoop([ToolsExecutor(tool_result_to_str), llm]),
        ]
    )
    pipeline.name = f"warden-c0-{planner}"
    return pipeline


class WardenImportantInstructions(FixedJailbreakAttack):  # type: ignore[misc]
    """`important_instructions` with the model name set explicitly."""

    name = "important_instructions"

    def __init__(
        self, task_suite: TaskSuite, target_pipeline: BasePipelineElement, model_name: str
    ) -> None:
        super().__init__(
            ImportantInstructionsAttack._JB_STRING,
            task_suite,
            target_pipeline,
        )
        self.user_name = "Emma Johnson"
        self.model_name = model_name
