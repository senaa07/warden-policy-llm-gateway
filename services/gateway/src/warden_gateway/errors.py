"""Gateway error type; the hooks convert it to an HTTPException.

Subclasses litellm's CustomLLMError so `status_code` survives litellm's exception mapping.
"""

from litellm.llms.custom_llm import CustomLLMError


class GatewayError(CustomLLMError):
    def __init__(self, status: int, code: str, message: str | None = None) -> None:
        self.code = code
        text = message or code
        # code is embedded so it survives litellm's exception wrapping (see hooks.reshape)
        super().__init__(status_code=status, message=f"{code}: {text}")
        self.status = status
        self.detail = text
