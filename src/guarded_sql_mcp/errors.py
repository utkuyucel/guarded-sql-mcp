"""The ways a request can end without an answer."""


class PolicyError(ValueError):
    """The policy file is wrong, or does not fit the database."""


class Rejected(Exception):
    """The query was refused before it ran. The message is safe to show to the agent."""


class QueryFailed(Exception):
    """The query ran and did not finish. The message is safe to show to the agent.

    ``detail`` holds the engine's own text. It can carry data, so it goes to the audit log only.
    """

    def __init__(self, message: str, detail: str = "") -> None:
        super().__init__(message)
        self.detail = detail
