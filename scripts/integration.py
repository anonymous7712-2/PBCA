from typing import Any

from .engine import Capability, Denied, PBCAService, TaskIdentity, ToolCall


def execute_tool_proposal(service: PBCAService, capability: Capability,
                          acting: TaskIdentity, proposal: dict) -> Any:
    if (not isinstance(proposal, dict) or set(proposal) != {"tool", "arguments"} or
            not isinstance(proposal["tool"], str) or not isinstance(proposal["arguments"], dict)):
        raise Denied("SCHEMA", "A model may propose only a tool name and structured arguments")
    try:
        call = ToolCall.create(proposal["tool"], proposal["arguments"])
    except (TypeError, ValueError) as exc:
        raise Denied("SCHEMA", "Unencodable proposed tool arguments") from exc
    permit = service.admit(capability, call, acting)
    return service.dispatch(capability, permit, acting)
