# import security guardrails
from server.app.utility.cargo_map.algorithm1.guardrails import (
    cargo_input_guardrail,
    cargo_output_guardrail_capability,
    cargo_tool_guardrail,
    cargo_prompt_injection_defender,
    cargo_argument_repair,
    create_cargo_step_persistence
)





# function to assemble all guardrail capabilities
def build_cargo_guardrails(step_store):
    
    return [
        
        # customer input protection
        cargo_input_guardrail,

        # structured output protection
        cargo_output_guardrail_capability,

        # tool authorization and result protection
        cargo_tool_guardrail,

        # indirect prompt injection protection
        cargo_prompt_injection_defender,

        # malformed tool argument repair
        cargo_argument_repair,

        # agent execution persistence
        create_cargo_step_persistence(step_store)  
    ]
