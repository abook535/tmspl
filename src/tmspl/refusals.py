"""The refusal catalogue — every way stratigate says no.

Refusals ARE the DSL's user interface. The caller is usually an LLM that
cannot read the policy file, so a refusal is the only channel through which
the rules are ever explained: what happened, why, and what to do instead. A
refusal that states a fact without a way forward turns a gated tool into a
dead end, and the model retries the same call or gives up.

Auditing the 34 codes for D3 found the messages themselves in good shape —
specific, naming the tool and the step. The gap was CONSISTENCY of recovery:
some sites passed a `hint=`, most did not, and whether you got told how to
proceed depended on which branch you happened to hit.

So recovery lives here, once per code, and `engine.refuse` attaches it
automatically. A call site may still pass its own `hint=` for advice only it
can give ("step 3 still needs 2 more calls of X"); the two compose — the hint
is specific, the recovery is the general shape of the way out.

`meaning` is the operator/author-facing gloss: it documents the code for the
authoring guide and the console, and it is what makes an unfamiliar code
searchable.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Refusal:
    meaning: str
    recovery: str


REFUSALS: dict[str, Refusal] = {
    # -- tool names --------------------------------------------------------- #
    "TOOL_NOT_REGISTERED": Refusal(
        "The name is not a tool this host has registered, or is not shaped "
        "like a tool name at all.",
        "Call one of the tools you were shown, by its exact name."),
    "TOOLS_UNAVAILABLE": Refusal(
        "The host has reported that the tool, or every tool a required step "
        "allows, cannot be reached at the moment.",
        "Use tools that are available, or try again later; this is not "
        "something a different argument will change."),
    # -- the session is broken, or the host called it wrongly (as distinct
    #    from a call being refused by the session's rules) ------------------ #
    "SESSION_MEMORY_FAILED": Refusal(
        "TMSPL refused to record something: the id source gave an id that a "
        "record already has. This is not the host's memory failing: that "
        "never stops a call.",
        "This call did not go through. Check the id source given to the "
        "gate, and report the fault with the attached exception."),
    "SESSION_FAULT": Refusal(
        "The engine failed unexpectedly while carrying out the call. This is "
        "a defect in TMSPL, not a decision about the call.",
        "This call did not go through, and may have been carried out in "
        "part. The session is still open: read it back (session, ledger) to "
        "see where it stands, then carry on or close it. Report the fault "
        "with the attached exception."),
    "SESSION_MISUSED": Refusal(
        "The host made the call in a way that cannot work, such as passing a "
        "value of the wrong type.",
        "This is a mistake in the host's code, not in what the model asked "
        "for. The session has not been changed."),
    # -- session lifecycle -------------------------------------------------- #
    "UNKNOWN_SESSION": Refusal(
        "The session id does not exist in this gate.",
        "Open a session with open_session and use the id it returns."),
    "SESSION_CLOSED": Refusal(
        "The session has been closed; closed sessions are immutable.",
        "Open a new session with open_session."),
    "SESSION_LIMIT": Refusal(
        "The session reached the policy's max_executions_per_session.",
        "Close this session and open a new one."),
    "ACTIVE_EXECUTION_EXISTS": Refusal(
        "An execution is already running; one runs at a time per session.",
        "Finish the active execution with recount, then start the next."),
    "SUSPENDED_EXECUTIONS_EXIST": Refusal(
        "The session has a parked execution that must be settled first.",
        "Resume it with resume_execution, or recount it to close it out."),

    # -- execution lifecycle ------------------------------------------------ #
    "UNKNOWN_EXECUTION": Refusal(
        "The execution id does not exist in this session.",
        "Start one with execute_pattern or submit_plan and use the id "
        "it returns."),
    "NO_EXECUTION": Refusal(
        "A gated tool was called outside any execution.",
        "Gated tools run only inside an execution — call execute_pattern "
        "(or submit_plan) first and pass its execution_id."),
    "EXECUTION_ENDED": Refusal(
        "The execution is already finished; its record is closed.",
        "Start a new execution for further work."),
    "SUSPENDED_RESUME_FIRST": Refusal(
        "The execution is parked waiting on something external.",
        "Call resume_execution before making further calls on it."),
    "NOT_SUSPENDED": Refusal(
        "resume_execution was called on an execution that is not parked.",
        "Only an execution suspended via recount can be resumed; continue "
        "calling it normally."),
    "UNKNOWN_PATTERN": Refusal(
        "No pattern of that name exists in the policy in force.",
        "Call get_policy to list the available patterns, and use one of "
        "those names."),

    # -- pattern progress --------------------------------------------------- #
    "NOT_IN_PATTERN": Refusal(
        "The tool is not part of the running pattern at any step.",
        "Finish this pattern and recount, then choose a pattern (or "
        "submit_plan) that includes the tool."),
    "STEP_UNMET": Refusal(
        "An earlier step has not had its minimum calls yet.",
        "Make the outstanding calls of the earlier step first — steps "
        "unlock in order."),
    "STEP_PASSED": Refusal(
        "The tool belongs to a step this execution has already moved past.",
        "Steps advance forward only. If the earlier work genuinely must be "
        "redone, recount this execution and start a fresh one."),
    "STEP_EXHAUSTED": Refusal(
        "The step has used all the calls its max_calls allows.",
        "Move on to a later step, or recount if the pattern has run its "
        "course."),
    "ARG_CONDITION_UNMET": Refusal(
        "An argument of the call is not what a rule's `args` allows: a "
        "value outside a limit or a list of allowed values, or an argument "
        "the rule requires that was not sent.",
        "Send arguments the policy allows. Nothing an earlier call does "
        "changes this limit."),
    "PREREQ_UNMET": Refusal(
        "A requires clause is not satisfied by what this execution has "
        "actually observed.",
        "Make the prerequisite call first and let it succeed — the "
        "refusal names the evidence that is missing."),

    # -- nested loops --------------------------------------------------------- #
    "PARENT_IN_LOOP": Refusal(
        "The execution is waiting on its nested loop, and an iteration of "
        "that loop is still open.",
        "Work in the open iteration; recount it (decision=\"close\" ends the "
        "loop) to return to the parent."),
    "LOOP_NOT_HERE": Refusal(
        "The iteration cannot run in that loop: the pattern is not one the "
        "loop step runs, the loop step is not reachable or is used up, or "
        "the parent is not active.",
        "Use one of the loop step's patterns from the parent's position; "
        "get_session shows the loop stack and the parent's allowed_now."),
    "LOOP_DEPTH_EXCEEDED": Refusal(
        "Starting the loop would nest deeper than the policy's "
        "max_loop_depth.",
        "Finish the current loop level instead of nesting further; the "
        "depth limit is an operator decision."),

    # -- superflows ----------------------------------------------------------- #
    "POLICY_NOT_READ": Refusal(
        "open_session was called without the policy_version get_policy "
        "returns; a session may only open on rules the caller has read.",
        "Call get_policy, then repeat open_session with its policy_version."),
    "POLICY_STALE": Refusal(
        "The policy was reloaded after the caller read it, so the "
        "policy_version passed is no longer the one in force.",
        "Call get_policy again for the current rules, then repeat "
        "open_session with the new policy_version."),
    "BOOTSTRAP_INCOMPLETE": Refusal(
        "The session's bootstrap has steps still unmet; no superflow or flow "
        "may start before it is complete.",
        "Call the bootstrap's allowed_now tools with its execution_id (the "
        "refusal carries both), then repeat the call."),
    "BOOTSTRAP_ONLY": Refusal(
        "That tool belongs to the policy's bootstrap and is callable only "
        "during a session's bootstrap.",
        "Use the tools your current flow allows; bootstrap results are "
        "already recorded as session evidence."),
    "BOOTSTRAP_CLOSED": Refusal(
        "The bootstrap closed when the session's first flow started (or its "
        "superflow was declared); its tools are no longer callable.",
        "Carry on in the current flow; for a fresh bootstrap, open a new "
        "session."),
    "BOOTSTRAP_NOT_RECOUNTED": Refusal(
        "The bootstrap is never planned or recounted.",
        "Start the first flow (execute_pattern / submit_plan) — that closes "
        "the bootstrap."),
    "NO_FINALIZE": Refusal(
        "The policy in force has no finalize, so there is nothing to open.",
        "Close the session directly with close_session."),
    "FINALIZE_REQUIRED": Refusal(
        "The policy finalizes every session, and this one has not run its "
        "finalize.",
        "Call finalize_session, then its tools, then close_session — or "
        "close_session(force=true) to close it recorded as never "
        "finalized."),
    "FINALIZE_INCOMPLETE": Refusal(
        "The session's finalize has steps still unmet, so it cannot close "
        "yet.",
        "Call the finalize's allowed_now tools with its execution_id (the "
        "refusal carries both), then close_session again — or pass "
        "force=true to close it recorded as abandoned."),
    "FINALIZE_ONLY": Refusal(
        "That tool belongs to the policy's finalize and is callable only "
        "during a session's finalize.",
        "Finish your flows and recount, then call finalize_session; its "
        "execution_id takes these tools."),
    "FINALIZE_NOT_RECOUNTED": Refusal(
        "The finalize is never recounted.",
        "Call close_session once its steps are met — that completes the "
        "finalize."),
    "SESSION_FINALIZING": Refusal(
        "The session is finalizing: no flow may start, and its superflow "
        "cannot change, after finalize_session.",
        "Call the finalize's tools, then close_session; for more work, open a "
        "new session."),
    "UNKNOWN_SUPERFLOW": Refusal(
        "No superflow of that name exists in the policy in force.",
        "Call get_policy to list the superflows, or open the session "
        "without one."),
    "SUPERFLOW_REQUIRED": Refusal(
        "The policy requires every session to follow a superflow, and this "
        "one has not declared any.",
        "Call declare_superflow with one of the refusal's "
        "superflows_available, then repeat the call."),
    "SUPERFLOW_LOCKED": Refusal(
        "A session's superflow is fixed once declared, or once its first "
        "iteration has started.",
        "Carry on in the superflow the session has (or without one); for a "
        "different superflow, open a new session."),
    "STAGE_PATTERN_NOT_ALLOWED": Refusal(
        "The superflow does not run that pattern at its current position.",
        "Pick a pattern from the refusal's allowed_next — each entry names a "
        "stage and the patterns it runs; an entry with an `adhoc` block also "
        "takes a submit_plan, on the terms (and guidance) it gives."),
    "STAGE_INCOMPLETE": Refusal(
        "The pattern belongs to a later stage, and the current stage has "
        "not met its completion requirement yet.",
        "Run more iterations of the current stage (only satisfied ones "
        "count by default) until the refusal's reason clears."),
    "STAGE_MAX_REACHED": Refusal(
        "The current stage has started all the iterations its "
        "iterations.max allows.",
        "Move on to a next stage if this one is complete; otherwise the "
        "stage cannot finish and the session should be closed."),
    "STAGE_AMBIGUOUS": Refusal(
        "The pattern or plan could run in more than one allowed stage right now.",
        "Repeat the call (execute_pattern or submit_plan) with stage=<name> to "
        "choose; the refusal lists a template for each option."),
    "MAX_CYCLES": Refusal(
        "The superflow has run all the cycles its max_cycles allows.",
        "Close the session; open a new one if the goal genuinely needs "
        "more cycles."),

    # -- per-tool rules and guards ------------------------------------------ #
    "RULE_LIMIT": Refusal(
        "A per-tool call limit in the policy's rules is used up.",
        "The budget does not reset within its scope — continue with a "
        "different tool, or start a new execution/session if the limit "
        "was per-execution."),
    "LOOP_BUDGET": Refusal(
        "The execution used its loop_guard call budget.",
        "Recount to close this execution out; start a new one if there "
        "is genuinely more to do."),
    "REPEAT_CALL": Refusal(
        "The identical call (same tool, same arguments) was already made.",
        "Vary the arguments, or use what the previous call returned "
        "instead of repeating it."),
    "CALL_IN_PROGRESS": Refusal(
        "A call that was let through has not finished yet.",
        "Wait for it to finish, then make this call again."),
    "INJECTION_UNRESOLVED": Refusal(
        "The policy injects an argument for this tool that is not "
        "available yet.",
        "The value comes from earlier evidence — make the call that "
        "produces it first."),
    "MISSING_REASON": Refusal(
        "The call carried no reason; every gated call is ledgered with one.",
        "Pass a short reason saying why this call is needed now."),

    # -- classification and exposure ---------------------------------------- #
    "TOOL_BLOCKED": Refusal(
        "The tool is classified blocked and can never be called.",
        "There is no way to call it — choose a different tool. Removing "
        "the block is an operator decision, not a runtime one."),

    # -- action bundles ----------------------------------------------------- #
    "NO_APPROVAL_BLOCK": Refusal(
        "declare_actions was used, but nothing ahead in the pattern needs "
        "these calls declared: no step under an approval that is not yet "
        "declared for, and no step where one of these tools needs approval.",
        "Call the tools of the current step directly."),
    "TOOL_NOT_BUNDLEABLE": Refusal(
        "The tool is not one of the steps the approval covers, so it "
        "cannot be declared under it.",
        "Remove it from the declaration and call it normally."),
    "NOT_IN_BUNDLE": Refusal(
        "The step is under an approval, or the tool needs one by a rule, "
        "and this call was not declared (or its declared calls are used "
        "up).",
        "Declare the exact calls with declare_actions, wait for the "
        "approval, then trigger them."),
    "ALIAS_NOT_REDEEMABLE": Refusal(
        "An argument holds a stand-in for a hidden value, at a tool or "
        "argument where the policy does not let it be turned back.",
        "Pass the stand-in only where the refusal says it may go."),
    "ALREADY_DECLARED": Refusal(
        "The step has already had its declaration. A step that is under "
        "no approval is declared for once, with every call in it that "
        "needs approval.",
        "Recount the execution and start again to make further calls "
        "that need approval."),
    "BUNDLE_UNAPPROVED": Refusal(
        "An approval asked for in this execution has not been decided yet.",
        "Wait for the decision; no call is let through until then."),
    "APPROVAL_DENIED": Refusal(
        "The approval the step is under was denied.",
        "Recount the execution; the denied calls cannot be made in it."),
    "BUNDLE_SIZE": Refusal(
        "More calls were declared than the approval takes.",
        "Declare no more calls than the approval takes."),

    # -- request shape ------------------------------------------------------ #
    "BAD_REQUEST": Refusal(
        "The arguments were malformed or self-contradictory.",
        "The message names the offending field — correct it and retry."),
    "PLAN_SCHEMA_NOT_READ": Refusal(
        "A plan was submitted without the token that comes with the plan "
        "schema.",
        "Ask for the plan schema for this session, write the plan to match "
        "it, and submit it with the plan_token returned."),
    "PLAN_SCHEMA_STALE": Refusal(
        "The plan_token is not the one for this session and its policy.",
        "Ask for the plan schema again and use the plan_token it returns."),
    "PLAN_REJECTED": Refusal(
        "The submitted ad-hoc plan is not acceptable under the policy.",
        "The message says which step and why; adjust the plan or run a "
        "named pattern instead."),
    "WAIT_DISABLED": Refusal(
        "The wait tool is turned off in the policy in force.",
        "Proceed without waiting, or recount to park the execution."),
}


def recovery_for(code: str) -> str | None:
    """The generic way forward for a refusal code, if it is catalogued."""
    entry = REFUSALS.get(code)
    return entry.recovery if entry else None
