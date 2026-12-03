Tool concurrency
================

What the live LLM does while a tool runs.

The LLM's *tokens* are paused while a tool is running; the *agent* is not.

What the pause looks like
------------------------
When a tool call is dispatched, the agent loop hands it off to the executor
and then waits for the tool's result (or a timeout / error) before feeding the
next prompt back to the model. Your stream of "Thought: ..." tokens stops, the
chat panel shows the tool being executed, and the LLM literally stops generating
text. It is not "thinking" in the background during that window — it is blocked
on the same I/O the rest of the loop is blocked on.

From the host process's point of view the LLM itself is a fire-and-forget
language model call. The frontend side-tracks it by not sending another prompt.

The model is in stasis while tools run
--------------------------------------
The model is paused, and when the tool outcome
arrives (stdout, exit status, errors, structured result), the agent appends it
to the context and continues the loop, which means the model gets a new prompt
and resumes. Nothing else the model is doing needs to be tracked during the
pause — the only thing that could land in the meantime is an interrupt.

Interrupted tool runs
---------------------
An external signal (for example an `esc`/`interrupt` key) can cancel the tool
run before it completes. That cancels the tool and the agent loop; it is not a
model generation interrupt. The model was not running during the pause, so there
is nothing to interrupt there — the interrupt is handled at the tool/loop layer,
not inside the model call.

The relevant layer is the agent loop, not the LLM runtime. The loop is the
thing that is blocked and the thing that resumes. The model is only running when
the loop has a prompt ready to send.

Workflow pre-definition
------------------------
The engagement you started just by talking to the LLM is not a pre-defined
workflow. It is an open engagement.

Argus ships a small set of pre-built engagement flows (for example replay and
diagnostics) that are driven by explicit UI actions, but the general case is a
free-form chat engagement where the agent runs live, picks tools opportunistically,
and is guided by the user's prompts. SQL injection against a target you type in is
not a canned flow — it is the agent applying its tooling dynamically inside a normal
engagement.

So your reading is right on both counts: the LLM is paused while tools run, and
the engagement you started by talking is just a normal engagement, not a
pre-defined workflow. The concurrency and control points to check are the agent
loop (pauses/resumes, interrupts), the tool executor (runs tools, reports back,
handles cancel), and the engagement lifecycle (free-form vs. pre-built flows).

For the code side of it, look at:

- the agent loop's tool dispatch and result handling
- the tool executor / MCP tool runner and how it returns outcomes
- the engagement / coordinator layer and what distinguishes a free-form engagement
  from a pre-built flow
