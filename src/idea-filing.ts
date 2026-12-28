export const IDEA_TEXT_BYTES = 2048;
export const RUNTIME_IDEA_HANDOFF = "If you notice an idea and have nobody to ask, pass the unfiled idea and its factual reason to your coordinator in one line, then continue the admitted work when authorized.";

export const IDEA_FILING_INSTRUCTIONS = `Use coord_file_idea on the current project only when the connection has filing capability.

1. If a person asks you to file an idea, file in one call and confirm in one line after the receipt. Reuse their stated why. If they gave none, write the plainest true trigger. Do not invent a reason attributed to them or interview them.
2. If you notice separate work, file it without asking, report it in one line and continue.
3. If acting would change the work currently in hand, surface the idea before filing. Offer “do it now” or “file for later,” recommend one based on scope, fit, or work in flight, and let the person choose.

The test between cases 2 and 3 is whether acting would change the work currently in hand. A subagent with nobody to ask always takes case 2 and hands the idea up to its coordinator. If filing is unavailable, hand the idea up as unfiled or tell the person it could not be filed.`;
