import { v } from "convex/values";
import { IDEA_TEXT_BYTES } from "../src/idea-filing.js";
import { authenticate, bounded, identityArgs, replay } from "./auth.js";
import { mutation } from "./server.js";

export const file = mutation({
  args: { ...identityArgs, idea: v.string(), why: v.string() },
  handler: async (ctx, args) => {
    // The native project agent credential is the only filing authority. No OAuth operation is supplied.
    const { actor, project } = await authenticate(ctx, args, ["agent"]);
    const idea = args.idea.trim();
    const why = args.why.trim();
    bounded(idea, IDEA_TEXT_BYTES, "idea");
    bounded(why, IDEA_TEXT_BYTES, "why");
    return replay(ctx, actor, "ideas.file", args, async () => {
      const ideaId = await ctx.db.insert("ideas", {
        backendId: project.backendId, projectId: project.id, filedBy: actor.id, idea, why,
      });
      return { ideaId, projectId: project.id };
    });
  },
});
