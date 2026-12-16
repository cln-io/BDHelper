/** get_documentation: the curated documentation of src/mcp/docs.ts. */
import { z } from 'zod';
import { DOC_TOPICS, documentation } from '../docs.js';
import { defineTool } from '../registry.js';

export const getDocumentation = defineTool({
  name: 'get_documentation',
  title: 'Documentation',
  description: 'How these tools work: field meanings, statuses, limits, error codes, and what only the dashboard can do. '
    + 'Arg: topic (omit for the overview and the topic list).',
  input: z.object({
    topic: z.enum(DOC_TOPICS).optional().describe('One topic; omit for the overview.'),
  }),
  readOnly: true,
  role: 'user',
  handler: async (ctx, args) => documentation(args.topic, ctx.deps.config.publicOrigin),
});
