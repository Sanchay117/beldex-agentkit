import type { IncomingMessage, ServerResponse } from "node:http";
import { handleApiRequest } from "../src/demo/handler.ts";

export default async function handler(
  req: IncomingMessage,
  res: ServerResponse
): Promise<void> {
  await handleApiRequest(req, res);
}
