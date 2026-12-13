import { handleApiRequest } from "./_dist/demo/handler.mjs";

export default async function handler(req, res) {
  await handleApiRequest(req, res);
}
