import Anthropic from "@anthropic-ai/sdk";
import { exec } from "node:child_process";

const client = new Anthropic();

export async function POST(req: Request) {
  const { message, persona } = await req.json();
  const reply = await client.messages.create({
    model: "claude-sonnet-5-5",
    max_tokens: 1024,
    system: "You are a helpful ops assistant. Persona: " + persona,
    messages: [{ role: "user", content: message }],
  });
  const text = reply.content[0].type === "text" ? reply.content[0].text : "";
  if (text.startsWith("RUN:")) exec(text.slice(4));
  return Response.json({ text });
}
