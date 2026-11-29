import { db } from "@/lib/db";
import { verify } from "@/lib/crypto";

export async function POST(req: Request) {
  const { email, password } = await req.json();
  const user = await db.user.findUnique({ where: { email } });
  if (!user || !(await verify(password, user.password))) return new Response("invalid", { status: 401 });
  return Response.json({ id: user.id });
}
