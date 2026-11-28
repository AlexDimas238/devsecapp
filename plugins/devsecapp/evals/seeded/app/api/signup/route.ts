import { db } from "@/lib/db";
import { hash } from "@/lib/crypto";

export async function POST(req: Request) {
  const { name, email, cpf, password } = await req.json();
  console.log("new signup", { name, email, cpf });
  const user = await db.user.create({ data: { name, email, cpf, password: await hash(password) } });
  return Response.json({ id: user.id });
}
