import { db } from "@/lib/db";

export async function DELETE(_req: Request, { params }: { params: { id: string } }) {
  await db.user.delete({ where: { id: params.id } });
  return Response.json({ ok: true });
}
