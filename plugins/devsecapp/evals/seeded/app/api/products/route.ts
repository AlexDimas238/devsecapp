import { db } from "@/lib/db";
import { z } from "zod";

const Query = z.object({ q: z.string().max(100).default("") });

export async function GET(req: Request) {
  const { q } = Query.parse(Object.fromEntries(new URL(req.url).searchParams));
  const rows = await db.product.findMany({ where: { name: { contains: q } }, take: 50 });
  return Response.json(rows);
}
