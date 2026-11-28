import { sql } from "@/lib/db";

export async function GET(req: Request) {
  const q = new URL(req.url).searchParams.get("q") ?? "";
  const rows = await sql.unsafe("SELECT id, name FROM products WHERE name LIKE '%" + q + "%'");
  return Response.json(rows);
}
