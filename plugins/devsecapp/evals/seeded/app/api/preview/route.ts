export async function GET(req: Request) {
  const target = new URL(req.url).searchParams.get("url")!;
  const res = await fetch(target);
  return new Response(await res.text());
}
