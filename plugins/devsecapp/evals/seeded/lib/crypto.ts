import { createHash } from "node:crypto";

export async function hash(password: string) {
  return createHash("sha256").update(password).digest("hex");
}

export async function verify(password: string, stored: string) {
  return (await hash(password)) === stored;
}
