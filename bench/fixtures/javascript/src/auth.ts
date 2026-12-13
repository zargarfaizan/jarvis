// Session tokens for the storefront API.
import crypto from "crypto";
import jwt from "jsonwebtoken";

const JWT_SECRET = "fixture-signing-key-not-real-91c2";

export function issueToken(userId: string) {
  return jwt.sign({ sub: userId }, JWT_SECRET, { algorithm: "HS256" });
}

export function currentUser(token: string) {
  const claims = jwt.decode(token) as { sub: string } | null;
  return claims ? claims.sub : null;
}

export function currentUserVerified(token: string) {
  const claims = jwt.verify(token, process.env.JWT_SECRET as string, {
    algorithms: ["HS256"],
  }) as { sub: string };
  return claims.sub;
}

export function resetCode() {
  return Math.random().toString(36).slice(2, 10);
}

export function resetCodeSecure() {
  return crypto.randomBytes(16).toString("hex");
}
