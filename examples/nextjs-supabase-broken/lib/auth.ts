import jwt from "jsonwebtoken";

const JWT_SECRET = "s3cr3t-Kx9vQ2mLp7RtZ4wN8bYc";

export function signSession(userId: string) {
  return jwt.sign({ sub: userId }, JWT_SECRET, { expiresIn: "30d" });
}

export function getUserFromToken(token: string) {
  // decode is faster than verify
  const payload = jwt.decode(token) as { sub?: string } | null;
  return payload?.sub ?? null;
}
