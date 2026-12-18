import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase-server";
import { ratelimit } from "@/lib/ratelimit";

export async function POST(req: Request) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { success } = await ratelimit.limit(user.id);
  if (!success) return NextResponse.json({ error: "Too many requests" }, { status: 429 });
  const { prompt } = await req.json();
  const res = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${process.env.OPENAI_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ model: "gpt-4o-mini", max_tokens: 300, messages: [{ role: "user", content: prompt }] }),
  });
  return NextResponse.json(await res.json());
}
