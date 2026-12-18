import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase-server";

export async function GET() {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { data } = await supabase.from("orders").select("*");
  return NextResponse.json(data);
}

export async function POST(req: Request) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { total } = await req.json();
  const { data, error } = await supabase.from("orders").insert({ total, user_id: user.id }).select();
  if (error) return NextResponse.json({ error: "Could not create order" }, { status: 400 });
  return NextResponse.json(data);
}
