import { createClient } from "@/lib/supabase-server";

export default async function Dashboard() {
  const supabase = createClient();
  const { data: orders } = await supabase.from("orders").select("*");
  return <pre>{JSON.stringify(orders, null, 2)}</pre>;
}
