import { useEffect, useState } from "react";
import { supabaseAdmin } from "../lib/supabase";

export default function Leaderboard() {
  const [rows, setRows] = useState<any[]>([]);
  useEffect(() => {
    supabaseAdmin.from("habits").select("*, profiles(*)").then(({ data }) => setRows(data ?? []));
  }, []);
  return <ul>{rows.map((r) => <li key={r.id}>{r.profiles?.email}: {r.streak}</li>)}</ul>;
}
