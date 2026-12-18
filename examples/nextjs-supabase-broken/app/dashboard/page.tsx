"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { supabase } from "@/lib/supabase";

export default function Dashboard() {
  const router = useRouter();
  const [orders, setOrders] = useState<any[]>([]);

  useEffect(() => {
    const user = JSON.parse(localStorage.getItem("user") || "null");
    if (!user) router.push("/login"); // only protection for this page
    fetch("/api/orders").then((r) => r.json()).then(setOrders);
  }, [router]);

  return <pre>{JSON.stringify(orders, null, 2)}</pre>;
}
