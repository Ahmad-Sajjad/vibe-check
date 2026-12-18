import { createClient } from "@supabase/supabase-js";

const url = import.meta.env.VITE_SUPABASE_URL;

export const supabase = createClient(url, import.meta.env.VITE_SUPABASE_ANON_KEY);

// Admin client so the leaderboard can read everyone's habits
export const supabaseAdmin = createClient(url, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY);
