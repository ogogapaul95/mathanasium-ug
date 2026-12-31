
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, apikey, content-type, x-client-info, x-supabase-api-version",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function reply(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

async function hashCode(code: string): Promise<string> {
  const bytes = new TextEncoder().encode(code);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function generateCode(): string {
  const limit = Math.floor(4294967296 / 100000000) * 100000000;
  const random = new Uint32Array(1);

  do {
    crypto.getRandomValues(random);
  } while (random[0] >= limit);

  return String(random[0] % 100000000).padStart(8, "0");
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (req.method !== "POST") {
    return reply({ error: "Method not allowed." }, 405);
  }

  try {
    const url = Deno.env.get("SUPABASE_URL");
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");

    if (!url || !anonKey || !serviceKey) {
      return reply({ error: "Server configuration incomplete." }, 500);
    }

    const authHeader = req.headers.get("Authorization");

    if (!authHeader?.startsWith("Bearer ")) {
      return reply({ error: "Authentication required." }, 401);
    }

    const token = authHeader.slice(7);

    const authClient = createClient(url, anonKey);
    const { data: userData, error: authError } =
      await authClient.auth.getUser(token);

    if (authError || !userData.user) {
      return reply({ error: "Invalid authentication." }, 401);
    }

    const admin = createClient(url, serviceKey);

    const { data: profile, error: profileError } = await admin
      .from("profiles")
      .select("role")
      .eq("id", userData.user.id)
      .maybeSingle();

    if (profileError || profile?.role !== "owner") {
      return reply({ error: "Owner access required." }, 403);
    }

    const body = await req.json();
    const plan = String(body.plan || "").trim();
    const quantity = Number(body.quantity);

    if (!plan || !Number.isInteger(quantity) ||
        quantity < 1 || quantity > 50) {
      return reply({
        error: "Choose a valid plan and quantity from 1 to 50.",
      }, 400);
    }

    const { data: planData, error: planError } = await admin
      .from("subscription_plans")
      .select("plan, active")
      .eq("plan", plan)
      .maybeSingle();

    if (planError || !planData || !planData.active) {
      return reply({ error: "This subscription plan is unavailable." }, 400);
    }

    const generated: { code: string; plan: string }[] = [];

    for (let i = 0; i < quantity; i++) {
      let saved = false;

      for (let attempt = 0; attempt < 5 && !saved; attempt++) {
        const code = generateCode();
        const digest = await hashCode(code);

        const { data: existing, error: lookupError } = await admin
          .from("activation_codes")
          .select("id")
          .eq("code", digest)
          .maybeSingle();

        if (lookupError) {
          return reply({ error: "Could not verify code uniqueness." }, 500);
        }

        if (existing) continue;

        const { error: insertError } = await admin
          .from("activation_codes")
          .insert({ code: digest, plan });

        if (insertError) {
          return reply({
            error: "Code saving failed. Please check the database setup.",
            generated_count: generated.length,
          }, 500);
        }

        generated.push({ code, plan });
        saved = true;
      }

      if (!saved) {
        return reply({
          error: "Could not generate a unique code. Please try again.",
          generated_count: generated.length,
        }, 500);
      }
    }

    return reply({
      success: true,
      generated_count: generated.length,
      codes: generated,
    });

  } catch {
    return reply({ error: "Unexpected server error." }, 500);
  }
});
