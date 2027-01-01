import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function reply(data: Record<string, unknown>, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json",
    },
  });
}

async function hashCode(code: string): Promise<string> {
  const bytes = new TextEncoder().encode(code);
  const digest = await crypto.subtle.digest("SHA-256", bytes);

  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (req.method !== "POST") {
    return reply({ error: "Method not allowed." }, 405);
  }

  try {
    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
    const serviceKey = Deno.env.get("MATHNASIUM_SERVICE_ROLE_KEY");

    if (!supabaseUrl || !anonKey || !serviceKey) {
      return reply({
        error: "Required backend configuration is missing.",
      }, 500);
    }

    const authorization = req.headers.get("Authorization");

    if (!authorization?.startsWith("Bearer ")) {
      return reply({
        error: "Please log in before redeeming your code.",
      }, 401);
    }

    const token = authorization.replace("Bearer ", "").trim();

    const authClient = createClient(supabaseUrl, anonKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
      },
    });

    const {
      data: { user },
      error: authError,
    } = await authClient.auth.getUser(token);

    if (authError || !user) {
      return reply({
        error: "Your login session is invalid. Please log in again.",
      }, 401);
    }

    let body: { code?: string };

    try {
      body = await req.json();
    } catch {
      return reply({ error: "Invalid request data." }, 400);
    }

    const code = String(body.code || "").trim();

    if (!/^\d{8}$/.test(code)) {
      return reply({
        error: "Enter a valid eight-digit activation code.",
      }, 400);
    }

    const admin = createClient(supabaseUrl, serviceKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
      },
    });

    const codeHash = await hashCode(code);

    const { data, error } = await admin.rpc(
      "redeem_activation_code_secure",
      {
        p_code_hash: codeHash,
        p_user_id: user.id,
      },
    );

    if (error) {
      console.error("Redemption database error:", error.message);

      return reply({
        error: error.message.includes("already been used") ||
          error.message.includes("invalid")
          ? "This activation code is invalid or has already been redeemed."
          : error.message.includes("unavailable")
          ? "This subscription plan is currently unavailable."
          : error.message.includes("Student account")
          ? "Only registered student accounts can redeem activation codes."
          : "We could not activate your subscription. Please try again.",
      }, 400);
    }

    return reply({
      success: true,
      message: "Your subscription has been activated successfully.",
      subscription: data,
    });
  } catch (error) {
    console.error("Activation redemption error:", error);

    return reply({
      error: "An unexpected error occurred. Please try again.",
    }, 500);
  }
});
