import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-admin-setup-key",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const usernamePattern = /^[a-z0-9][a-z0-9._-]{2,31}$/;
const internalEmailDomain = "username-login.invalid";

function respond(body: Record<string, unknown>, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function normalizeUsername(value: unknown): string {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

async function matchesAdminKey(supplied: string, expected: string): Promise<boolean> {
  const encoder = new TextEncoder();
  const [suppliedHash, expectedHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(supplied)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
  ]);
  const suppliedBytes = new Uint8Array(suppliedHash);
  const expectedBytes = new Uint8Array(expectedHash);
  let difference = 0;
  for (let index = 0; index < suppliedBytes.length; index += 1) {
    difference |= suppliedBytes[index] ^ expectedBytes[index];
  }
  return difference === 0;
}

Deno.serve(async (request) => {
  if (request.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }
  if (request.method !== "POST") {
    return respond({ error: "Method not allowed." }, 405);
  }
  if (Number(request.headers.get("content-length") || 0) > 4096) {
    return respond({ error: "Request is too large." }, 413);
  }

  let body: Record<string, unknown>;
  try {
    body = await request.json();
  } catch {
    return respond({ error: "Invalid request." }, 400);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const publishableKey = Deno.env.get("SUPABASE_ANON_KEY");
  if (!supabaseUrl || !serviceRoleKey || !publishableKey) {
    return respond({ error: "Username sign-in is not configured." }, 500);
  }

  const adminClient = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  if (body.action === "create_user") {
    const expectedAdminKey = Deno.env.get("USERNAME_ADMIN_KEY");
    const suppliedAdminKey = request.headers.get("x-admin-setup-key") || "";
    if (!expectedAdminKey) {
      return respond({ error: "Administrator account creation is not configured." }, 503);
    }
    if (suppliedAdminKey.length > 256) {
      return respond({ error: "Unauthorized." }, 401);
    }
    if (!(await matchesAdminKey(suppliedAdminKey, expectedAdminKey))) {
      return respond({ error: "Unauthorized." }, 401);
    }

    const username = normalizeUsername(body.username);
    const password = typeof body.password === "string" ? body.password : "";
    if (!usernamePattern.test(username)) {
      return respond({
        error: "Username must be 3–32 characters: letters, numbers, dots, underscores, or hyphens.",
      }, 400);
    }
    if (password.length < 12 || password.length > 72) {
      return respond({ error: "Password must be between 12 and 72 characters." }, 400);
    }

    const { data: existingAccount, error: lookupError } = await adminClient
      .from("username_accounts")
      .select("user_id")
      .eq("username", username)
      .maybeSingle();
    if (lookupError) {
      return respond({ error: "Could not verify the username. Check the database setup." }, 500);
    }
    if (existingAccount) {
      return respond({ error: "That username is already in use." }, 409);
    }

    const { data, error } = await adminClient.auth.admin.createUser({
      email: `${username}@${internalEmailDomain}`,
      password,
      email_confirm: true,
      user_metadata: { username },
    });
    if (error || !data.user) {
      return respond({ error: "Could not create that account. The username may already be in use." }, 400);
    }
    return respond({ username: data.user.user_metadata.username });
  }

  if (body.action !== "login") {
    return respond({ error: "Invalid request." }, 400);
  }

  const username = normalizeUsername(body.username);
  const password = typeof body.password === "string" ? body.password : "";
  if (!usernamePattern.test(username) || !password || password.length > 72) {
    return respond({ error: "Invalid username or password." }, 401);
  }

  const { data: account, error: lookupError } = await adminClient
    .from("username_accounts")
    .select("user_id")
    .eq("username", username)
    .maybeSingle();
  if (lookupError) {
    return respond({ error: "Username sign-in is temporarily unavailable." }, 500);
  }

  const authClient = createClient(supabaseUrl, publishableKey, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
  });
  const { data, error } = await authClient.auth.signInWithPassword({
    email: account ? `${username}@${internalEmailDomain}` : `unknown@${internalEmailDomain}`,
    password,
  });
  if (!account || error || !data.session) {
    return respond({ error: "Invalid username or password." }, 401);
  }

  return respond({
    access_token: data.session.access_token,
    refresh_token: data.session.refresh_token,
  });
});
