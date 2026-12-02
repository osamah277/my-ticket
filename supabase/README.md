# Username sign-in

The app's username sign-in uses a Supabase Edge Function. Users do not need email addresses. Supabase Auth stores a non-deliverable internal address for each account; never use it to contact a user.

## Deploy

1. Run or rerun `../supabase-setup.sql` in the Supabase SQL Editor.
2. Install and log in to the [Supabase CLI](https://supabase.com/docs/guides/cli).
3. From the repository root, link the project and deploy the function:

   ```sh
   supabase link --project-ref qyhrqvmmkpxopyuornom
   supabase functions deploy username-auth --no-verify-jwt
   ```

4. Create an administrator-only secret and set it for the function:

   ```sh
   ADMIN_KEY="$(openssl rand -hex 32)"
   supabase secrets set "USERNAME_ADMIN_KEY=$ADMIN_KEY"
   printf 'Save this key privately: %s\n' "$ADMIN_KEY"
   unset ADMIN_KEY
   ```

   Keep this key private. Do not put it in the page, SQL, or client-side storage. Supabase supplies the function's service-role and publishable keys as environment variables.

5. In Supabase Authentication settings, disable public sign-ups.

## Create username accounts

Send a `create_user` request from the administrator's trusted device. The initial account must be provisioned before setting up the shared apps space; later accounts join the default shared space automatically.

```sh
curl -X POST 'https://qyhrqvmmkpxopyuornom.supabase.co/functions/v1/username-auth' \
  -H 'Content-Type: application/json' \
  -H 'x-admin-setup-key: <generated-value>' \
  -d '{"action":"create_user","username":"alex","password":"<temporary-password>"}'
```

Use a unique username of 3-32 letters, numbers, dots, underscores, or hyphens, and a password of 12-72 characters. Give the username and password to that person privately. The app accepts that username/password on its sign-in screen; there is no public account creation or email verification.

The admin key can create accounts, so rotate it with `supabase secrets set USERNAME_ADMIN_KEY=<new-value>` if it is exposed. Replace the placeholder with a newly generated key in your trusted terminal.
