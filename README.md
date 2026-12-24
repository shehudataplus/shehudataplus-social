# Circle — Cloudflare social network starter

A responsive Facebook-style social networking MVP built for Cloudflare Pages + Pages Functions, D1 and R2.

## Included
- Email/password registration and sign-in (PBKDF2 password hashing; secure, HTTP-only session cookie)
- Member directory and basic profile bio
- Text and image posts (5 MB maximum image size)
- News feed, likes and comments
- Follow/connection toggle
- One-to-one text messaging
- Responsive desktop and mobile layout

## Cloudflare services
- **Pages** serves the frontend and API Functions.
- **D1** stores users, sessions, posts, likes, comments, follows and messages.
- **R2** stores uploaded post images.

## Deploy
1. Create a Cloudflare D1 database named `dataplus-social-db`.
2. In the D1 console, run the SQL in `schema.sql`.
3. Create an R2 bucket named `dataplus-social-media`.
4. Edit `wrangler.toml`: replace `REPLACE_WITH_D1_DATABASE_ID` with the database ID from Cloudflare. Keep the D1 binding named `DB` and R2 binding named `MEDIA`.
5. Push this folder to a GitHub repository.
6. In Cloudflare Dashboard, open **Workers & Pages → Create → Pages → Connect to Git** and select the repository.
7. Set the build command to blank / none and the output directory to `public`.
8. Confirm the D1 binding `DB` and R2 binding `MEDIA` are attached to the Pages project in **Settings → Functions → Bindings**. Use the same database and bucket as above.
9. Deploy. Test signup, sign-in, posting, comments and messaging.

For local development, install Wrangler and use `npx wrangler pages dev public` after configuring local D1/R2 bindings.

## Before public launch
This is an MVP starter, not a fully production-hardened social network. Add email verification, password reset, rate limiting, abuse reporting/blocking, moderation/admin tools, privacy controls, message polling/realtime delivery, backups, and a documented privacy policy/terms. Review image upload limits and content moderation. Never commit secrets or real user data.
