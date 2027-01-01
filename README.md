# Workout Tracker

Daily workouts for dumbbells, kettlebells and the Peloton, adjusted to WHOOP recovery and game days.

- `public/index.html`: the whole app
- `netlify/functions/api.mts`: passcode, saved workouts, WHOOP sign-in and data
- Needs `WHOOP_CLIENT_ID` and `WHOOP_CLIENT_SECRET` in Netlify's environment variables
- WHOOP redirect URL: `https://ornate-starlight-7809dd.netlify.app/api/whoop/callback`

Pushing to `main` deploys to Netlify.
