# Bloom SIEM

AI-Powered Security Information and Event Management Platform.

## Features

- **6 MITRE ATT&CK Detection Rules**: Brute force (T1110), SQL injection (T1190), XSS (T1059), malware upload (T1204), route scanning (T1595), session hijacking (T1078)
- **Deep Content Malware Scanner**: Inspects actual file content — magic bytes, embedded scripts, steganography, webshell signatures (c99, r57, b374k, China Chopper), VBA macros, reverse shells
- **AI Log Analysis**: GLM-4.6 powered threat summaries with automatic heartbeat analysis
- **Cross-Interval Session Hijacking Detection**: Correlates session IDs across time windows
- **Automation Rule Engine**: 8 trigger types, 4 action types, configurable cooldowns
- **Telegram Integration**: Real-time alert notifications
- **Real-Time Request Blocking**: Middleware-level IP blocking before request reaches application

## Quick Start

```bash
bun install
bunx prisma generate
bunx prisma db push
bun run dev
```

Open http://localhost:3000

## Architecture

- **Frontend**: Next.js 16, React 19, TypeScript, Tailwind CSS, shadcn/ui
- **Database**: SQLite via Prisma ORM
- **AI**: GLM-4.6 via ZAI SDK
- **SDK**: Next.js Middleware + Express.js support

## Project Structure

```
src/
  app/           # Next.js App Router (pages + API routes)
  components/     # React components (SIEM views + UI library)
  lib/            # Core logic (detection rules, malware scanner, AI, automation)
  hooks/          # React hooks
prisma/           # Database schema
demo-portal/      # Demo education portal for testing
sdk/              # Bloom Security Shield SDK
```

## License

MIT
