# Contributing

Thanks for helping. Small, focused pull requests are the easiest to review and merge.

## Getting started

```bash
npm install
npm run check   # lint, typecheck and tests must pass
```

## Adding a check

Each tool lives in one file in `src/tools/` and has three parts:

1. **A run function** that takes validated input and a `Config`, and returns a plain object. Resolve targets with `resolveTarget()` from `src/guard.ts`, never by calling DNS and connecting yourself, so the public-address policy applies.
2. **A format function** that turns the result into short Markdown. Lead with the verdict, then a table, then fixes.
3. **Registration** in `src/server.ts` with a clear description, a zod input schema and `readOnlyHint: true`. Add a CLI command in `src/cli.ts` if it's useful from a terminal.

Make network dependencies injectable (see `dualstack.ts` and `email.ts`) so tests don't need the internet, and add tests in `tests/`.

## Ground rules

- Read-only: tools must never change anything on the target.
- No new runtime dependencies without discussing it first in an issue.
- Messages should say what's wrong *and* what to do about it, in plain English.
- Run `npm run check` before pushing. CI runs it on Node 20, 22 and 24.

## Good first issues

Issues labelled `good first issue` are scoped so you can finish one in an evening. Comment on an issue before starting so two people don't build the same thing.
