# SMTPing remote MCP server

Remote MCP server for [SMTPing](https://smtping.com) email verification, at:

```
https://mcp.smtping.com/mcp
```

Transport: Streamable HTTP (stateless, JSON responses). Auth: OAuth 2.1 with PKCE and dynamic client registration; the user pastes their SMTPing API key on the SMTPing consent page. Clients without OAuth can send the key in an `X-API-Key` header.

## Tools

| Tool | What it does | Cost |
| --- | --- | --- |
| `verify_email` | Verifies one address: status plus band (safe, avoid, judgement) | 1 ping |
| `verify_list` | Bulk job, deduplicated, up to 100,000 addresses | 1 ping per unique address |
| `verify_text` | Verifies every address found in raw text or CSV content, duplicates removed | 1 ping per unique address |
| `get_bulk_job` | Progress (processed, total, remaining, counts so far) and results of a bulk job, up to 1,000 rows per call (`offset`, `limit`, `band`) | free |
| `cancel_bulk_job` | Cancel a bulk job: what was checked stays charged, the rest comes back unknown and free | free |
| `list_bulk_jobs` | Your bulk jobs from every source (dashboard, API, MCP, integrations), newest first: how far along is my list? | free |
| `check_threat` | One lookup in the spamtrap, disposable, spambot or complainer list | 1 ping |
| `verify_offline` | Pre-send check from SMTPing data only (lists, MX, earlier verdict), no SMTP | 1 ping for a reject or earlier verdict, free when unknown |
| `check_catchall` | Is this domain catch-all? Cached per domain | 1 ping, free when cached or unknown |
| `get_credits` | Remaining pings and plan | free |

Unknown results and addresses on your own allow list are never charged; 25 free pings per day per account.

### Large lists

- `verify_text` takes the content as it is: any columns, one address per line or free text. For a file too large for one call, split it and call once per part.
- `get_bulk_job` returns up to 1,000 rows. While `next_offset` is not null, call it again with `offset` = `next_offset`. `band` keeps only the safe, avoid or judgement rows.
- To read a file from disk or write the results to a CSV, use the local server.

## Connect

- **Claude**: Settings > Connectors > Add custom connector, URL `https://mcp.smtping.com/mcp`.
- **ChatGPT**: Settings > Apps & Connectors > Create, URL `https://mcp.smtping.com/mcp`, authentication OAuth.
- **Other clients** (Cursor, VS Code, Windsurf): add a remote server with the same URL.

For a local stdio server, use [`@smtping/mcp`](https://github.com/smtping/smtping-mcp).

## Security

- The API key is checked against SMTPing, then encrypted (AES-256-GCM) inside the access and refresh tokens. The server stores nothing.
- Access tokens last 7 days, refresh tokens 1 year. Rotating the API key in SMTPing revokes every token built from it.
- PKCE S256 is required; the consent page cannot be framed.

## Deploy (Netlify)

1. New site from this repository; build settings come from `netlify.toml`.
2. Environment variable `TOKEN_SECRET`: a random string of 32 characters or more. Changing it signs every user out.
3. Optional `PUBLIC_URL` = `https://mcp.smtping.com`.
4. Custom domain `mcp.smtping.com` (CNAME to the Netlify site).

## Links

- Website: [smtping.com](https://smtping.com)
- API docs: [smtping.com/docs](https://smtping.com/docs)
- Local MCP server: [smtping/smtping-mcp](https://github.com/smtping/smtping-mcp)
- Support: support@smtping.com
- Blog: [SMTPedia](https://smtpedia.com)
