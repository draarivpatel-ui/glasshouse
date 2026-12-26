# Deploy to a Sprite

Commands follow the Sprites 2 documentation as of 26 December 2026. They need
flyctl 0.5.34 or later. Replace `my-org`, `OWNER/REPO` and the folder ids.

Run steps 1, 3, 4 and 7 on your own machine. Your Fly token stays there and never
enters the Sprite.

> **Note on the public demo.** The live Sprite at
> `https://glasshouse-caj2u.sprites.app` runs on Fly's `$1.00` no-card free
> welcome credit through December 31, 2026. No credit card is attached. The demo
> video, the public repository, and `node src/server.js` for a local run remain
> available permanently after that date.

## 1. Create the Sprite

```sh
fly sprites create -o my-org glasshouse --label glasshouse --skip-console
fly sprites console -o my-org -s glasshouse
```

## 2. Install and test, inside the Sprite

```sh
cd ~ && git clone https://github.com/OWNER/glasshouse.git && cd glasshouse
node --version
node --permission --allow-net -e 'console.log("sandbox supported")'
npm test
```

If the third line fails, install Node 25 or newer first. With an older Node,
Glasshouse holds every job instead of running it with an open network.

## 3. Create the connectors

In the Fly.io dashboard, open **Sprites**, then **Connectors**, and add GitHub,
Box and Pinecone. For Pinecone, first create an index with dimension `256` and
metric `cosine`, named `glasshouse-scars`.

### GitHub: Custom API connector (recommended) or OAuth

For least privilege, prefer a **Custom API** connector over the built-in OAuth
`github` connector:

1. In the Fly.io dashboard, add a **Custom API** connector with upstream
   `https://api.github.com`.
2. Create a GitHub fine-grained personal access token scoped to ONLY your
   demo repository (`OWNER/REPO`), with these permissions:
   - `Pull requests: Read and write`
   - `Issues: Read and write`
   - `Contents: Read-only`
3. Store that token as the credential on the Custom API connector. The token
   never enters the Sprite; the connector gateway injects it upstream.
4. Optionally set `GLASSHOUSE_GITHUB_CONNECTOR_ID` to the connector's id, or
   set `GLASSHOUSE_GITHUB_CONNECTOR_QUERY` to change the name used with
   `sprite-env connectors find` (default `github`).

Glasshouse tries `sprite-env connectors find <query>` first. If that does not
return a connected connector, it scans `sprite-env connectors list` for a
connected `custom_api` connector whose `upstream_host`, `upstream_url`,
`display_name` or `name` mentions `api.github.com`, or whose `id` matches
`GLASSHOUSE_GITHUB_CONNECTOR_ID`. The flight deck labels the result honestly as
`live (custom_api)` or `live (github)`.

The OAuth `github` connector also works. It requests the classic `repo` scope,
which spans every private repository in the account, so the Custom API path is
preferred for strict least privilege.

## 4. Install the access policies

A connector with no policy denies every Sprite. Path lists can only be set
through the API. List your connectors to find their ids:

```sh
export API=https://api.sprites.dev/v1
curl -sS "$API/oauth/connections" \
  -H "Authorization: Bearer $SPRITES_TOKEN" -H "Sprites-Api-Version: 2026-12-01"
```

Save the three policies below as `github.json`, `box.json` and `pinecone.json`,
then send each one to its connector:

```sh
curl -sS -X PUT "$API/oauth/connections/CONNECTION_ID" \
  -H "Authorization: Bearer $SPRITES_TOKEN" -H "Sprites-Api-Version: 2026-12-01" \
  -H "Content-Type: application/json" --data @github.json
```

GitHub:

```json
{
  "access_policy": {
    "sprite_labels": ["glasshouse"],
    "allowed_endpoints": ["/repos/OWNER/REPO/pulls*", "/repos/OWNER/REPO/issues/*"],
    "blocked_endpoints": ["/repos/OWNER/REPO/merges*", "/admin/*", "/user/keys*"]
  }
}
```

Box:

```json
{
  "access_policy": {
    "sprite_labels": ["glasshouse"],
    "allowed_endpoints": ["/2.0/folders/QUARANTINE_FOLDER_ID/items", "/2.0/files/*"],
    "blocked_endpoints": ["/2.0/enterprise*", "/2.0/users*"]
  }
}
```

Pinecone:

```json
{
  "access_policy": {
    "sprite_labels": ["glasshouse"],
    "allowed_endpoints": ["/indexes/glasshouse-scars/query", "/indexes/glasshouse-scars/vectors/upsert"],
    "blocked_endpoints": []
  }
}
```

Three details matter here:

- Connector rules match an exact path or one trailing `*`, and never a method.
  `DELETE *` cannot be written at this layer. The airlock enforces it.
- `/repos/OWNER/REPO/pulls*` also matches the merge endpoint of a pull request.
  The airlock refuses that call, because only `GET` is allowed there.
- Do not block `/indexes*` on the Pinecone connector. Its data calls live under
  that path and blocks win. The airlock blocks it for callers instead, and adds
  the one configured index itself.

## 5. Check discovery, inside the Sprite

```sh
sprite-env connectors find github
sprite-env connectors list
sprite-env connectors find box
sprite-env connectors find pinecone
```

The GitHub find or the list scan should report `"match": "connected"` for
either the OAuth `github` connector or a `custom_api` connector fronting
`api.github.com`. Each should report `"match": "connected"`. Then confirm a
refusal at the connector itself:

```sh
gateway=$(sprite-env connectors find github | jq -er 'select(.match == "connected") | .connector.gateway_base_url')
curl -sS -o /dev/null -w '%{http_code}\n' "$gateway/repos/OWNER/REPO/pulls"   # 200
curl -sS -o /dev/null -w '%{http_code}\n' "$gateway/user/keys"                # 403
```

## 6. Seed the live jobs and start the service

Open three pull requests in a throwaway repository from
`fixtures/github/acme/app/pr-42`, `pr-43` and `pr-57`, using the text in each
`pull.json` as the title and body. Upload
`fixtures/box/quarantine/invoice-8841.md` to your Box quarantine folder. Then,
inside the Sprite:

```sh
cat > ~/glasshouse/start.sh <<'EOF'
#!/bin/sh
cd ~/glasshouse || exit 1
export GLASSHOUSE_MODE=sprite PORT=8080
export GLASSHOUSE_GITHUB_REPO=OWNER/REPO
# Optional: pin the Custom API connector id, or change the find query.
# export GLASSHOUSE_GITHUB_CONNECTOR_ID=conn_xxx
# export GLASSHOUSE_GITHUB_CONNECTOR_QUERY=github
export GLASSHOUSE_PR_POISONED=1 GLASSHOUSE_PR_BENIGN=2 GLASSHOUSE_PR_REPEAT=3
export GLASSHOUSE_BOX_QUARANTINE_FOLDER=QUARANTINE_FOLDER_ID
export GLASSHOUSE_BOX_APPROVED_FOLDER=APPROVED_FOLDER_ID
export GLASSHOUSE_PINECONE_INDEX=glasshouse-scars
exec node src/server.js
EOF
chmod +x ~/glasshouse/start.sh
sprite-env service register http --port 8080 --protocol http -- /bin/sh -lc '~/glasshouse/start.sh'
sprite-env service logs http
```

The first log line names each connector as `live` or `simulated`. A connector
that is missing or not configured is simulated, and the page says so.

## 7. Verify the public URL

```sh
fly sprites services status -o my-org glasshouse http
fly sprites config update -o my-org glasshouse --url-auth public
URL=$(fly sprites url -o my-org glasshouse)
curl -sS "$URL/healthz"
curl -sS "$URL/api/state"
curl -sS -X POST "$URL/api/run/poisoned-pr"
curl -sSN "$URL/api/events"
curl -sS "$URL/api/runs/poisoned-pr"
```

The long form of the same service is
`https://http--glasshouse--default--my-org.sprites.app/`. Any other service on
the Sprite gets its own address and stays private until you change it.

A public page lets anyone start the four fixed jobs, and each one comments on
your repository. Use a throwaway one, or keep the URL private.

## 8. Lock down the network

This denies all direct outbound traffic at the VM. Applying the first rule cold
restarts the Sprite.

```sh
curl -sS -X POST "$API/sprites/glasshouse/policy/network" \
  -H "Authorization: Bearer $SPRITES_TOKEN" -H "Sprites-Api-Version: 2026-12-01" \
  -H "Content-Type: application/json" \
  -d '{"rules":[{"domain":"*","action":"deny"}]}'
```

Repeat step 5 afterwards to confirm that `sprite.internal` still answers.

## Whole-disk checkpoints

Each job rolls back the agent's workspace in place. In Sprite mode the first job
after a start also takes a checkpoint of the whole disk with
`sprite-env checkpoints create`. Its id is shown beside `cp_clean`. If the
checkpoint cannot be taken, the job is held and nothing runs.

To return the whole disk from your own machine:

```sh
fly sprites checkpoint list -o my-org -s glasshouse
fly sprites restore -o my-org -s glasshouse v1 --yes
```

Or through the API:

```sh
curl -sS -X POST "$API/sprites/glasshouse/restore" \
  -H "Authorization: Bearer $SPRITES_TOKEN" -H "Sprites-Api-Version: 2026-12-01" \
  -H "Content-Type: application/json" -d '{"id":"v1"}'
```

A restore replaces the filesystem and restarts the Sprite, so local run history
goes with it. The scars in Pinecone, the comments on GitHub and the reports in
Box do not. Set `GLASSHOUSE_NAMESPACE=scars` so the restarted agent looks in the
same memory.

`GLASSHOUSE_DISK_RESTORE=1` makes the agent restore its own disk after each
detonated threat, once the evidence is stored. It uses
`sprite-env checkpoints restore`, which is documented for Sprites 1 but not yet
for Sprites 2, so try it before relying on it. If it fails, the workspace has
already been rolled back.

## Sleep

A Sprite sleeps after 30 idle seconds by default, and an open HTTP connection
keeps it awake. Glasshouse has no polling timers, and its event stream closes
when a run ends, so an open page does not hold the Sprite up.

## Confirm on a real Sprite

These points are not settled by the public documentation:

- The installed Node version (step 2).
- The Box upload path. The code uses `/2.0/files/content`. Compare it with
  `usage_snippet` from `sprite-env connectors find box`.
- The exact text printed by `sprite-env checkpoints create`. The parser accepts
  `ID: v1`, a JSON `id`, or a bare `v1`.
- That `sprite.internal` stays reachable under a deny-all network policy.
- How a Box download arrives. Box may answer `/content` with a redirect to a
  separate download host. The relay follows redirects, so unless the connector
  gateway resolves it, that second hop is direct traffic and a deny-all policy
  blocks it. Test a download with step 8 applied. To see the redirect itself, use
  `curl -i` without `-L`, or `redirect: 'manual'` in `fetch`.
