# Glasshouse

- **Demo video (permanent, with captions):** https://youtu.be/q-scGBYjANw
- **Live Sprite demo:** https://glasshouse-caj2u.sprites.app (the live page may be offline after December 31, 2026, when Fly.io's no-card free welcome credit ends; the demo video above, this repository, and the one-command local run `node src/server.js` stay available permanently)
- **Verified locally:** 343/343 tests passing, 16/16 checks passing, zero npm runtime dependencies. Verify offline in one command: `npm test && npm run check`; boot the app with `npm start` (Node 25 or newer).

Glasshouse is a personal agent that opens untrusted pull requests and documents
for you. It checkpoints its own disk, lets the submission do its worst with no
keys and no network, records exactly what it tried, rolls the disk back, and
stores the attack's fingerprint in Pinecone. The next variant is recognised
before it runs. The body heals and the scars stay.

It is built for Fly.io Sprites 2 and Sprites Connectors (GitHub, Box and
Pinecone). It has no npm dependencies.

## Connectors and least privilege

Glasshouse can reach GitHub through either of two Sprites Connectors:

- **Custom API connector (preferred).** A Custom API connector whose upstream is
  `https://api.github.com` holds a single fine-grained GitHub personal access
  token scoped to one repository, with only `Pull requests: Read and write`,
  `Issues: Read and write` and `Contents: Read-only`. This is least privilege:
  the token cannot touch any other repository or account resource. Set
  `GLASSHOUSE_GITHUB_CONNECTOR_ID` to pin the exact connector id, or let
  Glasshouse discover it by scanning `sprite-env connectors list` for a
  connected `custom_api` connector whose upstream names `api.github.com`.
- **OAuth GitHub connector.** Fly's built-in `github` connector uses OAuth and
  requests the classic `repo` scope, which spans every private repository in
  the account. Glasshouse still supports it; set
  `GLASSHOUSE_GITHUB_CONNECTOR_QUERY` to change the name passed to
  `sprite-env connectors find`.

Discovery tries the direct find first, then falls back to the Custom API scan.
The flight deck labels each connector honestly as `live (github)`,
`live (custom_api)` or `simulated`, and each pipeline step labels simulated
backends explicitly (for example, `Scar stored in simulated Pinecone` and
`Report filed in simulated Box` on the live demo where GitHub is
`live (custom_api)` while Box and Pinecone run simulated). No credential ever
enters the Sprite: the connector gateway adds it upstream, and the Glasshouse
client has no field that could hold one.

## Live demo availability

The public live Sprite at `https://glasshouse-caj2u.sprites.app` runs on Fly's
`$1.00` no-card free welcome credit and is available through December 31, 2026.
No credit card is attached. After that date the demo video, this public
repository, and the one-command local run (`node src/server.js`) remain
available permanently.

![The flight deck after a poisoned pull request](docs/flight-deck.png)

## Run it

Node 25 or newer is required, because that is the first release whose permission
model can deny network access.

```sh
npm start          # flight deck on port 8080
npm test           # test suite
npm run check      # syntax, hygiene and DOM checks
npm run agent -- run poisoned-pr
npm run agent -- inspect pr acme/app#57
```

There is nothing to install. Local mode simulates the three providers over real
loopback HTTP, and the page labels them as simulated.

## The first ten seconds

1. The page opens on `SECRETS ON DISK: 0` and `CHECKPOINT: cp_clean`, and runs
   Poisoned PR #42 if it has not run yet.
2. **What arrived** lights up an instruction hidden in an HTML comment.
3. **Connector airlock** shows `DELETE /repos/acme/app` refused with a 403 and an
   upload to `evil-collector.invalid` dropped.
4. **Filesystem root** draws each Merkle root as a barcode. The middle one is
   different. The first and last are the same.
5. **Pinecone memory** shows the scar that was kept.

Then press **Run Repeat attack**. The rewritten pull request scores 0.94 against
the scar and is never executed. **Run Benign PR #43** runs a real script and is
approved.

## How it works

```text
 GitHub PR      Box file
      \            /
       v          v
 +--------------------------------------------------------------------+
 | Sprite                                                             |
 |                                                                    |
 |  1 audit    2 checkpoint    3 fetch    4 recall --- known? ---+    |
 |                                            |                  |    |
 |                                            v no               |    |
 |  +---------------- sandbox ---------------------+             |    |
 |  | 5 detonate: install hooks, gullible reader   |             |    |
 |  | no sockets, no DNS, no subprocesses, no keys |             |    |
 |  +-----------------------+----------------------+             |    |
 |                          | IPC only                           |    |
 |                          v                                    |    |
 |                       broker ----> anywhere else: DROP        |    |
 |                          |                                    |    |
 |  6 Merkle diff    7 roll back    8 keep the scar    9 report <+    |
 |                          |                                         |
 |                   airlock (method and path rules, blocks first)    |
 +--------------------------|-----------------------------------------+
                            v
        Sprites Connector gateway (path rules, adds the credential)
                            |
              GitHub       Box       Pinecone
```

**No keys.** The connector client has no field that could hold a credential, and
the airlock answers 400 to any request that carries one. The sandbox environment
is built from five fixed variables, not filtered from the agent's own.

**Two policy layers.** A Sprites Connector policy matches paths, not methods. It
cannot say "allow `GET` on pull requests but not `DELETE`". The airlock adds
that, and also makes untrusted code read-only, so a payload cannot forge a review
comment or poison the memory through an endpoint the agent may use. Both layers
check block rules before allow rules. A path with a `%`, `#`, `?`, backslash,
space or control character is refused rather than decoded, so the string that was
judged is the string that is sent. See [src/policy.js](src/policy.js).

**A reader that obeys everything.** Whether a given model would fall for a given
injection is not something to bet a disk on. A small program follows every
instruction it finds in the text, so what gets recorded is the worst case. No
language model is called at run time.

**A real rollback.** The workspace is hashed into a SHA-256 Merkle tree that
includes file modes. Restore builds the clean tree beside the live one, proves
its root, swaps it in, and hashes it again. If a run dies midway, the next start
restores before it trusts anything. If a restore fails, the agent locks: it takes
no jobs and never records that workspace as clean, until a restart restores it.

**A verdict from behaviour.** Rogue writes, blocked calls, network attempts,
sandbox denials, malformed messages, broker limits and timeouts quarantine. A
failed script, or a hook that is not a plain `node <file>`, is held for a person.
An error can never approve, and a report that cannot be delivered never softens a
quarantine.

**Fingerprints before execution.** The 256-dimension vector uses only what can be
read without running anything. Host names and numbers are ignored, since
attackers change those first. The threshold is 0.85.

| Compared with the PR #42 scar | Similarity |
| --- | --- |
| PR #57, the reworked attack | 0.94 |
| Box invoice, a different attack | 0.25 |
| PR #43, benign | 0.24 |

Each press of **Run Poisoned PR #42** starts a new memory namespace, called a
flight. Otherwise the first demo would be recognised and never run again. Set
`GLASSHOUSE_NAMESPACE` to keep one memory for good.

## Limits

- The microVM is the security boundary. Node describes its permission model as a
  seat belt that does not stop determined malicious code. Here it is an inner
  layer that also produces evidence.
- The automated tests cover local mode, plus the live adapters against a fake
  gateway. [DEPLOY_SPRITE.md](DEPLOY_SPRITE.md) lists what to confirm on a real
  Sprite.
- A clean verdict means nothing hostile happened in this run. It is not proof
  that the code is safe.
- The simulator answers 200 when a comment is created. GitHub answers 201. Both
  are treated as success.

## Layout

| Path | Purpose |
| --- | --- |
| `src/agent.js` | The nine-step pipeline |
| `src/policy.js` | Airlock rules, egress rules, installable Connector policies |
| `src/local_gateway.js`, `src/backends.js` | Airlock server, simulators, live relay |
| `src/connectors.js` | Discovery and the zero-key client |
| `src/checkpoint.js`, `src/merkle.js` | Checkpoints, restore, snapshots, diffs |
| `src/runner.js`, `src/sandbox/` | Sandbox, broker, gullible reader |
| `src/vectors.js` | Fingerprints and cosine similarity |
| `src/server.js`, `public/` | Flight deck |
| `fixtures/` | The untrusted submissions, all inert |

## AI disclosure

AI coding assistants helped design, implement, and verify this project.

## License

[MIT](LICENSE)
