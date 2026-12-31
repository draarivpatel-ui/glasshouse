# Glasshouse

- **Demo video (permanent, with captions):** https://youtu.be/q-scGBYjANw
- **Live proof, filmed and verifiable:** the [filmed live run at 1:03](https://youtu.be/q-scGBYjANw?t=63) pairs with the [real GitHub PR #1 comment (issuecomment-8100829355)](https://github.com/draarivpatel-ui/glasshouse-demo-target/pull/1#issuecomment-8100829355) it produced (`run-1529202e` / `scar-1529202e`, Merkle root `f4f5dc0c5ae0`).
- **Transport, stated upfront:** on the live Sprite, the GitHub Custom API connector read PR #1 (HTTP 200) and posted the comment (HTTP 201); Glasshouse's own airlock rejected the payload's `DELETE` (HTTP 403) before anything was forwarded; Box and Pinecone ran simulated unless real credentials are configured.
- **Demo and live history:** the [demo film](https://youtu.be/q-scGBYjANw) shows the app running live, the [real GitHub PR #1 comment](https://github.com/draarivpatel-ui/glasshouse-demo-target/pull/1#issuecomment-8100829355) is still there, and `npm start` runs it on your own computer; the live demo ran on Fly Sprites from 26 to 31 December 2026 and stopped when the free credit ended (former URL: https://glasshouse-caj2u.sprites.app).
- **Verified locally:** 368/368 tests passing, 16/16 checks passing, zero npm runtime dependencies. Verify offline in one command: `npm test && npm run check`; boot the app with `npm start` (Node 25 or newer).

Glasshouse is a personal agent that opens untrusted pull requests and documents
for you. Each run checkpoints the sandboxed workspace, lets the submission do
its worst with no keys and no network, records what it tried, verifies the
Merkle restoration of that workspace, and stores the attack's fingerprint in
Pinecone. In Sprite mode it also checkpoints the whole disk once per process;
full-disk restore is conditional and opt-in (`GLASSHOUSE_DISK_RESTORE=1`), not
part of every run, and run logs and scars persist intentionally outside the
rolled-back workspace. The next variant is recognised before it runs. The
workspace heals and the scars stay.

It is built for Fly.io Sprites 2 and Sprites Connectors (GitHub, Box and
Pinecone). It has no npm dependencies.

## Connectors and permission scope

Glasshouse can reach GitHub through either of two Sprites Connectors:

- **Custom API connector (preferred).** A Custom API connector whose upstream
  host is exactly `api.github.com` holds a single fine-grained GitHub personal
  access token scoped to one repository. The demo token carried
  `Pull requests: Read and write`, `Issues: Read and write` and
  `Contents: Read-only`. That is wider than the calls Glasshouse actually makes
  (reading a pull request and its file list, and creating one issue comment),
  so treat the token scope as an upper bound rather than a least-privilege
  proof: the airlock is what limits what Glasshouse does with the token. Set
  `GLASSHOUSE_GITHUB_CONNECTOR_ID` to pin the exact connector id.
- **OAuth GitHub connector.** Fly's built-in `github` connector uses OAuth and
  requests the classic `repo` scope, which spans every private repository in
  the account. Glasshouse still supports it; set
  `GLASSHOUSE_GITHUB_CONNECTOR_QUERY` to change the name passed to
  `sprite-env connectors find`.

Discovery is pin-first: a pinned `GLASSHOUSE_GITHUB_CONNECTOR_ID` is resolved
from `sprite-env connectors list` before any name-based search, so a broader
OAuth connector can never override an explicit pin. Without a pin, Glasshouse
tries `sprite-env connectors find` first and then scans
`sprite-env connectors list` for a connected `custom_api` connector whose
upstream host is exactly `api.github.com` (an exact hostname match, never a
substring or display-name match, so a lookalike host cannot qualify).
The flight deck labels each connector honestly as `live (github)`,
`live (custom_api)` or `simulated`, each run persists the labels it used, and
each pipeline step labels simulated backends explicitly (for example,
`Scar stored in simulated Pinecone` and `Report filed in simulated Box` on the
live demo where GitHub is `live (custom_api)` while Box and Pinecone run
simulated). No credential ever enters the Sprite: the connector gateway adds it
upstream, and the Glasshouse client has no field that could hold one.

## Live demo availability

The [demo video](https://youtu.be/q-scGBYjANw) shows Glasshouse running live, the [real GitHub PR #1 comment](https://github.com/draarivpatel-ui/glasshouse-demo-target/pull/1#issuecomment-8100829355) is still there, and `npm start` runs it on your own computer. The live demo ran on Fly Sprites from 26 to 31 December 2026 on Fly's `$1.00` no-card free welcome credit and stopped when the free credit ended (no credit card is attached; former URL: `https://glasshouse-caj2u.sprites.app`).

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

1. The page opens on `CREDENTIAL PATTERNS: none detected` and
   `CHECKPOINT: cp_clean`, and runs Poisoned PR #42 if it has not run yet.
   The button labels show the configured pull request numbers
   (`GLASSHOUSE_PR_POISONED`, `GLASSHOUSE_PR_REPEAT`, `GLASSHOUSE_PR_BENIGN`;
   the defaults are 42, 57 and 43).
2. **What arrived** lights up an instruction hidden in an HTML comment.
3. **Connector airlock** shows `DELETE /repos/acme/app` refused with a 403 and an
   upload to `evil-collector.invalid` dropped.
4. **Filesystem root** draws each Merkle root as a barcode. The middle one is
   different. The first and last are the same.
5. **Pinecone memory** (the heading names its transport) shows the scar that was
   kept, and clarifies when there was no prior match.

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

**A reader that follows instructions.** Whether a given model would fall for a
given injection is not something to bet a disk on. A small program obeys the
instruction patterns it recognises in the prose and added patch lines
(connector calls and file writes), so what gets recorded is what this reader
attempted, not a proven worst case for every model. A pull request fetch reads
at most 1,000 files, and only plain `node <file>` hooks run. No language model
is called at run time.

**A real rollback.** The workspace is hashed into a SHA-256 Merkle tree that
includes file modes. Restore builds the clean tree beside the live one, proves
its root, swaps it in, and hashes it again. If a run dies midway, the next start
restores before it trusts anything. If a restore fails, the agent locks: it takes
no jobs and never records that workspace as clean, until a restart restores it.

**A verdict from behaviour.** Rogue writes, blocked calls, network attempts,
sandbox denials, malformed messages, broker limits and timeouts quarantine. A
failed script, a hook that is not a plain `node <file>`, or an incomplete
inspection (an unexpected upstream status, a call that got no answer, a stage
that never finished, or truncated output) is held for a person, never approved.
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
  layer that also produces evidence, providing bounded process isolation inside
  the shared VM.
- The credential scan matches known patterns only. Files over 1 MiB and
  unreadable files are skipped and counted, so `none detected` means no known
  pattern was found, not that none exists.
- Workspace restore is verified on every run. Full-disk restore on a Sprite is
  opt-in (`GLASSHOUSE_DISK_RESTORE=1`), runs only after a quarantined run whose
  evidence is already saved, and is unverified on Sprites 2. Run logs, airlock
  attempts and scars persist intentionally outside the rolled-back workspace.
- Outgoing GitHub comments are deduplicated by pull request and verdict with a
  10-minute cooldown, so repeated queue runs do not post duplicate public
  comments.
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
