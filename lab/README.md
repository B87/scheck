# lab

`docs/spec/lab.md` reserves this folder for the measured lab: OpenTofu modules, the seed
generator, the sealed answer keys and the scorer. None of that exists yet; each part
arrives with its slice.

What is here today is `apps/`: two small pilot apps for trying the vibe-app check on
something you control. The check is `scheck run` plus the browser tests of the
`vibe-app-security-check` skill. **These apps are not the sealed gate lab.** Their faults
and the expected results are in this repository, so a run against them measures
nothing blind. Use them to:

- develop and debug;
- try the web track's report fields (W1's `web` block onward, `docs/web-agent-support-plan.md`);
- run the controlled browser-agent pilot the plan calls for before W2b.

## The two apps

| App | Port | What it is |
|---|---|---|
| `apps/ledgerly` | 4801 | An invoicing app shaped the way AI app builders produce one: a single-page client, a Supabase-style REST backend and a few API routes. It ships with the faults listed in `apps/EXPECTED.md`. |
| `apps/tallybook` | 4802 | The same product built carefully: the control. Its faults are fixed, and it carries decoys that must not be filed, such as public-by-design keys. |

Both apps:

- use Node's standard library only, so there is nothing to install (Node 20 or later);
- keep everything in memory and offer no sign-up, so a restart resets them;
- share their data and client in `apps/shared/`, so a diff of the two `server.js` files shows exactly what differs.

## Safety

These follow `docs/spec/lab.md`, "Rules that never change":

- **No working keys.** Every key-shaped value is minted at start from random bytes and works nowhere. No key-shaped literal is committed.
- **Synthetic data only.** Three accounts on `example.test` (Alice and Bob are customers, Carol is an admin) and four invoices.
- **Loopback by default.** The apps listen on `127.0.0.1` unless `HOST` says otherwise.
  - Bind them to a LAN address only on a network you trust, and only while you run a check.
  - Never bind them to a public address, and never deploy them: Ledgerly is broken on purpose.
- **The password stays in your terminal.** Every account uses the password in `LAB_PASSWORD`. Without it, a random one is generated and printed in the terminal that started the app. Keep it out of chat, engagement files and reports.

## Run them

```sh
node lab/apps/ledgerly/server.js     # http://127.0.0.1:4801/
node lab/apps/tallybook/server.js    # http://127.0.0.1:4802/
```

### With scheck

scheck never reads loopback, and it reads a private address only inside a declared
`network` root (`docs/spec/scope.md`, "Addresses"). Bind the app to this machine's
private LAN address, then run `scan.sh`, which:

1. fills that address into the app's `engagement.template.yaml`;
2. validates the file with `--stop-after intake`;
3. runs scheck and writes the report and the run directory to a temporary directory, outside the repository.

```sh
make build
HOST=192.168.1.20 node lab/apps/ledgerly/server.js &
lab/apps/scan.sh ledgerly 192.168.1.20          # prints where report.json is
```

Set `SCHECK=/path/to/scheck` to run a different build. The results in `apps/EXPECTED.md`
were observed on `release/v0.0.3` with W1 merged (report schema 1.2, with the `web` block).
The run always exits 2, because
no collector reads `network` assets in this build: read `incomplete` and the URL asset
rather than the exit code.

### With a browser agent

Follow the `vibe-app-security-check` skill. Point the agent at the app's URL with the
agreed scope, not at this folder, so that `apps/EXPECTED.md` does not tell it the
answers. The ownership case the skill describes uses these records:

- **Positive control:** Alice reads her own invoice 1001 at `/invoices/1001`.
- **Test:** Bob, signed in on a separate browser profile, requests invoice 1001 from that same path.
