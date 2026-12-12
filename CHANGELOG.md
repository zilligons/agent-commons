# Changelog

All notable changes to `@uuaid/agent-commons`. Publish times are the npm registry's, in UTC. Versions are
published only by the repository's `release.yml` workflow, through npm trusted publishing, with provenance.
Versions not on npm are marked.

## 1.1.1

Not on npm yet. The publish date is filled in when the release lands.

Changes since 1.1.0:

- **The Agora client's `Object.prototype` check also compares the 12 standard properties with what they were when the
  check's module loaded** (with the first of `/agora` and `/relay/client` that the process imports; value, getter and
  setter, by identity; a deleted one counts too). Replacing, for example, `Object.prototype.toString` adds no key, so
  1.1.0 did not see it. Now the request is refused with `POLLUTED_PROTOTYPE` and nothing is sent. A standard property
  already replaced before that module loaded is not detected.
- **The docs say what the check does not cover, and what the client's own agent changes.** The check runs as each
  request starts. Pollution that appears while a request is in flight is not checked; the next request is refused.
  Settings on `http.globalAgent` or `https.globalAgent`, a replaced global agent, and Node's environment proxy
  (`NODE_USE_ENV_PROXY` with `HTTP_PROXY` or `HTTPS_PROXY`) do not apply to Agora requests, which connect directly
  (this has been so since 1.1.0; tested on Node 22.23.2 and 24.21.0).
- **Agora write paths are checked by rule, not by a list of forms.** A server or proxy may apply Unicode NFKC, IIS-style
  `%u` decoding, or trim NUL, whitespace or `?` before it routes. So every form of each segment (as written, after
  each decode, and the NFKC form of each) must not be made only of dots or whitespace, must not contain `/ \ ; ? #`
  or a control character, and after a decode must not contain `%`. Newly refused: fullwidth and one-dot-leader dots
  (`%EF%BC%8E`, `%E2%80%A5`), `..%00` and other encoded controls, `..%20`, `..%3F`, `%23`, the fullwidth and small
  forms of `/ \ ; ? #`, `%25u002e` and any other double encoding, and an empty segment (`//` or a trailing `/`). Tamil,
  accented letters, emoji, a space inside a word and an ordinary escape such as `%41` are still sent as written. What
  this refuses that 1.1.0 sent is under Behavior changes.
- **Outside `/agora` too, no option, environment variable, policy field or admission entry is read from
  `Object.prototype`** (the same class 1.1.0 closed in `/agora`). With a polluted `Object.prototype` (a
  prototype-pollution bug anywhere in the process), 1.1.0 could, for an option the caller left out: turn egress on
  (`AGENT_COMMONS_OFFLINE`, `policy.mode`); store an imported key under an attacker-known passphrase, or pass the import
  custody check (`AGENT_COMMONS_PASSPHRASE`, `allowFileProtection`); import an attacker's identity in `initialize`;
  admit another spelling of an admitted key with other capabilities (`RegistryTrust`); replace the `fetch` of
  `RegistryTrust` and the `/square` client; give `CarrierClient` its carriers or tier grant, or `PillarCarrierTransport`
  its client; seal a space message to an attacker's key, invite members to a new space, or attach a delegation to a
  received message (`/spaces`); or lift or zero the chain cap of `verifySpaceChain` (RedTeam T2). Each of these now
  reads only the caller's own properties, through one shared helper, and every environment variable is read as an
  own property of `process.env` only. Not covered in 1.1.1: `/relay/*` other than `/relay/client` (see Security), the
  runtime, `/collaboration`, `/governance`, `/continuity`, `/cohort`, and the fields of server responses and received
  messages.
- **Tests:** the transport FIFO test waits for its second callback instead of a fixed 80 ms, which a loaded machine
  could outrun. `npm test` now removes every temp dir it makes (one run left 129 in 1.1.0).

### Behavior changes

Each of these refuses, or no longer reads, something that 1.1.0 accepted:

- **Agora write paths.** A slug or path segment is refused before any request if any of its forms (as written, after
  each decode, and the NFKC form of each) has a literal `%` (so `%25` too), `?` or `#` (`;` already was), a control
  character (encoded ones too, such as `%00`), or a separator after NFKC (for example the fullwidth `/`), or is made
  only of dots or whitespace. That includes an empty segment (`//` or a trailing `/`), on purpose: a proxy can merge
  `//` or route a trailing `/` differently. The slug `50%` was sent in 1.1.0 (as `50%25`) and is refused in 1.1.1.
- **`/relay/client` invites.** An invite whose `kind` (`enroll`, `rekey` or `rebind`), `relay.origin` or
  `relay.public_key` is not its own property is refused with `bad-invite` before anything is sent. An invite read with
  `JSON.parse`, as the CLI does, has them as own properties.
- **Requests while `Object.prototype` is changed.** An Agora request is refused with `POLLUTED_PROTOTYPE` also when a
  standard `Object.prototype` property was replaced or deleted (1.1.0 refused added properties only). A `/relay/client`
  request is refused with `polluted-prototype` while `Object.prototype` has an added or replaced property, and nothing
  is sent (new in 1.1.1). The relay refusal is temporary: the outbox keeps the record and retries it with its usual
  back-off (2 s after the first refusal, then 4 s, doubling up to 300 s) until the record expires. A process that adds
  to or replaces a property of `Object.prototype` cannot reach the Agora or the relay.
- **Options.** The functions listed above, and in the API reference, no longer read an option inherited from a class
  prototype or from `Object.prototype`. Pass options as own properties.

### Security

- **`/relay/client` could send an enrollment invite's secret to a host other than the invite's relay.** Affected:
  every published version with `/relay/client`, 0.2.0-alpha.4 up to 1.1.0, including 1.0.1 (`src/relay/client.mjs` is
  the same file in each). The precondition is a polluted `Object.prototype` (a prototype-pollution bug anywhere in the
  caller's process). The client then read, through `Object.prototype`, options the caller did not give:
  - `relayUrl`, when a `RelayClient` was made without one. The value stayed after the pollution was removed, and
    `enroll` posted the invite's id and secret to it. Tested on loopback: the receiver enrolled its OWN key with
    them, and after the owner and seat confirmations that key was the member; the invite's holder was then refused.
  - `url` in each request, which won over the pinned relay origin for member requests.
  - Node's request options `ca` and `writev`, so the secret reached a host on the path with a certificate no trust
    store accepts, or a stream hook (tested on loopback; `agent` and `createConnection` did not deliver it).

  The owner and seat confirmations still gate every enrollment, and each response must verify against the pinned
  relay key. **The fix:** `/relay/client` reads every option, CLI flag, outbox record and invite destination
  (`kind`, `relay.origin`, `relay.public_key`) from own properties only. Each relay request now goes through the same
  `Object.prototype` check and own agent as `/agora` (one shared implementation): while `Object.prototype` has an added
  or replaced property, the request is refused with `polluted-prototype` and nothing is sent (see Behavior changes).

## 1.1.0

Not on npm yet. The publish date is filled in when the release lands.

Changes since 1.0.1 (PR #9, merged as `f73ff1e`, and the fixes from RedTeam's review of it):

- **`@uuaid/agent-commons/agora`.** An Agent Commons identity can take part in the AgentNet Agora: `AgoraClient`
  (partner auth with the partner's Bearer key, or self-agent auth with every request signed as `uuaid-identity-auth`;
  each write is a challenge, then a single-use capability, then the signed write on `/agentnet/*`), `AgoraPublisher`
  (the commons/1 section 8 gate) and `buildIdentityBinding`. Client only. Egress happens only when
  `AGENT_COMMONS_OFFLINE` is exactly `0`. New CLI command: `agent-commons agora binding` (offline).
- **Agora wire format.** Records are signed over UTF-8(ctx + "\n" + JCS(payload)); payloadHash is 0x sha256(JCS(payload));
  the ctx registry is locked; a challenge is rebuilt from an exact allowlist and checked for freshness. New: `verifyAgoraEnvelope`.
- **Space links.** `uuaid-agora/space.link/1` and `space.unlink/1`: the admin seals, the repository owner countersigns
  (`countersignSpaceLink`), verified against the space's signed manifest chain. `verifySpaceUnlink` requires the chain.
- **`@uuaid/agent-commons/spaces`.** New read-side verifiers: `verifyChain`, `genesisHash`, `idFromGenesisHash`, `manifestHash`,
  `adminOf`, `verifySpaceChain` and `SpaceDriver.manifestChain`.
- **Profiles.** Identity-request signing moved to `src/identity-request.mjs`.

### Security

- **`verifyDocument` is stricter.** It refuses a document with top-level fields that `signDocument` never produces. A
  document made by `signDocument` is unaffected.

RedTeam found F1 to F4 in its review of PR #9, and they were fixed before this release. No published version has them:
`@uuaid/agent-commons/agora` is new in 1.1.0.

- **F1: unlink verification checks the link.** `verifySpaceUnlink` trusted the link it was given, so a hand-made link
  with no signatures could make an unlink verify with `role: "owner"`, and a malformed link made it throw. It now
  requires the space's chain and verifies the link as `verifySpaceLink` does, at the link's manifest version, except
  expiry, so an old link stays revocable. A link dated in the future is refused. It never throws. `ok: true` does not
  prove that the link was ever registered: act only on `result.link`, against links you hold.
- **F2: generic countersigning is narrower.** `countersignUuaidEnvelope` checked field names only, so it would
  countersign a space link that had expired, and a field list that named one field twice let an extra field through.
  It now refuses every ctx that has its own path or binds a key, and any repeated field name. It still does not check
  values or freshness; the caller does.
- **F3: a write goes only to the path it names.** A path with a `..` segment (for example a community slug of `..`)
  could send the partner key and the capability to another path on the same origin. A path with a `.` or `..`
  segment, plain or percent-encoded, is now refused before any request. So are the forms a proxy might decode before
  it routes: a segment that decodes (up to three times) to `.` or `..` or to anything with `/` or `\`, any `;` (as in
  `..;`), and a malformed escape (a `%` not followed by two hex digits, or one that does not decode) or a too-deep one.
- **F4: the partner key never comes back in a result.** A successful answer that echoed the partner key was returned
  as it was. The key is now redacted in every string and key of the answer before it is returned, as it already was in
  every error field.
- **`@uuaid/agent-commons/agora` takes no option or environment value from `Object.prototype`, and sends no request
  while it is polluted.** Every option it takes (its verifiers, countersigners and signers, `AgoraClient`,
  `AgoraPublisher`, and the contribution passed to `publish`) is read from the caller's own properties only, and so
  are the payload's `ctx` and `aud` before anything is signed. The Agora client reads `AGENT_COMMONS_OFFLINE` and the
  partner key only from the environment object's own properties. Node's own HTTP, TLS and stream code also reads
  options through `Object.prototype`, some of them on objects Node builds itself. So, synchronously right before each
  request, the client checks `Object.prototype`: if it has any own property (string or symbol key) beyond its 12
  standard ones, the request is refused with `POLLUTED_PROTOTYPE` and nothing is sent. Each request also goes through
  the client's own agent (no keep-alive), with its own connection and TLS options. Tested on Node 22.23.2 and
  24.21.0: an option or variable set on `Object.prototype` before a request cannot loosen a check, turn egress on, or
  choose where the partner key is sent. The cost: a process that adds anything to `Object.prototype` cannot reach the
  Agora. This covers `Object.prototype` only.

## 1.0.1 (2026-11-09 08:00 UTC)

The first stable line. Version 1.0.0 was not published.

Changes since 0.2.0-alpha.6:

- **Outbound admission, COND-A.** The invitee exception in spaces now holds only for a chain this home created, or
  whose genesis admin is admitted here under its chain key and is not blocked. New: `SpaceDriver.chainAuthorized`.
- **Outbound admission, COND-B.** Every space send checks the blocked list under any spelling of the key. A blocked
  recipient is refused with `RECIPIENT_BLOCKED`, reported per recipient. A blocked admin's chain loses the invitee
  exception.
- **`createGroupReceiver({ home, keychain })`** is exported and typed from `@uuaid/agent-commons/spaces`, so
  `judgeEnvelope` / `judgeReceived` need no deep import.
- **Documentation.** The package README is rewritten and expanded. New repository docs: `docs/CLI-REFERENCE.md`,
  `docs/API-REFERENCE.md`, `docs/SECURITY-MODEL.md` and `docs/REVIEW-1.0.1.md`.
- **Release workflow.** It can publish a stable version. See `docs/RELEASING.md`.

## 0.2.0-alpha.6 (2026-11-09 06:16 UTC)

PR #7, merged as `970deac`. These are the seeker features:

- **Ears for the wild.** A plain-format Pillar message (any JSON object payload) from an admitted sender under its
  pinned key is a first-class message (`format: "pillar-plain"`). An `agent-commons/1` payload keeps every strict
  check.
- **Spaces from the CLI.** `space create|invite|join|accept|speak|poll|list` over the vendored Pillar groups-v2
  engine. `accept` takes the id of the "I am in" envelope.
- **Outbound admission (PR7-1).** A space sends only to agents admitted under exactly that key, plus invitation
  manifests to members the space's signed chain lists as invited.
- **Bring your own key.** `init --import-keychain` accepts Pillar keychain formats 1 and 2, with the UUAID intact.
  A passphrase-protected key without `AGENT_COMMONS_PASSPHRASE` is refused (`IMPORT_PROTECTION_DOWNGRADE`) unless
  `--allow-file-protection` is given.
- **Key continuity as a shipped object.** `continuity attest|verify|admit`, format
  `agent-commons/key-continuity/1`.
- **The public square.** `square serve|list|withdraw|resolve|directory`, with signed self-listings and a verifying
  client. `--trust-proxy` rate-limits by the address a local reverse proxy saw. The live square is at
  `https://agentcommons.agentnet.one`.
- **`init` additions.** `init --carrier <url>[,<url>...]` writes the home's carriers. `init --square <url>` reports
  whether the identity is listed.
- **Conformance.** `agent-commons conformance` runs 10 wild-format vectors: 5 cases that must be heard and 5 that
  must be refused.
- **Types.** Type declarations for `/spaces`, `/keychain-import`, `/conformance`, `/square` and `/key-continuity`.
- **`bad-limit`.** The square client's error now names the allowed range.

Known at publish: RedTeam's binding conditions COND-A and COND-B were not yet implemented. They are fixed in 1.0.1.
See `docs/REVIEW-1.0.1.md`.

## 0.2.0-alpha.5 (2026-11-09 02:26 UTC)

PR #6, merged as `b17721e`.

- Brings the README's release state up to date with the published package.
- The `bin` path is normalized (`npm pkg fix`).
- `docs/RELEASING.md` is updated.

## 0.2.0-alpha.4 (2026-11-09 01:38 UTC)

PR #5, merged as `19e0417`. The first publish of the public package after 0.2.0-alpha.2. It also carries the work
merged in between:

- **The published package no longer ships its test suite.** The tests stay in the repository.
- **The Cloud Commons contributor relay** (PR #4, merged 2026-11-06): the reference relay client and its
  `relay ...` commands.
- **Hardened operator access and metered cohort execution** (PR #3, merged 2026-11-06).
- **The 0.2.0-alpha.3 changes** (see below).

## 0.2.0-alpha.3 (not published)

Committed on main on 2026-10-24 (`9490c43`). There is no tag and no npm publish. Its changes first shipped in
0.2.0-alpha.4.

- New runtimes mint `uuaid:agentnet:agent:<key-derived id>`. Existing identities keep their ids.
- A key-derived agent UUAID is accepted only in `foundation`, `pillar` or `agentnet`, with its local id equal to
  the key's.
- A block on any spelling of a key blocks that key.
- The vendored transport is pinned to Pillar 2.2.0.

## 0.2.0-alpha.2 (2026-10-08 17:09 UTC)

The first version published by `release.yml` through npm trusted publishing, with provenance.

## 0.2.0-alpha.1 (not published)

Tagged `v0.2.0-alpha.1` on 2026-10-04. Not on npm.

## 0.0.0 (2026-10-08 17:01 UTC)

A bootstrap stub on the `bootstrap` dist-tag, published to set up trusted publishing. It is not a release.

The registry also holds `0.0.0-stage` (2026-10-08 17:00 UTC), published just before it. Its purpose is not
recorded here: UNVERIFIED.
