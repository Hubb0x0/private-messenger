<!-- Relecture indépendante (suite du plan, partie B2), 2026-12-20. Rapport d'origine, en anglais, d'un
relecteur qui n'a pas écrit le code et n'a reçu que le dépôt, PROTOCOL.md et THREAT_MODEL.md. Les numéros
de ligne sont ceux du code AVANT les corrections et le découpage en modules. Le suivi (corrigé, ouvert) est
dans docs/REDTEAM.md, « Relecture indépendante ». -->

# Independent review — `core/src/messenger.rs` and `core/src/group.rs`

Read-only review: nothing was modified, built or run, so every finding rests on code reading. Inputs were the repository, `docs/PROTOCOL.md` and `docs/THREAT_MODEL.md`; I did not open REDTEAM/AUDIT/EXTERNAL_AUDIT/PROGRESS/DECISIONS. Supporting files read: `session.rs`, `handshake.rs`, `courier.rs`, `queue.rs` (head), `courier/src/table.rs`, parts of `courier/src/courier.rs`, `ffi/src/lib.rs`, `transport/src/lib.rs` (grep), and OpenMLS 0.9.2 sources in `~/.cargo/registry` for one point.

"CONFIRMED" means I traced the full code path by reading. "PLAUSIBLE" means one link is unverified, and I say which.

**Target 4 (introductions):** no introduction/presentation code exists in `core`, `ffi` or `proto` (grep for introduc/présentation is empty).

## Summary

| # | Severity | Status | Title |
|---|---|---|---|
| G1 | High | Confirmed (OpenMLS step read in source, not run) | Removed member's past-epoch message is accepted; `GroupBox` hijacks the new occupant of its leaf and messages are misattributed |
| G2 | High | Confirmed | A member two epochs behind (or a newcomer not yet unlocked) loses the commit after 32 admin polls (~5 min) and is desynced for good |
| M1 | High | Confirmed | Blobs are acknowledged before state/history are durable; a kill mid-poll loses messages, `Move` and `Ready` |
| M2 | Medium-high | Confirmed | Unchecked duplicate queue ids (peer-chosen `send_id`, relay-chosen `recv_id`) make the courier refuse the whole table |
| G3 | Medium-high | Confirmed | A member whose box is unreachable stalls every other member's poll and evicts honest pending deposits |
| M3 | Medium | Confirmed | `Renew` rate limit only counts successes: a contact can trigger unlimited NEW(PoW)+KEY+SEND+DEL |
| M4 | Medium | Confirmed | A second queue replacement during grace deletes the still-in-use queue immediately |
| M5 | Medium | Confirmed | `Finishing`/`AwaitingReady` silently drop authenticated application messages |
| G4 | Medium | Confirmed | `early` buffer can be filled permanently by a member with far-future epochs |
| M6 | Medium (direct link), low (courier) | Confirmed | `replace_recv` rollback after an ambiguous deposit failure leaves the contact writing to a deleted queue |
| M7 | Medium (metadata) | Confirmed in code, relay-side observability not measured | `renew_all_queues` and RT-13 restore create all new queues in one burst |
| G5 | Medium | Confirmed (code path); size trigger plausible | `add_member`/`remove_member` commit irreversibly before deliverability is known |
| G6 | Low-medium | Confirmed | `GroupBox` and `Move` have no freshness; a lost `GroupBox` is never repaired until the next epoch |
| G7 | Low-medium | Confirmed | Welcome is not checked to come from leaf 0; member names are unauthenticated |
| L1–L8 | Low/info | Confirmed unless noted | See end |

---

## CONFIRMED findings

### G1 — Removed member can still inject past-epoch messages; `GroupBox` redirects the new occupant of its leaf (High)

**(b) Where.** `group.rs` `on_group_message` 1733-1852, especially the `GroupBox` arm 1771-1795 and `member_card` 1059-1074; `join_config`/`create_group` set `max_past_epochs(3)` (868-874, 1202). Attribution by current index in `ffi/src/lib.rs` (`Event::GroupMessage`, around 790-803). OpenMLS 0.9.2 `group/public_group/validation.rs` 92-105 explicitly accepts an application message whose sender is no longer in the tree if it is in a stored past-epoch tree.

**Flaw.** `on_group_message` never compares the message epoch to the current epoch. It then interprets the sender leaf index against the *current* tree: `member_card(&state.mls, &state.moved, index)` and, in the FFI, `group_members().find(index == sender)`.

**(c) Scenario.**
1. Group: Alice (admin, leaf 0), Bob (1), Carol (2). Bob's phone is locked; his courier fetches but the main process cannot process commits or re-key the box.
2. Alice removes Carol (epoch n → n+1), then adds Dave. OpenMLS puts Dave in the leftmost free leaf, which is 2.
3. Carol still knows Bob's box `send_id`, queue key (never rotated) and the epoch-n sender seed, which Bob's box still accepts. She deposits an epoch-n MLS application message `GroupBox{leaf: 2, card: <Carol's own box>}`, repeating until refused so that one lands after the Add-Dave commit.
4. Bob unlocks and processes: remove commit, add commit, then Carol's message. OpenMLS decrypts it (past epoch, sender leaf 2 valid in epoch n). The checks pass: `sender == leaf`, `index != own`, current leaf 2 has a card (Dave's). `state.moved` gets `(2, Carol's card)`.
5. From then on Bob's deposits "for Dave" go to Carol's box. Dave silently misses Bob's messages; Carol sees the timing and volume of the group after her removal (she cannot decrypt the new-epoch content).
6. Same path with `Body::Text`: Carol's late message is shown under Dave's name.

With a colluding relay hosting Bob's box, step 3 works at any time within 3 epochs, because the relay can inject the blob and the queue key is static. Without malice, an honest late message from a removed member is misattributed to the newcomer.

**(d) Test.** In `group.rs` `mod tests` (reuse `world()`, the `forge` closure of `a_box_notice_for_someone_else_is_ignored`, `Net`): add a fourth user Dave. Before removal, have Carol forge a `GroupBox{leaf: carol_index, card: carol_own}` with `create_message` at epoch n. Alice removes Carol and adds Dave; assert Dave's index equals Carol's old index. Bob polls both commits, then `bob.on_group_message(forged)`. Assert `bob.groups.groups[&g].moved.is_empty()` — fails today. Variant with `text("x")`: assert no `Event::GroupMessage` — fails today.

**(e) Fix.** In `on_group_message`, drop any application message whose epoch differs from `state.mls.epoch()` at least for `GroupBox`. For displayable content, either drop past-epoch messages or require that the sender's signature key in the current tree at that index equals the one that signed. Also rotate the box queue key when a member is removed, or set `max_past_epochs(0)` if late messages are acceptable losses.

**Not verified:** not executed. I did not trace the signature-key lookup for past epochs beyond the validation comment and `past_secrets.rs`.

---

### G2 — A member two epochs behind loses the commit for good after 32 admin polls (High, no attacker needed)

**(b) Where.** `group.rs` `add_member` 1289-1298 and `remove_member` 1341 (commit `fan_out` with `previous = &[]`); `fan_out` 1002-1044; retry loop in `poll_groups` 1572-1600 (`tries < MAX_DEPOSIT_TRIES`, 78); `rekey_inbox` 500-536. The app polls every 10 s (`AppModel.kt` `pollMs = 10_000`).

**(c) Scenario.**
1. Alice adds Bob. The Welcome goes to Bob's box, which is keyed with the card seed. Bob's phone is locked, so the box stays on the card seed.
2. Alice adds Carol. The commit for Bob is signed with `epoch_seed(1, bob_box)`. Bob's box only knows the card seed → `Refused` → outbox with `tries = 0`.
3. Each admin poll retries with the stored seed, then the current epoch seed, then `previous` (equal to the stored seed, so filtered out). All are refused. After 32 polls (about 5 minutes of Alice's app being open) the commit is dropped.
4. Bob unlocks, joins at epoch 1 and re-keys. Commit 1→2 never arrives. Later messages pile up in `early` (32) and are never readable. Bob stays in a dead group with no event.

The same happens to any existing member who is offline across two consecutive membership changes.

**(d) Test.** `core/tests/groups.rs`, reusing `net()`, `user()`, `connect`, `poll`, `text`, `group_texts`: build the `world()` sequence but do not poll Bob between `add_member(b)` and `add_member(c)`. Poll Alice 40 times. Poll Bob, have Alice `send_group`, poll Alice and Bob again. Assert Bob gets `GroupJoined`, then `GroupMembersChanged`, then the text — today only `GroupJoined`, and `alice.group_outbox_len` has dropped to 0.

**(e) Fix.** Never expire commits (or Welcomes) by try count; keep them until the member is removed, and mark outbox items as handshake vs application. Keep per-box seeds for every epoch that still has an undelivered commit, including the card seed for not-yet-joined members, and try them on retry.

---

### M1 — Blobs are acknowledged before the resulting state is durable (High, reliability)

**(b) Where.** `messenger.rs` `poll_into` 1783-1834 (ack carried by the next `RECV`, 1787-1794, 1829); `process` arms `Move` 2215-2237 and `Ready` 2258-2267 have no `checkpoint`; `reseal_pending` 2287-2291 only checkpoints if blobs were pending. `group.rs` `next_message` 1877-1899. `ffi/src/lib.rs` `run` (565-571) saves once after the whole poll; `record_all` stores history after `poll` returns. With `ChannelLink` (`courier.rs` 147-158) the ack removes the blob from the courier inbox at once.

**(c) Scenarios** (process killed during a poll — Android does this; no attacker):
- Ordinary messages: decrypted, acked, never saved to history → lost.
- `Move` from the contact: new send queue only in memory, blob acked, kill. After restart I keep writing to the contact's old queue, which it deletes after 3 days. My courier then keeps the refused blob at the head forever. Nothing tells the user. It heals only if the contact rotates again.
- `Ready` at the inviter: acked, kill. Disk says `AwaitingReady`; `Ready` is gone. Bob is connected and writes; Alice drops everything (see M5). The contact never connects.
- A non-`Network` error from `checkpoint` (vault write failure) in the `Accept`/`Request` arms is swallowed at 1826 and the blob is still acked, contradicting "state saved before ack".

The courier is careful to ack only after saving; the core breaks that chain.

**(d) Test.** `core/tests/handshake_resume.rs` style (`create`, `restart`, `Net`): wrap `Net` in a link whose `checkpoint` calls `state.save(&store)` (as FFI `Durable` does). Run the handshake until Alice's poll that consumes `Ready`, and do not save after that poll. Reload with `Messenger::load(&store)`. Bob sends `text("x")`; poll Alice several times. Assert `alice.is_connected(&contact)` and that the text is received — fails today. A second test does the same with a `Move` (`renew_all_queues` on Bob) and asserts Alice's next send lands in Bob's new queue.

**(e) Fix.** Make acks two-phase: keep "owed acks" in `Messenger` state, return events, let the caller save, and send the ack at the start of the next poll (or via an explicit `commit_acks`). At minimum, `checkpoint` before ack in the `Move`, `Ready`, `GroupBox` and commit arms, and treat any `checkpoint` error like `Network` (no ack).

---

### M2 — Duplicate queue identifiers are never checked; the courier refuses the whole table (Medium-high)

**(b) Where.** `messenger.rs` `courier_table` 1020-1058 (no dedup); `process` `Move` arm 2224-2231 and `on_request` 2570-2575 take a peer-chosen `send_id`; `create_queue` 2695-2704 accepts any relay-chosen `recv_id`. `courier/src/table.rs` `Table::read` 255-263 rejects duplicates → `Reply::Refused` → `ChannelLink::set_table` returns `Err(Network)` (`courier.rs` 83-94).

**(c) Scenarios.**
- Two colluding or sybil contacts each send `Move{send_id: S}` with the same S. One contact is enough if it learns the `send_id` I use for another contact (for example it runs that contact's relay).
- A malicious relay answers two of my `NEW` commands with the same `recv_id` (it can disambiguate internally by recipient key).

From then on every `sync_courier` fails. The courier keeps the old table: new or rotated queues are not polled in the background, spares are never created (no more rotation), and sends to new queues go out directly at unlock time, so the Discreet rhythm is lost. This persists in the vault until the offending contact is deleted, and nothing identifies which one. I found no misrouting, only denial of service: the old table stays authoritative.

**(d) Test.** `core/tests/courier.rs` (`Phone`, `pair`, `sync`, `carry`): give Alice two contacts. The second sender forges `Handshake::Move` with the first's `send_id` via `client_mut().encrypt` (the `handshake` module is public), or do it in `messenger.rs` unit tests with `established()` twice and `process`. Assert `alice.link.set_table(alice.m.courier_table(mode)).is_ok()` — fails today.

**(e) Fix.** Reject a `Move`/`Request` whose `send_id` equals any of my current send or recv ids (drop silently). Reject an `IDS` response whose `recv_id`/`send_id` collides with a known queue. Deduplicate defensively in `courier_table`.

**Not verified:** how the Android UI surfaces the `syncCourier` failure. `AppModel.kt` wraps it in `runCatching`, so it is probably silent.

---

### G3 — One unreachable member box stalls every other member (Medium-high)

**(b) Where.** `group.rs` `deposit` 941-966 (`Later{offline}`); `fan_out` 1019-1043 (returns `Err(Network)`, FIFO eviction at 1028-1030); `poll_groups` 1572-1600 (`Later` kept with no try limit, retried one by one at every poll, before any box is read). `transport/src/lib.rs:35` `OPERATION_TIMEOUT = 60 s`.

**(c) Scenario.** Member M (malicious, or simply gone with a dead self-hosted relay) has a card pointing to a non-answering relay. M can do this at any time with a `GroupBox` notice.
1. Every `send_group` by any member returns `Err(Network)` although the others received it, which invites resends.
2. Up to 256 frames for M accumulate, and every poll (10 s cadence) retries each one, each a separate connection attempt of up to 60 s, while the FFI mutex is held and before group boxes are read.
3. When the outbox is full, `outbox.remove(0)` evicts the oldest entry, which may be a commit waiting for an honest member → that member is desynced as in G2.

**(d) Test.** `core/tests/groups.rs` has `net.offline`: put Carol's relay offline, send 300 group texts from Alice (ignoring `Err(Network)`), reopen it. Count `Send` attempts to the offline relay during one `poll` (add a counter to `Net`): today 256 per poll; assert at most one per relay. Second assertion: queue a commit for Bob while his box returns quota (or R2 is offline), then flood for Carol; assert Bob still gets `GroupMembersChanged` — fails after eviction.

**(e) Fix.** Per-relay circuit breaker inside a poll (after one `Network` failure skip remaining items for that relay). Exponential backoff per target. Separate bounded queues per member so one member cannot evict another's items; never evict handshake items. Return a per-member delivery result instead of a global `Err(Network)`.

---

### M3 — `Renew` is rate-limited only on success (Medium)

**(b) Where.** `messenger.rs` `process` 2241-2255 (`renew_served` set only on `Ok(true)`); `replace_recv` 2473-2553.

**(c) Scenario.** Contact M makes my deposits to it fail: it re-keys or deletes its own receive queue. In courier mode it first sends a `Move` to such a queue; until the next table sync, sends to that new queue go directly (`courier.rs` 167-179). M then deposits up to 255 `Renew` in my queue. For each one I do `NEW` with proof of work, `KEY`, a ratchet step and vault checkpoint, a refused `SEND`, then `DEL`. That is hundreds of proofs of work and Tor circuits at unlock, and a NEW/DEL storm visible to my relay, where the protocol promises "at most once per 24 h and per contact". The same loop exists while an identity change is pending for M (`encrypt` fails after the queue was created).

**(d) Test.** `messenger.rs` `mod tests`: `established()` plus a link that answers `Ids` to `New`, `Ok` to `Key`/`Del` and `Err(Refused)` to `Send`. Have Bob encrypt 10 × `Handshake::Renew`, call `process` on each, and assert the count of `Command::New` is ≤ 1 — today 10. An integration variant fits next to `renew_requests_are_rate_limited` in `core/tests/courier.rs`.

**(e) Fix.** Set `renew_served = now` before attempting (rate-limit attempts, not successes). In `replace_recv`, check the cheap preconditions first (no pending identity change).

---

### M4 — Replacing a queue while one is retiring deletes the older queue at once (Medium)

**(b) Where.** `messenger.rs` `replace_recv` 2526-2535 (`retiring.replace` then `delete_queue(previous)`); callers `renew_all_queues` 1066-1086, `Renew` arm 2249, direct-link rotation in `maintain` 1128-1137. Poll order: current queue first (1783-1830), then `poll_retiring` (1835).

**(c) Scenarios.**
- "Renew all" pressed twice. The doc comment says "relancer plus tard" after a network error, and `renew_all_queues` has no memory of which contacts are done. The second run turns generation 1 into the retiring queue and deletes generation 0 immediately — the queue contacts are still writing to until they process the first `Move`. In-flight messages are destroyed and the contacts' next deposits are refused.
- I rotated an hour ago; the contact then presses "renew all" (`Move` + `Renew`). My poll processes `Renew` while reading the current queue, before the retiring one has been read in that pass → generation 0 and its unread messages (also those already sitting in the courier inbox, whose queue key is now dropped) are lost.
- Direct-link rotation with a 1-day mean and a 3-day grace does this routinely (`maintain` does not check `retiring.is_some()`, unlike `renew_with_spare` at 2415).

**(d) Test.** `core/tests/courier.rs` (`pair`, `Phone::send`, `carry`, `poll`): Bob sends "m1" (pending in his courier or deposited to generation 0). Call `alice.m.renew_all_queues` twice at `T0` and `T0+1` without letting Bob poll. Carry Bob → Alice and poll Alice. Assert "m1" is received and generation 0's `recv_id` is not in the relay's deleted list before `T0 + RETIRE_GRACE_SECS` — fails today.

**(e) Fix.** Keep a small bounded list of retiring queues, each with its own deadline, or refuse a new replacement while `retiring` is in grace (as the spare path does). In `renew_all_queues`, skip contacts already renewed in this run. Drain the retiring queue before deleting it.

---

### M5 — Authenticated application messages are dropped in `Finishing` and `AwaitingReady` (Medium)

**(b) Where.** `messenger.rs` `process` 2111-2113 (`stage != Ready → Ok(None)`, the blob is then acked); `advance` 2610-2618.

**(c) Scenarios.**
- Bob (invitee) is in `Finishing`. The relay hosting Alice's queue stores his `Ready` but answers with an error or nothing (malicious, or a lost response). For a signed deposit even `Refused` is treated as unconfirmed. Alice becomes `Ready` and writes into Bob's queue on another relay. Bob decrypts each message (the ratchet advances), drops it, and acks it. Bob stays in `Finishing` forever, re-depositing `Ready` at every poll; Alice believes she is connected.
- Alice in `AwaitingReady` after the `Ready` blob was lost (M1 kill, or relay drop/reorder): the same happens to Bob's messages.

An application message from the contact can only exist if the contact reached `Ready`, so it proves the missing step.

**(d) Test.** `core/tests/handshake_resume.rs`: a `Net` variant that returns `Err(Network)` after applying, for every `SEND` to Alice's invitation queue once Bob is in `Finishing` (extend `Cut::After` to "always from index n"). Alice polls (connected) and sends `text("bonjour")`. Poll Bob. Assert Bob returns the message and `is_connected` — fails today.

**(e) Fix.** In `Finishing`/`AwaitingReady`/`Accepting`, an authenticated non-handshake message promotes the stage to `Ready` (clear `step`, emit `ContactConnected`) and is then processed normally.

---

### G4 — `early` buffer can be poisoned permanently (Medium)

**(b) Where.** `group.rs` `on_group_message` 1750-1758 (push when `epoch > current`, cap `MAX_EARLY = 32`, no eviction) and 1845-1848 (replay after a commit; entries that are still in the future are pushed back). Same pattern for `PendingJoin.early` 1667-1671.

**(c) Scenario.** A malicious member (or a removed one before the victim re-keys) deposits 32 well-formed MLS messages with our `group_id` and epoch 2^60. Each fails `process_message` and is buffered. After every commit they fail again and are re-buffered. The buffer is full forever, so any legitimate message that arrives before its commit is dropped silently. The junk (up to about 98 KB each) is written into every snapshot.

**(d) Test.** `group.rs` `mod tests`: have Bob produce a valid message, patch the epoch field (or build a `PrivateMessage` at a higher epoch after local commits on a cloned state), feed it 32 times to `carol.on_group_message`. Then replay `undelivered_handshakes_are_retried_and_early_messages_wait_for_them` (a message arriving before its commit). Assert Carol receives the text after the commit — fails today.

**(e) Fix.** Only buffer `epoch == current + 1` (or a small window). Evict oldest-first. On replay, discard entries that fail again. Keep at most a few entries per sender leaf.

---

### M6 — `replace_recv` rolls back on an ambiguous failure (Medium on a direct link, low with the courier)

**(b) Where.** `messenger.rs` `replace_recv` 2512-2551; same pattern in `renew_with_spare` 2446-2464 (which also draws a new `QueueKey` at each attempt for the same spare, 2422).

**(c) Scenario.** The relay hosting the contact's queue stores my `Move` blob but the response is lost or withheld. I roll back to the old queue and `DEL` the new one. The contact processes the `Move` and writes into the deleted queue: the contact → me direction is dead, and it is broken by the relay that only carries me → contact. It heals at my next successful rotation, or never if rotation is off. With the courier the `Move` is enqueued locally, so the window is only a channel failure.

**(d) Test.** `core/tests/handshake_resume.rs` `Net` with `Cut::After` on the `SEND` carrying the `Move` during `renew_all_queues`. Poll both sides; Bob sends a text; assert Alice receives it — fails today.

**(e) Fix.** After the `Move` has been encrypted and checkpointed, never roll back: keep the new queue as current, the old one as retiring, and keep the `Move` wire in `unsent` for re-deposit (duplicates are rejected by libsignal). For spares, fix the queue key at spare creation.

---

### M7 — Burst creation makes a user's queues linkable by timing (Medium, metadata)

**(b) Where.** `messenger.rs` `renew_all_queues` 1074-1085 with `renew_group_boxes` (`group.rs` 1408-1439); RT-13 restore inside the poll loop 1799-1811 → `replace_recv`, which always reuses the same relay (2485). In `maintain`, all grace periods end at the same `until`.

**(c) Scenario.** A relay "restarts" (or simply answers `Refused` to everything). At the next unlock each user re-creates all its queues on that relay within seconds: n × (`NEW`, `KEY`), then `DEL`s. Circuits are isolated per queue (`transport/src/tor.rs`), but the relay sees a tight cluster of creations and can group them per user. That is exactly the link §3.4 and RT-17 try to prevent, and the relay can provoke it at will. "Renew all" gives the same burst voluntarily, with all old queues going silent together.

**(d) Test.** `core/tests/courier.rs`: one phone with 5 contacts on one relay. Record in `Net` the logical time (request index) of each `Command::New`. After a simulated relay wipe and one `unlock`, assert the `NEW` commands are not contiguous / not issued within the same poll — fails today.

**(e) Fix.** Route restore and "renew all" through the spare mechanism (the courier creates each queue at its own random instant). For RT-13, mark the queue lost and let the courier re-create it later, and prefer a different relay.

**Not verified:** how distinguishable the burst is on a busy relay.

---

### G5 — Membership commits are merged before deliverability is known (Medium)

**(b) Where.** `group.rs` `add_member` 1272-1298, `remove_member` 1328-1344; `split_frames` 230-259 (`GroupFull` above 8 frames, about 98 KB); `on_key_package` 843-855 (no size or shape limit beyond 8150 bytes).

**(c) Confirmed part.** `merge_pending_commit` runs first. Then `link.checkpoint(self)?` or `split_frames` can fail with nothing placed in the outbox. The admin is at epoch n+1 and nobody else ever gets the commit or Welcome: the group is permanently split, and the contact's key package is consumed.

**Plausible part.** A contact can send a valid but bloated key package (large credential or capability lists, up to 8 KB). With `use_ratchet_tree_extension(true)` a few such leaves could push the Welcome for later joiners past 98 KB, so every later `add_member` fails after the merge. **Not verified:** the actual Welcome size with ML-KEM-768 leaves; needs a run.

**(d) Test.** `core/tests/groups.rs` with a link whose `checkpoint` returns `Err(Error::Storage)` once during `add_member`. Then `send_group` from Alice and poll Bob. Assert Bob still reads it — fails today (Bob buffers it as early forever).

**(e) Fix.** Serialise and frame commit and Welcome before merging (abort with `clear_pending_commit` on failure). Push all frames into the outbox before the checkpoint, so the saved state contains them, then deposit. Bound key-package size and require exactly the expected extensions and credential length in `on_key_package`.

---

### G6 — `GroupBox` and `Move` carry no freshness; a lost `GroupBox` is not repaired (Low-medium)

**(b) Where.** `group.rs` 1771-1795, `announce_box` 1472-1476 (`announced = epoch` set before any delivery, including before `checkpoint`), `maintain_groups` 1502-1509; `messenger.rs` `Move` arm 2215-2237.

**(c)** A relay that drops the single `GroupBox` blob (or 32 refused tries) leaves me depositing into the member's old box, which is deleted after 3 days; my messages to that member are then dropped silently until the admin happens to commit. A relay that delays an older `GroupBox`/`Move` and delivers it after a newer one (both layers tolerate reordering) reverts the target to a deleted queue. For `Move` this lets the relay carrying one direction cut the other.

**(d) Test.** `core/tests/groups.rs`: drop the `GroupBox` deposit to Bob (a `Net` filter), advance time past the grace period, call `maintain` on both. Carol (moved) should still receive Bob's text — fails today.

**(e) Fix.** Add a monotonically increasing counter to `Move` and `GroupBox` and ignore lower values. Re-announce the group box periodically during grace (not only on epoch change), or carry the move as an MLS leaf update committed by the admin.

---

### G7 — Welcome origin and member names are unauthenticated (Low-medium)

**(b) Where.** `group.rs` `try_welcome` 1862-1872 and `join` 1687-1729 (checks: own card, fresh id, `group_is_sound`, not leaf 0); `check_name` 188-193.

**(c)** A non-admin member X of group G who holds my key package can commit an Add on a fork. The honest members ignore the commit (sender ≠ 0) but I process the Welcome. I then see the full member list of G and believe I am in it, while only X receives what I write. More generally, MLS credentials are random per group and names are free text: any member can name itself like another member or like one of my contacts, and group history stores only the name string (`ffi/src/lib.rs` around 797). Nothing binds a group member to a verified 1:1 contact.

**(d) Test.** `group.rs` `mod tests`: Bob (leaf 1) calls `mls.add_members` with a key package Dave shared with Bob, and delivers the Welcome to Dave. Assert Dave does not join — today `GroupJoined`.

**(e) Fix.** In `join`, require `StagedWelcome::welcome_sender_index() == 0` and that the Welcome arrived for a key package shared with the contact who is that admin (store the `ContactId` in `PendingJoin`). Reject or flag duplicate names. Longer term, bind leaves to contacts.

---

## Lower-severity findings (confirmed unless noted)

- **L1 — One failing queue aborts the whole poll.** `poll_into` 1787-1794, 1833, 1835 and `poll_groups` (`?` on every `RECV`). With a direct link, a relay that times out or answers the trailing ack oddly stops polling of all later contacts, all groups, `flush_all_unsent`, expiry and wake upkeep. With the courier this only affects queues not yet in the table. Fix: continue per queue and report the error at the end.
- **L2 — `expire_invitations` does not call `client.forget`** (2050-2068). If the single deposit in an invitation queue was a valid PreKey message that is not a `Request`, a session and identity record for that id stay in the vault forever.
- **L3 — C9 and already-encrypted material.** `flush_unsent` (2311-2333) and `advance` re-deposit ciphertexts without checking `pending_identity_change`. They were encrypted for the old key, but the rule says nothing leaves while a change is pending.
- **L4 — `reseal_pending` loses pending blobs silently** if `take_pending` fails (2287-2289: plain return; the next `set_table` drops the old outbox) or beyond `MAX_UNSENT` (2299). Its `checkpoint` is best-effort.
  *(2026-12-23, RT-38: the overflow no longer drops anything and the courier keeps the blobs it handed back until the next table; the failing `take_pending` case was fixed the same day, RT-40: the replaced queue stays recorded, and in the courier's table, until everything in it has been taken back and saved.)*
- **L5 — The retiring group box is re-keyed best-effort and never retried** (`rekey_inbox` 521-534 sets `keyed_epoch` regardless). A removed member can keep depositing into the old box for up to 3 days.
- **L6 — Half-finished handshakes are never collected.** Contacts stuck in `Requesting`/`AwaitingAccept`/`Accepting`/`AwaitingReady`/`Finishing` are polled forever, and `Accepting`/`Finishing` re-send at every poll to a peer-chosen relay, unless the inactivity limit is enabled (off by default). Orphan relay queues are also left by `accept_invitation` when `encrypt` fails after `create_queue` (1386-1394), by `delete_contact` and `set_rotation` (spares).
- **L7 — Documentation divergence.** PROTOCOL §3.1 says no private key ever travels, yet `Handshake::Move` and the member card carry an auth seed generated by the recipient. Harmless cryptographically, but the document defines any divergence as a defect.
- **L8 — A member can announce another member's box as its own.** Every group message is then deposited twice into the victim's box (MLS rejects the duplicates), which eats the victim's relay quota (256 per hour, fair-share threshold).

---

## Areas that look sound (what I checked)

- **Handshake state machine.** `Request` is accepted only in `Invited`, `Accept` only in `AwaitingAccept`/`Requesting`, `Ready` only in `AwaitingReady`/`Accepting`, `Move`/`Renew` only in `Ready` (2187-2269). A replayed request, accept or ready is rejected by libsignal as a duplicate. A second request through a relay that ignores the single-deposit rule fails because the bundle is consumed, and raises no identity alert (`session.rs` 416-424). The resume `Step` is encrypted once and re-deposited; snapshot invariants are enforced (`Contact::read` 699-706). Two racing requests end as documented.
- **Authentication of `Move`/`Renew`.** They are only reachable after a successful `client.decrypt` for that `ContactId`, so they are bound to the session of that conversation. A relay cannot forge them (queue AEAD bound to `send_id`, plus libsignal).
- **Identity pinning (C11) and send blocking (C9).** Fingerprint check and `forget` on mismatch in `accept_invitation`. `encrypt` refuses while a change is pending, which also blocks the automatic `Move` reply to `Renew`, sign of life, noise and wake sharing.
- **`GroupBox` sender binding.** `sender == leaf`, `leaf != own`, leaf is a current member, name not overridable; ignored in 1:1. Sound within the current epoch; G1 is the cross-epoch hole.
- **Commits.** Accepted only from leaf 0; add proposals must carry a valid card; member cap enforced; on removal the state and both boxes are destroyed; `prune_moved` runs.
- **No hidden recipient.** 1:1 deposits go only to `c.send`; group deposits only to `member_cards` of current members. The courier table contains seeds and ids only (covered by a unit test).
- **Bounds and panics.** I found no `unwrap`/`expect`/indexing on external data in non-test code of the two files. Attachments (2 per contact), partials (8), frames (8), outbox (256), unsent (512), pending joins (4) and received key packages (one per contact) are bounded; snapshot reads are bounded and strict.
- **Time.** All deadlines use the caller's local `now` with saturating arithmetic; a peer cannot influence them. `rotation_delay` is clamped.

---

## Five hardest places to audit (refactor guide)

1. **`Messenger::process`** (`messenger.rs` 2086-2270): decryption, liveness, application dispatch, the handshake state machine and Move/Renew side effects in one match, with network I/O and checkpoints in some arms only.
2. **`Messenger::poll_into` with `poll_retiring`** (1767-1909): the ack-by-next-RECV protocol interleaved with RT-13 restore, `read_from`/`moved && drained` retirement logic, and a `c.recv` that can change under the loop (a `Renew` mid-loop sends the old queue's ack to the new queue).
3. **`replace_recv` / `renew_with_spare` / `retire_old` / `maintain`** (1092-1167, 2350-2553): three overlapping rotation paths (restore, renew, spare) sharing `Upkeep.retiring`/`retire_asked`/`spare`, with swap-then-rollback and best-effort deletes.
4. **`Messenger::on_group_message`** (`group.rs` 1733-1852): MLS processing, the early buffer, `GroupBox`, commit validation, the epoch-seed bookkeeping, self-removal and a recursive replay.
5. **Group deposit logic spread over `fan_out`, the first half of `poll_groups`, `rekey_inbox`, `epoch_targets`/`remember_epoch`** (`group.rs` 475-536, 984-1044, 1562-1601): which seed (card, stored, current, previous) signs which deposit is decided in three places with different fallback orders, and retry limits depend on the failure kind.

Suggested module split: `handshake_flow` (stages, `advance`), `queue_rotation` (`Upkeep`, replace/retire/spare, unsent), `inbox` (poll and ack with durable acks), `group/transport` (frames, outbox, seeds), `group/membership` (commit, welcome, box notices).
