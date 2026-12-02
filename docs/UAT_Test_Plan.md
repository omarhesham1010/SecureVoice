# User Acceptance Test plan — 3 physical laptops

Fill this in live during the real rehearsal/demo and paste the finished
table into the IEEE paper (§IV) and slide 5/6. Do this **at least once
well before** the discussion, not for the first time in front of the
committee.

**Setup**
- Laptop A (Sender): IP ______________
- Laptop B (Receiver): IP ______________
- Laptop M (MITM / guest): IP ______________
- Network: ______________ (hotspot name / router)
- Date/time: ______________

| # | Scenario | Mode | Steps | Expected | Actual | Pass? |
|---|---|---|---|---|---|---|
| 1 | Direct link, A→B | hardened | A connects straight to B, records ~30s, sends | B plays it back, log shows fingerprint OK, no warnings | | |
| 2 | Direct link, B→A | hardened | B records, sends to A | A plays it back | | |
| 3 | Direct link, A→B | insecure | same as #1 but Mode=insecure, same PIN both sides | B plays it back | | |
| 4 | Through M, no attacks | hardened | M relay=transparent, all toggles off; A connects to M; normal message both ways | delivered unchanged both ways | | |
| 5 | Tamper attack | hardened | M: tamper_every_nth=1; A sends | B logs "HMAC mismatch... dropped", nothing audible/garbled plays | | |
| 6 | Tamper attack | insecure | same as #5, Mode=insecure | B plays something, but it is audibly corrupted (or a decrypt error), no warning logged | | |
| 7 | Replay attack | hardened | M: replay_last_message on, delay=3s; A sends one message | B plays it once; a few seconds later M's log shows "replaying... " but B does NOT play it again | | |
| 8 | Replay attack | insecure | same as #7, Mode=insecure | B plays the SAME message twice | | |
| 9 | Key substitution | hardened | M: relay=active; A and B each show M's fingerprint, not each other's | A's and B's fingerprint panels show two DIFFERENT strings from what's pinned; `captures/mitm_intercepted_*.wav` appears and is playable | | |
| 10 | Key substitution | insecure | same as #9, Mode=insecure | same outcome, no fingerprint warning possible (insecure mode has no identity check at all) | | |
| 11 | Passive capture + analysis | insecure | M: capture_passive on; after a call, run "Run passive analysis" | report shows the AES key exposed in the clear + a high ECB repeat ratio | | |
| 12 | Passive capture + analysis | hardened | same, Mode=hardened | report shows no exposed key, ~0% repeat ratio | | |
| 13 | Brute force | insecure | M: "Run brute-force demo" with the PIN both sides agreed on | correct PIN recovered in well under 1 second; extrapolated real-DES time reported | | |
| 14 | Full-duplex live call | hardened | Select Live Call on both laptops, connect, then speak on both ends | Each person hears the other during the call. Record measured one-way latency and how it was measured. | | |
| 15 | Idle, disconnect, reconnect | hardened | Connect in Live Call mode, wait 15 seconds before starting audio, then disconnect during playback and establish a new call | The idle connection remains usable. The remote UI returns to idle when disconnected and the next call plays normally. | | |
| 16 | Refuse a fingerprint change | hardened | After pinning a test peer, connect with a different test identity and decline the changed fingerprint | The attempted session closes before accepting audio. The receiver can accept a new connection. | | |
| 17 | Offline Wi-Fi password simulation | — | Run the simulation with the configured demo value `10101010` | The UI reports 10,101,011 attempts. Record the elapsed time displayed by the app. | | |

**Backup plan**: record a screen+audio video of a full successful run
(all scenarios) a few days before the discussion, in case the live Wi-Fi
fails in the room. `OBS Studio` or Windows' built-in `Win+G` game bar can
both record the screen.
