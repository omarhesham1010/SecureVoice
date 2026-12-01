# Plan to the discussion (Week 11)

**Status as of today: the whole implementation is done and tested.**
`securevoice/` is complete (crypto, network, audio, 2 MITM relay types,
2 attack-analysis tools, GUI), `tests/` has 27 unit tests + a 10-scenario
end-to-end integration script, and **everything currently passes**. What
is left is *not* writing code — it is proving it works on real hardware,
writing the paper/slides around the real results, and being able to
explain every part of it in the discussion. Confirm the exact discussion
date on the portal and count backward from it; the schedule below assumes
you have roughly 10-14 days, which is the normal Week-11 gap from today.

## Day 1-2 — get it running on your two real laptops first
- [ ] Run `setup.bat` on your own two laptops; run
      `python -m unittest discover -s tests -v` and
      `python tests\integration_demo.py` on each — both must print all-OK.
- [ ] Do UAT rows 1-4 from `docs/UAT_Test_Plan.md` (direct link, both
      modes, both directions) between your two laptops over your home
      Wi-Fi or a phone hotspot. This finds firewall/IP problems early,
      with no pressure.

## Day 3-5 — bring in the guest laptop, do the full MITM path
- [ ] Borrow/arrange the 3rd ("guest") laptop early — don't wait until
      the week of the discussion.
- [ ] `setup.bat` on it too.
- [ ] UAT rows 4-13 (the MITM scenarios): tamper, replay, key
      substitution, passive capture + analysis, brute force — in both
      modes. Fill in the Actual/Pass columns for real.
- [ ] Fix anything that doesn't match "Expected" — if it's a real bug,
      not a network/setup issue, say so and we'll patch it together.

## Day 6-7 — record the backup demo video
- [ ] Re-run the full 13-row UAT once more, screen-recording every
      laptop's GUI + log panel (and the audio, if you can capture system
      sound). This is your insurance if the venue's Wi-Fi fails on the
      day.
- [ ] Save the finished video + the filled-in `UAT_Test_Plan.md` table —
      both go straight into the paper's §IV and the slides.

## Day 8-10 — write the paper
- [ ] Open `docs/IEEE_Paper_Outline.md`, move it into the Overleaf IEEE
      template (link in `CS401/General/.../CS401 Project Documentation.pdf`).
- [ ] Fill every *italic* instruction with your own real numbers/log
      excerpts from the UAT run — do not leave placeholder text.
- [ ] Each of you should write (or at least substantially rewrite in your
      own words) roughly half the sections — you will each be asked about
      your half specifically.

## Day 10-11 — build the slides
- [ ] Follow `docs/PPT_Outline.md` (8 slides). Reuse screenshots/log
      excerpts from the UAT run and the demo video. Add one small
      diagram animation or GIF (rubric explicitly rewards this).

## Day 12-13 — rehearse the discussion
- [ ] Both of you go through `docs/Study_Guide_QA.md` out loud, without
      reading from the screen.
- [ ] Do one full dry run of the live 3-laptop demo in front of someone
      else, timing it — the rubric gives marks for early submission, not
      for a long demo; keep the live part to 2-3 scenarios (direct link,
      one attack caught in hardened mode, the same attack succeeding in
      insecure mode) and show the rest from the recorded video/log if
      time is short.

## Day 13 — submit (two days before the discussion = early-submission mark)
- [ ] Documentation (IEEE PDF) + PowerPoint uploaded, two full days before
      the scheduled discussion.

## Suggested split of work
- **Omar**: crypto layers, key exchange/fingerprinting, the two MITM
  relays, the brute-force/passive-analysis tools, §III and §V of the
  paper.
- **Lekaa**: network/audio glue, the GUI, running and recording the full
  UAT, §IV and the slides.
- **Both**: §I, §VI, §VII of the paper; the full discussion rehearsal.
