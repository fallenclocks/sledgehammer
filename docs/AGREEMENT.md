# When an update makes signatures disagree

A signature is a pattern that finds a function again after an update. It can be wrong in a quiet way: the pattern still matches one place, and another function sits there now. A framework that trusts it changes the wrong thing in the game.

This page explains how Sledgehammer notices that, and what it does. The rule everywhere is the same: **when the evidence disagrees, the address is held back, and only the features that need it are switched off.**

## At the start of the game

A framework can give a function several signatures. For example, a byte pattern and a text that the function uses.

| What happens | Result |
| --- | --- |
| All that still match point to one place | The address is used |
| Two point to different places | The address is held back. A majority does not win |
| Only one still matches | It is used. One witness is all there is |
| None matches | Not found, unless this exact version is in the table |

Anchors can also be put in a group (`domain`), such as everything that saving needs. If one of them fails, the whole group is switched off, and the rest of the framework goes on.

## When you prepare for an update

```text
sledgehammer-discover patch-diff --table anchors.json --old-exe old.exe --new-exe new.exe --out-report report.json --json
```

`patch-diff` finds each address again in the new version. Because it also has the old program, it checks each answer with [the build matcher](STRUCTURE.md#match-two-versions), which goes by callers, callees and classes and not by one function's bytes.

| Mark | Meaning | What to do |
| --- | --- | --- |
| `high` | A repair with strong evidence, that the matcher agrees with or that it is sure of itself | Applied only if you add `--apply high`. Otherwise it is listed for you |
| `medium`, `low` | A good or weak suggestion | Review it |
| `suspect` | Something points to another place | Review it. It is never applied by itself |

A field that moved inside its object is found by the other functions that use the same object. If only one function speaks for the new place, it goes to review.

With `--match-report`, it also counts how many **independent** kinds of evidence put each address where it is. Two patterns from the same function are one witness, not two. If any of them names another address, the address is held in the new version's table, until a later run agrees or a person decides.

## Ship a table without signatures

For players, make a small table for one exact version, without any patterns or texts:

```powershell
sledgehammer-discover compile-runtime --table anchors.json --exe Game.exe --out runtime.json
```

It checks a few bytes at each function's start before it is used, and refuses any other version of the game.

## Limits

- **All signatures can be fooled by the same look-alike.** Agreement is not proof.
- **A single signature that still matches is believed** at the start of the game.
- **Without the old program, the matcher cannot check anything.**
- **Most fields that break still need a person.** The numbers are in [the benchmark](BENCHMARK.md#fields-found-again-by-the-code-that-uses-them).

The exact rules, settings and formats are in [the reference](AGREEMENT-REFERENCE.md).
