# RaidMode

Notices a sudden spike of joins in a channel, says so, and, only when you switch it out of
observe-only, sets one channel mode until the spike has been calm for a while. It never kicks or
bans: Shild and SpamGuard still judge every user as before.

## How it decides

A watched channel is in a **raid** once `threshold` joins land within `windowSecs`. It stays in the
raid until `calmSecs` pass without that rate being reached again, so a single burst does not flip the
state on and off. Counting is per network and channel, in memory only.

## Settings (all global, every default is the safe one)

| Setting | Default | Meaning |
|---|---|---|
| `plugins.RaidMode.channels` | empty | `network/#channel` entries to watch. Empty means the plugin does nothing. |
| `plugins.RaidMode.threshold` | 8 | Joins inside the window that count as a raid. |
| `plugins.RaidMode.windowSecs` | 20 | Window length. |
| `plugins.RaidMode.calmSecs` | 120 | Quiet time before the raid is over. |
| `plugins.RaidMode.observeOnly` | True | Only report (and say what it would set). Turn off to let it act. |
| `plugins.RaidMode.modeOn` | `+m` | Mode set during a raid: `+` and one or two letters. |
| `plugins.RaidMode.modeOff` | `-m` | Mode that undoes it; sent only if this plugin set `modeOn` itself. |
| `plugins.RaidMode.reportTarget` | empty | `network/#channel` where start and end lines are said. Empty means log only. |

`threshold`, `windowSecs` and `calmSecs` are read when the plugin loads; `reload RaidMode` applies a change.

## Limits

- It acts only in watched channels, only when `observeOnly` is False and the bot holds op, and only
  with the one configured mode. A `modeOn` that is not `+` and letters is refused and reported.
- It only removes a mode it set itself. If it cannot (op was lost), it says so and leaves the mode
  for you to remove.
- Suggested first week: list one channel, keep `observeOnly` True, and read the `[raidmode]` lines
  to see whether the numbers fit that channel before letting it act.

## Command

`raidmodestatus` (admin): lists the watched channels in a raid right now, with how long and whether
the mode is set.
