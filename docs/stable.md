# What stays the same

From 1.0 on, what is on this page keeps working in every 1.x. Something new may be added at any time.
Something is only removed, renamed or given another meaning in 2.0, and then with a way over.

`tests/data/stable.json` records all of it, and `tests/test_stable.py` fails when something in it is gone. The
same tests open files that versions from 0.3 to 0.36 wrote.

## Policy files

Files that start with `blocker: 1`: every key, value, condition and built-in preset in [policy.md](policy.md),
and what each one means. Later versions keep reading the files of earlier ones, those from before 1.0 too.

An older Blocker may not know what a newer one added. It then says so and leaves that file out, so don't
share a policy with a machine that runs an older version than the one the policy was made for.

Recommended sandboxes are the exception. Those that Blocker ships get better with each release, and an app that
builds on one follows. Copy its settings into your own policy if you don't want that. One that came from the
app's package stays as you accepted it.

## Commands

`blockerctl`'s commands and options, and what its exit status means:

| Status | Meaning |
| --- | --- |
| 0 | Done, or nothing to do |
| 1 | It didn't work, or couldn't be found out |
| 2 | Changes are waiting: the plan isn't empty, or nobody confirmed them |
| 3 | Something needs attention: an app outside its sandbox, a limit that doesn't hold, a warning |
| 4 | Applied, but the check afterwards found a difference |
| 64 | An option or argument that doesn't exist or doesn't fit |

What the commands print for people changes with every release. Scripts should use `--json`, which
`status`, `plan`, `coverage`, `permissions`, `recommend`, `risk`, `unused`, `gone`, `traffic` and `networks` have. Its fields keep
their names, places and types. Three things in it may still change:

- sentences and labels meant for reading: `change`, `reason`, `reasons`, `note`, `notes`, `summary`, `title`,
  `detail`, `description`, `against`, what `found` says, and a permission's `group`, `permission` and `access`. Go by its `key`, `restricted` and
  `enforced_by`.
- what a plan's `actions` hold. Save a plan with `plan --out` and give it to `apply` as it is.
- which entries there are, such as the layers in `status` or the kinds in `unused`. Skip what you don't know.

`blocker-bwrap-exec --app-id ID -- ARGUMENTS` starts an app in its sandbox. Menu and login entries that Blocker
made go by it, and start the app without it once Blocker is gone.

## The system service

The D-Bus interface `com.performativenonsense.Blocker1`: its methods, its signal, and the fields `ok`, `txid`,
`error` and `rolled_back` of the results. The names of Polkit's actions, so your own rules keep working.
[service.md](service.md) has both. The contents of the plan that `Apply` takes may change.

## Your data

Every 1.x opens the history (`~/.local/share/blocker/history.db`), the saved sandboxes, the settings and the
exported rules of any earlier version, and can undo what is in the history. Going back to an older version isn't
tested.

## What may change

Everything else: Blocker's Python modules, the text of messages, the window, what is in `~/.cache/blocker`, how
records in `/var/lib/blocker` look, the numbers behind the risk and the protection level, and the tools
`blocker-mcp` offers.
