"""What `blockerctl`'s exit status means, the same for every command (docs/stable.md)."""

OK = 0
FAILED = 1  # it didn't work, or couldn't be found out
CHANGES = 2  # changes are waiting, or were not made because nobody confirmed them
PROBLEMS = 3  # something needs attention: an app outside its sandbox, a limit that doesn't hold, a warning
DIFFERS = 4  # applied, but the check afterwards found a difference
USAGE = 64  # an option or argument that doesn't exist or doesn't fit
