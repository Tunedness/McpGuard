---
'@tunedness/mcpguard': patch
---

`mcpguard wrap` and `mcpguard serve` no longer die by SIGINT or SIGTERM in the last moments of a
stop. A signal that arrived after the stop had done everything it owed (the child stopped, the
final checkpoint published, the lock released) but before the process was gone found the default
for the signal back in force, because Node takes its signal listeners down as it leaves, and
ended the process by that signal instead of with the exit code the command had returned (0 for a
stop the operator asked for). The signal listeners are now kept for good once a command has asked
to be told of a stop, and the process leaves with `process.exit()`, after what it wrote has been
flushed, which keeps them until it is gone.
