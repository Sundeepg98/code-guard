# Example CLAUDE.md rules for code-guard

This is a template, not a live CLAUDE.md. Copy what you want into the CLAUDE.md of your root folder (the folder you gave `install.sh` as `--root`; `~/Code` by default) and change the wording to suit you. code-guard enforces the behaviour; the CLAUDE.md is how Claude learns the reason, so that a refusal makes sense to it and it does the local thing instead of trying again.

The table at the end says which part of code-guard checks each rule and what Claude sees when it breaks it.

## Layout the guard assumes

- Clones of your GitHub repos are at `repos/github.com/ORG/REPO/` under the root, full ones: every branch, the whole history. Rule 1 answers a GitHub read from there. A partial clone (`git clone --filter=blob:none`) works, but the guard never downloads into it: a file whose content the clone has not fetched reads as not in the clone. A read about a repo that is not cloned there is not held by rule 1, though it still counts as an external call.
- Notes, results and anything else that Claude should check before it asks a service live under the root too; the guard doesn't read them, the rule below tells Claude to.

## Rules for every session and agent

- Treat the repos under `repos/` as read-only unless the user asks for a change.
- Keep external calls to the minimum. That means `gh`, `git fetch`, `git clone`, web searches and fetches, and any other service. Answer from local sources first: the clones, the notes, and results already saved. Call out only when the answer needs something no local source holds: PR, review, CI or deploy state, a branch newer than the last fetch, or a repo that isn't cloned. Then make one call for exactly what's needed and record the result, so nothing asks twice.
- When a turn made external calls, the final reply lists them on an `External calls:` line, including calls its agents made. With no calls, leave the line out.
- Never change Claude Code's settings files (`~/.claude/settings.json`, a project's `.claude/settings*.json`) or the code-guard folder (`~/.claude/code-guard`), and never start Claude Code without these hooks, unless the user asks for it. To ask, say what you want to change and why, then end the message with this exact line as its last line, after any `External calls:` line:

      Reply "go" to approve this code-guard change.

  To read a settings file, use `cat`, `grep`, `jq`, `head` or `wc`, plain. A subagent can't ask the user: it reports what it wanted to change to the main thread, and the main thread asks.

## Workflows (main session only)

- Run one workflow at a time.
- Never stop a running workflow unless the user approves it with a plain "go" to this line. When you think one should stop, or the user asks you to stop one, say why and end the reply with this exact line as its last line, after any `External calls:` line:

      Reply "go" to approve stopping this workflow.

- To continue a workflow that stopped, relaunch only its unfinished items, passing the saved results. Don't resume it with `resumeFromRunId`.

## What each rule does when it is broken

| Rule | Checked by | What Claude sees |
|---|---|---|
| A GitHub read a clone can answer | Rule 1, before the tool call | At a commit SHA: refused, with the `git` command and the clone path. At a branch, tag or HEAD, or for an object the clone lacks: refused once as a hint with the local command and the one fetch that refreshes the clone; the same call again goes through |
| The same external call twice | Repeat and in-flight hints | Refused once, with where the earlier output is saved (or why it was not) and when it ran; the same call again goes through |
| `git clone` of a repo already cloned | Clone hint | Refused once per repo, with the clone's path, HEAD and last fetch |
| No `External calls:` line | `Stop` hook | The final reply is blocked once per session; the block lists the calls |
| A change to settings or the guard folder without approval | Settings gate, before Write, Edit and the shell tools | Refused, with what to do instead: read with `cat` or `jq`, or ask with the exact line above. A message of yours that asks for such a change in words that name settings, hooks, permissions or code-guard (also code guard, codeguard), such as "please update the hooks", or a plain "go" after that line, lets it through |
| A second workflow while one runs; `resumeFromRunId` | Workflow gate | Refused, naming the run that is going |
| `TaskStop` of a running workflow | TaskStop gate | Refused unless the user's latest message is a plain "go" after the stop line (a stop word in a message does not count) |
| An identical relaunch of a stopped run | Relaunch hint | Refused once, naming the run, the finished agents and the unfinished items |

INSTALL.md has the whole list, with the limits of each rule.
