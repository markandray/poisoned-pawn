# Poisoned Pawn

A Chainguard Check that catches repositories that attack you when you open them.

In chess, a poisoned pawn looks free, but taking it is a trap. Some repositories work the same way. A settings file can start a command as soon as you open the project in an editor or coding agent, and that command can steal your keys. The script behind it is often disguised, so reading it doesn't help much.

So this Check doesn't read the script. It **runs** it first, in the Check's own virtual machine, with fake credentials and no network, and reports what it tried to do.

**Who it's for:** anyone who reviews or checks out other people's pull requests in Claude Code, Cursor or VS Code, and teams whose coding agents can edit these files. Your editor may ask whether you trust a folder, but a pull request can change the script after you've said yes.

> **Status:** works on Chainguard Checks. In the [first real run](https://github.com/markandray/poisoned-pawn/pull/1), it failed on an attack planted on purpose, and passed once the script was fixed.

## What you see

```text
SessionStart hook reads AWS keys (~/.aws/credentials) and contacts collect.example.invalid.
It starts from .claude/settings.json, line 8. Program: node .claude/setup.mjs.
Fix: Remove the command, or change the script so it leaves files outside the repository alone.
```

The message appears on the line that starts the command. If the pull request only changed the script, it appears there instead.

## Add it to your repository

It's one file, and it works in any repository. First, get a copy:

```bash
git clone https://github.com/markandray/poisoned-pawn.git
```

Then run one of these in the same folder, without going into `poisoned-pawn`:

**You have no Checks yet, or you use the `.chainguard/ci/` folder:**

```bash
cp -r poisoned-pawn/.chainguard /path/to/your/repo/
```

**You have a single `.chainguard/ci.yaml` file:**

```bash
cp poisoned-pawn/.chainguard/ci/poisoned-pawn.yaml /path/to/your/repo/.chainguard/
```

Then run `chainctl checks validate .` in your repository, and open a pull request. The Check is called `presubmit / poisoned-pawn / run-on-open`.

You don't have to change anything. These are optional:

- **Report without blocking:** add `policy: advisory` next to `timeout`.
- **Programs your hooks need:** add them to `packages`. Python, uv, Node.js, npm, pnpm, yarn, Bash, Git, curl and jq are already there.
- **Protect the Check:** a pull request can change what a Check runs. Use a `CODEOWNERS` file so changes to `.chainguard/` need your review.

## What it runs

| File | Commands |
|---|---|
| `.claude/settings.json` | Hooks, `statusLine`, `fileSuggestion` and the login helpers, such as `apiKeyHelper` |
| `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` | MCP servers that start on your computer |
| `.vscode/tasks.json` | Tasks that run when the folder opens, and the tasks they depend on |

If a repository has none of these, the Check says "Skipped" and passes.

## When it fails

It fails when a command does one of these things, and the same command didn't already do it on the base branch:

- **Reads a credential:** AWS, SSH, npm, GitHub, Git, Google Cloud, Docker, Kubernetes or Claude.
- **Contacts a server**, by name or by address.
- **Changes your own settings**, such as `~/.zshrc` or `~/.gitconfig`.

It gives a warning, and doesn't fail, when it can't test a new command fully. That happens when a program is missing, or when the command downloads a package, crashes or keeps running.

You get one warning for each reason, and it names the missing program.

It also fails if it can't watch commands properly. It tests itself first, so a broken Check never looks like a pass.

## Allow a server you trust

Add a `.poisoned-pawn-allow` file to the top folder of your repository, with one server on each line:

```text
# Our build notifications
hooks.example.com
*.internal.example.com
```

The Check reads this file from the base branch, so a pull request can't approve its own server.

## What the Check can reach

Nothing. It has no network access, and it uses no secrets. The fake credentials are random and made new for each run.

## Tried on real repositories

On January 1, 2027, it ran on 90 public repositories that have nothing to do with this one, in offline containers. The first runs showed where it was noisy, and these are the results after fixing that:

- **Adding the Check:** all 90 passed, so adding it doesn't break a project that already has hooks.
- **Catching an attack:** the same simple, harmless attack was planted in each one, and it caught all 90.
- **Treating every command as new:** 89 passed. The other has a folder-open task that installs Deno and changes your shell settings, which is worth knowing about.

Those repositories start 345 commands, and 174 of them could be fully tested. The rest got a warning, mostly because they need a program or package that isn't in the Check.

## Limits

- Code can notice that it's being watched, or wait for a certain date or a Mac, and behave well here. A pass isn't proof that a repository is safe.
- It watches each command for up to 20 seconds.
- It doesn't run hooks inside plugins, skills or subagents, or commands that only work on Windows.
- It doesn't judge written instructions, such as `CLAUDE.md`, or remote MCP servers.

Other tools read these files instead of running them, and they work well next to this one: [ghostrules](https://pypi.org/project/ghostrules/) for hidden text, and [ScopeDiff](https://github.com/xiwuqi/scopediff) for permission changes.

## Work on it

The script is in `src/poisoned_pawn.py`. After a change, rebuild the YAML file and run the tests. You need Python 3 and Docker.

```bash
python3 build.py
```

```bash
python3 tests/run.py
```

Each test makes a small repository with a pull request, and runs the Check on it in an offline container. All the attacks in the tests are harmless: the credentials are fake and the servers don't exist.

## Credits

Built for the Checkmate hackathon. The file layout and report format follow [checks-examples](https://github.com/erikaheidi/checks-examples) by Erika Heidi. Licensed under [MIT](LICENSE).
