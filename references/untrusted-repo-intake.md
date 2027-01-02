# Untrusted Repo Intake: Check a Project Before You Run It (Module 0B)

> OWASP Top 10:2025: A03 Software Supply Chain Failures, A08 Software or Data Integrity Failures ·
> Category lookup: [owasp-mapping.md](./owasp-mapping.md)

> References:
> - [OWASP NPM Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/NPM_Security_Cheat_Sheet.html)
> - [OWASP Software Supply Chain Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html)
> - [VS Code Workspace Trust](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust)
> - [npm `ignore-scripts`](https://docs.npmjs.com/cli/using-npm/config#ignore-scripts)

Use this **before** installing, building, opening in an IDE, or letting an AI agent run any project you did not
write: a client's repo from Fiverr / Upwork / LinkedIn, a "take-home test" from a recruiter, a tutorial repo, a
GitHub project you just cloned, or a zip someone sent you.

## The attack in one paragraph

A "client" sends a normal-looking Next.js / Node project. Hidden in it: a repo-level `.npmrc` with a private
`_authToken` and a scoped registry, a scoped package in `package.json` that the app never uses, and a `require()`
of that package at the bottom of `tailwind.config.js` wrapped in `try/catch` so the app still builds if it fails.
`npm install` pulls the package from the attacker's account, and `npm run dev` loads the config, which runs the
payload. It steals browser passwords and cookies, SSH keys, crypto wallets and `.env` files. Variants use
`postinstall` scripts, `.vscode/tasks.json` tasks that run when the folder opens, Gradle scripts that run on IDE
sync, or `setup.py` code that runs on `pip install`.

## Step 1: Scan before anything runs

```bash
python "$SKILL_DIR/scripts/repo_intake.py" --target <project>            # read-only, no network
python "$SKILL_DIR/scripts/repo_intake.py" --target <project> --online   # also check scoped packages exist on npm
```

`--online` sends only package names to `registry.npmjs.org`; ask the user before using it.

| Id | What it finds | Why it matters |
|:---|:---|:---|
| INT-01 | `_authToken` / `_auth` / `_password` in a repo `.npmrc` | Packages come from the sender's private account |
| INT-02 | Custom default registry in `.npmrc`, `.yarnrc.yml`, `bunfig.toml` | Every package, even `react`, can be swapped |
| INT-03 | Scoped registry (`@scope:registry=`) | That scope comes from a non-public server |
| INT-04 | `script-shell`, `node-options`, `onload-script`, `ignore-scripts=false` in `.npmrc` | npm runs a repo file on every command |
| INT-05 | `.pnpmfile.cjs`, Yarn `yarnPath` / plugins | Package manager executes repo code |
| INT-06 | `preinstall` / `install` / `postinstall` / `prepare` scripts, `binding.gyp` | Code runs during install |
| INT-07 | Scripts that download or decode and run code (`curl \| sh`, `node -e`, base64) | Payload fetched at run time |
| INT-08 | Dependencies from git, URLs, tarballs or local paths | Bypasses the registry and its takedowns |
| INT-09 | Scoped packages never imported anywhere | The usual hiding place for the payload |
| INT-10 | `child_process`, `eval`, `new Function`, network calls in config files | Runs on `dev` / `build` / `lint` |
| INT-11 | base64 / hex / `fromCharCode` decoding in config files | Hides what the code does |
| INT-12 | `require` inside `try/catch` in a config file; config loading an otherwise unused package | The exact trap above |
| INT-13 | Obfuscated JavaScript (`_0x…` names, long encoded blobs, decode + eval) | Nobody writes readable code like this |
| INT-14 | `.vscode/tasks.json` with `"runOn": "folderOpen"` | Runs when the folder is opened |
| INT-15 | Editor settings pointing to an executable inside the repo | Extensions run it without asking |
| INT-16 | `.devcontainer` `initializeCommand` | Runs on the host, outside the container |
| INT-17 / 18 | `.envrc` (direnv), Husky hooks that download code | Run on `cd` / on commit |
| INT-19 | `setup.py` with subprocess / network / exec | Runs on `pip install` |
| INT-20 | Gradle scripts running shell commands | Runs on Android Studio sync and `flutter build` |
| INT-21 | Scoped package that does not exist on public npm (`--online`) | Only obtainable with the shipped token |
| INT-22 | `setup.py` `cmdclass` overriding install / develop / build steps | Runs on `pip install` |

**Verdict:** any High finding means *do not install or run it on your own machine*. Medium means read the findings
first. No findings still means "use a sandbox for code you did not write": a scanner cannot prove code is safe.

## Step 2: Read what the scanner cannot judge

The agent reads (never runs) these files and explains anything unusual:
- `package.json` scripts and every file they call; every dependency you do not recognise (check npmjs.com:
  publisher, age, weekly downloads, repository link).
- All config files: `*.config.*`, `.eslintrc.*`, `babel.config.*`, `postcss.config.*`, `next.config.*`,
  `vite.config.*`, `tailwind.config.*`, `webpack.*`, `metro.config.*`, `.storybook/`.
- `.vscode/`, `.idea/`, `.devcontainer/`, `.husky/`, `.github/workflows/` (if you will push it to your account).
- Anything minified or very long outside `dist/` / `public/`.
- Flutter: `android/build.gradle*`, `android/app/build.gradle*`, `settings.gradle*`, `ios/Podfile` (Ruby that runs
  on `pod install`), and `hook/build.dart` (runs on build).

Report findings to the user in plain language with the file and line, and the safe next step.

## Step 3: Run it only in a sandbox

Pick one, in order of isolation:
1. **A cloud workspace** (GitHub Codespaces, Gitpod) or **a throwaway VM** with no personal accounts signed in.
2. **Windows Sandbox** (Windows Pro / Enterprise), discarded when closed.
3. **A Dev Container / Docker container** with only the project folder mounted. Do not mount `~/.ssh`, `~/.aws`,
   `~/.npmrc` or your home folder, do not forward your SSH agent, and read `initializeCommand` first (it runs on
   the host).

Inside the sandbox:
- Delete any repo `.npmrc` you did not write, then `npm ci --ignore-scripts` (or `pnpm install`, which blocks
  dependency build scripts by default since pnpm 10, or `bun install`, which runs them only for
  `trustedDependencies`).
- `--ignore-scripts` does **not** protect `npm run dev`, `build`, `test` or `lint`: those execute config files.
  Run them only after the findings are explained.
- No real credentials: use placeholder `.env` values, never your own API keys.

## Step 4: Harden your own machine (one-time)

- `npm config set ignore-scripts true` globally, and allow scripts per project when you trust it.
- Keep VS Code / Cursor / Windsurf Workspace Trust on (`security.workspace.trust.enabled`), and open unknown folders
  in **Restricted Mode**. Restricted Mode blocks tasks, debugging and many extensions until you trust the folder.
- Keep secrets off the dev box: password manager instead of browser-saved passwords, SSH keys with a passphrase or
  on a hardware key, short-lived cloud tokens, crypto wallets on a separate device.
- Turn on 2FA everywhere, so stolen passwords and cookies are less useful; revoke sessions if you ran something
  suspicious.

## If you already ran it

1. Disconnect the machine from the network.
2. From a clean device: change passwords saved in the browser, revoke sessions (Google, GitHub, email, banking),
   rotate SSH keys, npm / GitHub / cloud tokens and every secret in local `.env` files, and move crypto funds to a
   new wallet.
3. Reinstall the OS or restore from a backup taken before the incident.
4. Report the client account to the platform and the package to npm (`npm` "Report malware" on the package page).
