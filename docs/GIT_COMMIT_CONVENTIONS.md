# Git commit conventions

Adapted from the TaskForge conventions (Conventional Commits with an emoji per type).
The `commit` skill (`.agents/skills/commit/SKILL.md`) applies them.

## Format

```
<emoji> <type>(<scope>): <subject>

<body>

<footer>
```

| Part | Rule |
|------|------|
| emoji | Required, must match the type |
| type | Required, lowercase, from the table below |
| scope | Optional: `idp`, `token`, `authorize`, `admin`, `login-ui`, `resource-guard`, `deploy`, `ci`, `docs`, `spec`, `adr` |
| subject | Imperative, ≤ 50 characters, no trailing period |
| body | Optional; wrap at 72; explain what and why; mention the phase and RFC/spec section |
| footer | Optional; `Closes #n`, `BREAKING CHANGE: …` |

## Types

| Icon | Type | Use for |
|------|------|---------|
| 📦 | `add` | New feature or capability |
| 🛠️ | `fix` | Bug fix |
| 🔃 | `refactor` | Restructuring, no behaviour change |
| ⚡ | `perf` | Performance improvement |
| 💫 | `style` | Formatting only |
| 🧪 | `test` | Adding or correcting tests |
| 📄 | `document` | README, spec, ADRs, comments |
| 🏗️ | `build` | Build system, project version |
| ⚙️ | `ci` | CI/CD configuration and scripts |
| 🧹 | `chore` | Misc (gitignore, tooling) that is not `upgrade` |
| 🖥️ | `ops` | Infrastructure, deployment, backup |
| ⏪ | `revert` | Reverting a previous commit |
| 🚀 | `release` | Cutting a release |
| 🗑️ | `remove` | Deleting code, files, dead functionality |
| 🔼 | `upgrade` | Bumping a dependency |

## Examples

```
📦 add(token): add client_credentials grant
🛠️ fix(authorize): reject redirect_uri that only prefix-matches
🧪 test(token): cover authorization code reuse
📄 document(adr): record ES256 as default algorithm
🔼 upgrade(deps): bump fastapi to 0.115.6
```

## Do

- One logical change per commit; small commits beat big ones.
- Imperative mood ("add", not "added").
- Mention breaking changes in the footer.

## Don't

- Vague subjects ("fix stuff", "update code").
- Several topics in one commit.
- Attribution lines (`Co-Authored-By`, "Generated with …").
- Secrets, `.env`, keys or tokens, ever.
