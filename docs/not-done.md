# Tasks not done yet

Everything else in `PROJECT_SPEC.md` is built and tested. These items remain. Details on what
is and is not covered by tests are in [testing.md](testing.md).

## Needs something I could not do from a dev machine

| # | Task | Why it is open | What to do |
|---|---|---|---|
| 1 | Run the official OpenID Foundation conformance suite | Needs the IdP on publicly trusted https and the Java suite (or certification.openid.net). Only independent-RP evidence exists (`test_independent_rp.py`), which is not certification. | Deploy ([deploy-online.md](deploy-online.md)), then follow [conformance/README.md](conformance/README.md). Save results in `docs/conformance/` and explain each failure. |
| 2 | Hosted online demo | Needs your hosting account and domain. | Follow [deploy-online.md](deploy-online.md). |
| 3 | Screen-reader testing (VoiceOver, NVDA, JAWS) | Cannot be automated. Only axe and role/name checks exist. | Manual pass on sign-in, consent, MFA, account and admin pages; record findings. |
| 4 | Apply the Helm chart / Terraform module to a real cluster | They are validated (lint, render, kubeconform, `terraform validate`) but never applied. | Apply to a staging cluster and run `make test-stack`-style checks against it. |
| 5 | Add a git remote and push | No remote is configured. | `git remote add origin <url>` then `git push -u origin main`. |

## Incomplete

| # | Task | State | What to do |
|---|---|---|---|
| 6 | Demo video | 52 s recording (`docs/media/demo.gif`, `demo.webm`); the plan asked for 3-5 minutes. | Record a longer walkthrough with narration. |
| 7 | Firefox tests | Firefox does not launch on the development Mac, so its tests skip. CI installs and runs it, but that run has not been seen yet. | Confirm the first CI run is green, or run on another machine. |
| 8 | Social login against other providers | Verified against Dex only. | Test Google and Microsoft with real test tenants. |
| 9 | Penetration test | Security reviews were static, plus fuzzing. | Commission or run a dynamic test. |
| 10 | Likely conformance gaps | Only `response_mode=query`, no `claims` parameter, no `id_token_hint` at `/authorize`, `login_hint` ignored. | Fix as the official suite reports them. |

## Housekeeping

- `.schemathesis/` is tracked in git and changes on every fuzz run. Untrack it and add it to
  `.gitignore`.
