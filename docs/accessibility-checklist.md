# Accessibility checklist (release gate)

Sign-off sheet for the user-facing screens: the client-ID entry page, login, MFA, consent,
device-code page and error pages (`PROJECT_SPEC.md` §32), and the admin panel (§31).
Target: WCAG 2.2 AA. Automated checks run in CI and come first; the rest needs a person with a
keyboard and a screen reader. Record the date, build, browser and screen reader at the bottom.

## 1. Automated (must be green in CI)

| Check | Where |
|-------|-------|
| axe-core scan of every public and admin screen has no serious or critical violations | Playwright e2e (`tests/e2e/`) |
| Every form control has a programmatic label; every image has alt text or is decorative | e2e + template lint |
| Colour pairs meet AA (4.5:1 text, 3:1 UI parts and focus ring), including the client `brand_color` accent (fall back to the default when it fails) | unit test on the branding helper |
| Pages work with JavaScript disabled (login, consent) | e2e |

## 2. Keyboard-only walk (no mouse)

Tab, Shift+Tab, arrows, Enter, Space, Esc only.

1. **Client-ID entry:** first Tab reaches the client ID field, Enter submits; the neutral error is announced and focus stays on the field.
2. **Login:** order is identifier, Continue, then passkey or password, show-password, Sign in, secondary links. Errors move focus to an error summary. Passkey autofill is optional and never blocks the password path.
3. **MFA and consent:** per-scope checkboxes reachable and toggled with Space; Allow and Deny both reachable; Esc never submits.
4. **Admin panel:** open an app, approve it, rotate a secret (copy button and "I stored it" checkbox), delete with the typed confirmation. Dialogs trap focus, Esc closes only the top layer, focus returns to the opener.

Pass when: a visible focus ring is on every stop, nothing is unreachable, no keyboard trap other than modal dialogs.

## 3. Screen reader

Pairs: **VoiceOver** (macOS Safari) and **NVDA** (Windows, Firefox).
- Landmarks, headings and form controls are listed; every control has a name, role and state.
- Inline errors and toasts are spoken through a live region without moving focus.
- The client card reads as one phrase: "Sign in to <app name>", and the `client_id` footer is not announced as a heading.

| Screen | Control | Expected announcement |
|--------|---------|-----------------------|
| Login | identifier field | "Email, edit text" |
| Login | submit | "Continue, button" / "Sign in, button" |
| Consent | optional scope | "<scope description>, checkbox, checked" |
| Consent | deny | "Deny, button" |
| Admin | icon-only buttons | their tooltip text |
| Admin | delete dialog | "Delete app, dialog", confirm field named for what to type |

A mismatch is a labelling gap: file it and do not sign off.

## 4. Zoom and text size
Browser zoom 200% and text-only zoom 200%, plus a 320 px wide viewport: no clipped text, no overlapping controls, no horizontal scrolling for content, all actions reachable.

## 5. Contrast
Spot-check by eye: placeholders, disabled controls (legible), links, focus ring, status chips, error text. Colour is never the only signal.

## 6. Reduce motion
With the OS "reduce motion" setting on, nothing slides or bounces; transitions are instant or a plain fade.

## Sign-off

| Date | Build / commit | Browser | Screen reader | Sections 2-6 pass | Signed |
|------|----------------|---------|---------------|-------------------|--------|
|      |                |         |               |                   |        |
