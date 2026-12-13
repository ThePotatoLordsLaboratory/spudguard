# Console interaction guide

Start with the brief. Move from an item needing attention to its case and machine.
Keep timestamps and missing data visible. A blank reading cannot establish a healthy system.

- **Read** server-rendered pages, text summaries and accessible SVG charts without scripts.
- **Sign in** with a one-use ticket. Name the device and revoke its session if lost.
- **Unlock** Admin Mode for selected controls. It stays on until you lock it or sign out, up to the 14 days of a sign-in. The manager validates requests independently.
- **Confirm** the result after submitting a form. A queued request, a saved setting and a completed operation have different meanings.

The console has one look, **Black & Ivory**. A browser with no display cookie sees Obsidian Rail +
Ivory with the Cobalt accent and Live motion. `/setup` suggests it and `/settings?tab=theme` changes
it: three finishes (Obsidian Rail + Ivory, Obsidian & Ivory Dark, Warm Ivory Studio), three accents
(Cobalt, Harvest Gold, Pure Ink) and the motion (Live or Paused), with no script. The choice is one
browser cookie, `sg_display`, written as `ivory.<finish>.<accent>.<motion>`; it changes nothing on
the manager and carries no authority. A value saved by an older console is read into the nearest
Black & Ivory choice, and an unknown value gives the default. `prefers-reduced-motion` always wins.
The [finish and accent strip](../../../docs/assets/console-themes.svg) is drawn from the stylesheet
colours. It is not a screenshot. Captures of the compiled console on its synthetic fixtures show the
Overview page in each finish,
[Obsidian Rail + Ivory](../../../docs/assets/screenshots/overview-obsidian-rail.png),
[Obsidian & Ivory Dark](../../../docs/assets/screenshots/overview-obsidian-dark.png) and
[Warm Ivory Studio](../../../docs/assets/screenshots/overview-warm-ivory.png), the accents on
[Playbooks](../../../docs/assets/screenshots/playbooks-obsidian-rail.png) (Harvest Gold) and
[Needs you](../../../docs/assets/screenshots/needs-you-obsidian-rail.png) (Pure Ink), and the theme
picker on [Settings](../../../docs/assets/screenshots/settings-theme-warm-ivory.png), in Warm Ivory
Studio. They are desktop captures only. Verify keyboard access, phone layout, contrast and every finish, accent and motion using the compiled
[fixture preview](examples/console_preview.rs).

- **Budgets.** Settings shows the manager's reported resources beside its saved plan. Machines shows
  each sensor's own memory and processor readings beside its RAM, CPU and Black Box budget.
  Editing the plan is off by default and needs an unlocked admin session. Saving changes no service.

See [private device access](../../../docs/public/DEVICE-ACCESS.md) and [bridge configuration](../../../docs/public/CONFIGURATION.md).
There is no containment approval button.
