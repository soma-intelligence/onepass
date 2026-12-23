# UI grid

The grader agent scores every captured screen on 16 rules, from the capture and its accessibility tree only. Each score is 0, 1 or 2:

- 2 met: the rule holds on the whole screen.
- 1 partial: the rule holds in part, or holds with a visible flaw.
- 0 absent: the rule is broken, or the capture gives no sign of it. If the rule does not apply to this screen (no list, no secret), do not score the rule for that screen: omit it from `scores`.

Findings: every 0 becomes a finding, and every 1 on an S rule becomes a finding (`source: grid`, category `visual` or `ux`). The finding names the rule and what on the capture breaks it. A 1 on a U rule is recorded in `grid.json` only.

## U rules (usability)

| Rule | Principle | 2 | 1 | 0 |
|---|---|---|---|---|
| U1 | One primary action per screen. | One control is visibly primary; others are secondary. | Primary is clear but another control competes (same weight). | Several equal primaries, or none can be told apart. |
| U2 | Search is always reachable from the home. | Search field or tab visible without scrolling or opening a menu. | Reachable in two steps (menu, scroll). | Not reachable from the home. |
| U3 | An item's secret actions (copy, reveal, TOTP) take one tap. | Each is one tap from the item screen. | One of them needs two taps or a menu. | Copy or reveal is hidden behind several steps. |
| U4 | Feedback after every copy or save (toast). | Visible confirmation, readable long enough, names what happened. | Confirmation exists but is vague, brief, or off-screen. | No feedback after a copy or save. |
| U5 | Alerts are cards with one clear action. | Each alert is a card with one obvious action. | A card has two competing actions, or the action is unclear. | Alert is plain text or a dead end. |
| U6 | Lists are readable at a glance (title, account, favicon). | Title, account and icon on every row, no truncation of the title. | One of the three is missing, or titles are truncated. | Rows are cramped or ambiguous. |
| U7 | Keyboard first on the Mac (cmd+F, cmd+N, cmd+C on a selected item). | Shortcuts work and show in menus. | Some work, or none is shown. | Mouse only. Mac captures only. |
| U8 | Minimal chrome. | Content dominates; bars and badges are few. | Some decoration without function. | Chrome crowds the content. |
| U9 | The iPhone is made for finding and filling, not a copy of the Mac. | Phone layout built around search, copy and fill. | Mac patterns (dense sidebars, tiny targets) partly carried over. | A shrunk Mac layout. iOS captures only. |

## S rules (Soma look)

| Rule | Principle | 2 | 1 | 0 |
|---|---|---|---|---|
| S1 | One accent color (SomaUI indigo) for the primary action and active state only. | Indigo only on primary action and active state. | Indigo also used for decoration, or a second accent appears once. | Several accents, or no accent on the primary action. |
| S2 | Grouped system backgrounds, flat dark page. | System grouped backgrounds; dark mode is flat. | One surface off (gradient, custom card color). | Custom backgrounds throughout. |
| S3 | Bold titles, rounded bold numbers, Dynamic Type everywhere. | Titles bold, numbers rounded bold, text scales at AX3 with nothing cut. | One fixed-size text, or a clipped label at large size. | Fixed sizes, text cut or overlapping at large size. |
| S4 | Springs settle once; Reduce Motion respected. | One settle, no bounce loops; Reduce Motion removes motion. | Slight overshoot, or Reduce Motion partly ignored. | Looping or bouncing motion, or Reduce Motion ignored. Judge from video, else omit. |
| S5 | Only necessary text, no explanatory subtitle. | No text that repeats the title or explains the obvious. | One redundant subtitle or hint. | Several explanatory lines. |
| S6 | Short human messages, never raw codes. | Messages short and human. | One long or technical message. | Raw code, JSON, stack text or error id visible. |
| S7 | SF Symbols in one weight, no colored icons in the UI. | Symbols share a weight and are monochrome. | One weight mismatch or one colored icon. | Mixed weights or colored icons across the screen. Item favicons and user-chosen icons are exempt. |

## `grid.json`

```json
{
  "screens": [
    { "platform": "ios", "screen": "home", "scores": { "U1": 2, "U2": 2, "U4": 1, "S1": 2, "S3": 1, "S7": 1 } }
  ]
}
```

One entry per (platform, screen) pair captured. `platform` is `ios`, `mac` or `ext`; `screen` is a name of the vocabulary in `README.md`. Scores are the integers 0, 1 or 2 keyed by rule id; omit a rule that does not apply. If a screen was captured in several theme and text size cells, score the worst cell and note the cell in the finding.
