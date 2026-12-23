# Design rules

What a Cléon screen may contain, on iPhone, iPad, Mac, Watch, in the widgets and in the browser
extension. These rules adapt the house charter for premium apps (version 2, 2026-12-21) to a
password manager. When a rule and a screen disagree, change the screen.

The person opens Cléon to get one secret and leave. Every element on a screen is a value, an action
or a landmark. Anything else goes.

## 1. Content

1. A piece of information appears once per screen. The username is not in the header and in its field.
2. One main action per screen, and at most one filled accent button. In code: `.mainActionStyle(filled:)`
   for it, `.neutralGlass()` for the button beside it, `.cardActionStyle(quiet:)` in a sidebar. Never
   `.buttonStyle(.glass)` alone: on the Mac it fills with the accent as soon as the window is active,
   which a capture of an inactive window does not show.
3. The first thing on a screen is data (an item, a count, a state), never a sentence about the screen.
4. A normal state is silent. Only an exception gets a badge, a color or a line: a leaked password, a
   sync that failed, a session about to close. No "All good", no "Protected", no green check at rest.
5. A number has a source. No score without a formula the person can open. No sample value outside
   previews and tests.
6. No "See all" link next to a header: the header opens the page.
7. An empty area stays empty. Do not enlarge, color or decorate to fill the place of what was removed.

## 2. Text

1. **One line per element.** No subtitle under a screen title, a section, a card, a button or a
   setting. A second line is allowed only in these cases, 48 characters at most, with variable data
   for the first five:

   | Case | What it says | Example |
   |---|---|---|
   | `mesure` | When, or from where | « Il y a 3 min, MacBook Air » |
   | `periode` | The range covered | « 90 derniers jours » |
   | `message` | The fact that explains a warning | « Utilisé sur 4 sites » |
   | `homonyme` | What separates two similar items | the username under a login title |
   | `contenu` | Something the person wrote | the start of a note |
   | `consequence` | The hidden effect of a setting | « Ferme aussi le coffre des extensions. » |
   | `prix` | Amount, date, renewal | « Puis 34,99 € par an » |
   | `permission` | What a permission is for | « Sert à lire le champ de mot de passe. » |
   | `sortie` | What to do from an empty state or an error | « Réessaie avec une connexion. » |
   | `glose` | The meaning of a technical term, the first time | « Clé qui complète ton mot de passe » |

   `prix`, `permission`, `consequence` and `sortie` may take two sentences. A list uses the same case
   on every row, or none.
2. A group footer is a `consequence`, a `permission` or a `glose`, or it does not exist. Two per
   settings page at most, not counting protected texts.
3. **Protected texts are never removed or shortened by a design pass:** anything about losing access
   (master password, Secret Key, Emergency Kit, recovery), what a deletion destroys, the reason for a
   permission, security warnings, error messages, prices, renewal, restore, terms and privacy,
   consent, AI labels, field format rules, VoiceOver labels. A key whose last part is `legal`,
   `safety`, `a11y` or `ai` changes only after a person has read it.
4. Sentence case. No capitals, no overline, no exclamation mark, no emoji, no arrow in a button, no
   em dash, no middle dot between two facts: a comma, or two elements.
5. Titles: 1 to 3 words, no possessive, no question unless it is a real confirmation. Buttons: a verb,
   4 words at most.
6. Never: "Bienvenue", "Bonjour", "Oups", "Veuillez", "Une erreur s'est produite", "facilement",
   "simplement", "en un clic", "en toute sécurité", "Débloque". An error says what failed, whether the
   data is safe, and what to do.
7. No text next to a spinner, except a real step with a count ("Import, 312 sur 1 204").
8. The French text says "tu" (see [i18n.md](i18n.md)). The name shown to people is « Cléon ».

Interface words at opening, French, default size. Values, the person's content, system bars and
protected texts do not count.

| Screen | Words | Second lines |
|---|---|---|
| Home | 40 | 3 |
| List | 25 | one case for the whole list |
| Item | 45 | 3 |
| Editor sheet | 15, plus field labels | 0 |
| Settings page | 60 | 2, `consequence` |
| Onboarding, one screen | 30 | 1 |
| Before a permission | 45 | 1 |
| Offer, without price and terms | 40 | 1 |
| Empty state or error | 20 | 1 |
| Alert | 25 | 1 |
| Extension popup, inline picker | 25, 15 | `homonyme` only |
| Small widget, Watch screen | 6, 10 | 1, `mesure` |

## 3. Color and surface

1. Semantic system colors and the `RXColor`/`RXInk` roles. No raw hex in a view, no `.purple` or
   `.indigo`, no opacity on text to fake a third gray. Two text levels per element.
2. One indigo accent, only on what can be pressed or is selected. Red, orange and green are for states
   and always come with a word or a symbol.
3. No gradient, glow, blurred shape or texture in the interface. No shadow at rest: surfaces separate
   by their background. A shadow is allowed on what floats or is being dragged, from a DesignKit token.
4. Liquid Glass on navigation and controls only, from the system where possible. Never under a value,
   never glass on glass. With Reduce Transparency the surface is opaque.
5. No card in a card. A card is an object that opens, moves or is shared. Rows are rows.
6. Contrast 4.5:1 for text, 3:1 for symbols and outlines, in light, dark and Increase Contrast.
7. Follow the system appearance. No screen forces dark.

## 4. Shape, spacing, type

1. Radii come from DesignKit: 28 frame and panels, 20 cards, 12 row selection, capsule for search and
   buttons. A nested shape is concentric: inner radius = outer radius minus padding.
2. Spacing: 4, 8, 12, 16, 20, 24, 32, 48. Space inside a group is at most half the space around it.
3. Touch targets 44 pt on iPhone, iPad and Watch, 28 pt on the Mac with the pointer.
4. System text styles, 4 or 5 per screen, nothing under 11 pt, nothing lighter than Regular, no manual
   tracking. Digits that change use `.monospacedDigit()`.
5. The monospaced design is for secrets, keys, codes, fingerprints and commands, where one character
   must not pass for another. Nowhere else.
6. Nothing is clipped at AX3, and nothing is lost at AX5.

## 5. Icons

1. SF Symbols, one weight, monochrome, no disc or tile behind them. A symbol appears when it is faster
   than the word: tabs, toolbars, item categories, site icons. Not on every row.
2. No sparkles, wand, brain, bolt or rocket.
3. An icon without a label is limited to back, close, search, add, share, copy, reveal and more. The
   others show their name.

## 6. Motion

1. Content is in place when a screen opens: no entrance animation, no cascade, no counter that rolls up.
2. Springs without bounce: 0.3 s for a control, 0.4 s for a layout change, press scale 0.97. Frequent
   actions (search, moving in a list, opening the picker) do not animate.
3. No loop except a real operation in progress.
4. Reduce Motion: a fade of 150 to 200 ms.
5. One haptic for one result (copied, unlocked, refused). Never on navigation. No sound.
6. Mac: a panel that holds a scroll view fades, it never scales. A scale leaves the scroll view a few
   points down once the panel is open (measured on macOS 27.3: 5 to 10 pt).

## 7. States

1. A local read shows no loader. A progress indicator appears after 400 ms and keeps the old content.
2. An error sits on the smallest part it concerns, with its repair.
3. Undo rather than confirm when the action can be undone. A permanent deletion names what is lost.
4. After a lock, a relaunch or an update, the person finds the same page, selection and search.
5. First launch goes to the first useful action. No tour, no promise screens, no fake calculation.

## 8. Signature and declared exceptions

A new exception is written here, with its reason, before it reaches a view.

| Exception | Why |
|---|---|
| Category and settings icons in indigo glass | The signature object, chosen by the owner on 2026-12-21. Never on another surface, never recolored |
| Frosted frame continuous with the sidebar (Mac) | Chosen by the owner. It is the window, content sits on opaque panels |
| Wallpaper of the iPhone Home and Watchtower | The person's own setting. Text on it keeps 4.5:1 |
| iPhone Home: greeting, large status, « Tout voir » and three glass buttons over the wallpaper (1.4, 1.6, 2.6) | Chosen by the owner on 2026-12-23, after the pass of 2026-12-22 had removed them. A later pass keeps them. The status tells the truth: « 9 à risque » while an alert is open, « Tout va bien » only when nothing is exposed, the breaches were checked and the score is 80 or more |
| iPhone Watchtower: wallpaper behind the score, dial in the colour of the score, red or green verdict card, colour discs, « Améliorer » (1.4, 3.3, 5.1) | Chosen by the owner on 2026-12-23. Discs take a `Theme.RX.Disc` tone, the card a `Theme.RX.Wash` pair, both with a contrast test. The Mac and the iPad keep the plain page |
| Blurred screen behind Réglages (iPhone) | Chosen by the owner on 2026-11-17. The same on every page of Réglages, thick enough to show a tone and no shapes, rows on cards. Plain page under Reduce Transparency or Increase Contrast |
| Payment card, passport and ID faces, coin logos | They picture a real object the person owns |
| Vault door | The one illustration of the product: unlocking, the first screen and the pull to refresh of the iPhone. It shows a real state |
| Gradient of the app mark | The mark inside the app is the app icon, drawn the same |
| Fade where content scrolls under a header or out of a rail | A mask, not a decoration: the text disappears before it meets the title |
| 2 pt between the two lines of a row | The step below 4: the second line belongs to the first |
| Technical words in Developer pages | The reader looks for them: CLI, MCP, SSH, JSON |
| "Usage unique", "personnalisé" | Exact names of a code and of a field type |
| The founder letter (last onboarding step) | Longer than 30 words. The owner writes it (card OP-41); it stays plain text, with no envelope, seal or writing effect |

## 9. Removal pass

Before a screen ships, someone who did not build it takes a capture and may only delete, shorten,
merge or move. In order: second lines, titles and buttons, containers, icons and badges, motion,
sections. Restore what answers a question nobody else answers. Repeat until a round removes nothing,
then report four lines: words before and after, what was removed, what was restored and why,
protected texts intact or not.
