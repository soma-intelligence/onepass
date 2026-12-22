// Category icons, after the Mac app's CategoryArtwork: two layers of frosted
// glass drawn in a 100 x 100 box. Shapes are constants of this file, the only
// data used is one monogram letter set as text.
import { DESIGN_TOKENS } from "../shared/design-tokens";
import { t } from "../shared/i18n";

const SVG_NS = "http://www.w3.org/2000/svg";

export type ArtKind = "login" | "password" | "card" | "identity" | "note" | "generic";

/** The layer a shape belongs to; it gives its fill. */
type Layer = "back" | "front" | "frost";
type Shape =
  | ["rect", number, number, number, number, number, Layer, number?]
  | ["circle", number, number, number, Layer, number?]
  | ["path", string, Layer, number?];

/**
 * A colour the pages draw the same in both themes (art, brand marks, vaults): theme.css holds it,
 * shared/design-tokens.ts mirrors it for SVG fills.
 */
export function fixedColor(name: string): string {
  const v = DESIGN_TOKENS.dark[name];
  if (v === undefined) throw new Error(`no design token ${name}`);
  return v;
}

// Two layers of glass, as the app's icons: solid indigo behind, lavender in front with a bright
// edge, near-white details.
const INDIGO = fixedColor("art-indigo");
const INK = fixedColor("art-ink");
const LAVENDER = fixedColor("art-lavender");
const DEEP = fixedColor("art-deep");
const FROST = fixedColor("art-frost");

const CARD: Shape[] = [
  ["rect", 9, 17, 82, 54, 12, "back"],
  ["rect", 6, 27, 88, 57, 12, "front"],
];
const SHEET: Shape[] = [
  ["rect", 24, 7, 62, 78, 12, "back"],
  ["rect", 14, 14, 64, 80, 12, "front"],
  ["path", "M58 15l19 19H58z", "frost"],
];

const ART: Readonly<Record<ArtKind, Shape[]>> = {
  login: [
    ["circle", 50, 48, 42, "back"],
    ["path", "M38 63.5a21 21 0 1 1 24 0L73 94H27z", "front"],
  ],
  password: [
    ["rect", 12, 22, 76, 40, 16, "back"],
    ["rect", 6, 33, 88, 42, 16, "front"],
    ["circle", 24, 54, 5, "frost"],
    ["circle", 41.5, 54, 5, "frost"],
    ["circle", 59, 54, 5, "frost"],
    ["circle", 76.5, 54, 5, "frost"],
  ],
  card: [...CARD, ["rect", 6, 39, 88, 11, 0, "frost", 0.55], ["rect", 17, 62, 20, 13, 4, "frost"]],
  identity: [
    ["circle", 50, 48, 43, "back"],
    ["path", "M20 89c0-18 12-31 30-31s30 13 30 31q0 5-6 5H26q-6 0-6-5z", "front"],
    ["circle", 50, 38, 18, "front"],
  ],
  note: [
    ...SHEET,
    ["rect", 33, 55, 26, 21, 5, "frost"],
    ["path", "M37.5 56v-6a8.5 8.5 0 0 1 17 0v6h-5v-6a3.5 3.5 0 0 0-7 0v6z", "frost"],
  ],
  generic: [
    ...SHEET,
    ["rect", 26, 46, 40, 6, 3, "frost"],
    ["rect", 26, 60, 40, 6, 3, "frost"],
    ["rect", 26, 74, 26, 6, 3, "frost"],
  ],
};
const MONOGRAM_TILE: Shape[] = [["rect", 8, 8, 84, 84, 24, "back"]];

/** Accessible name of a category ("Login", "Carte bancaire"). */
export function artLabel(kind: ArtKind): string {
  switch (kind) {
    case "login":
      return "Login";
    case "password":
      return t("term.password");
    case "card":
      return t("art.creditCard");
    case "identity":
      return t("art.identity");
    case "note":
      return t("art.secureNote");
    default:
      return t("term.item");
  }
}

let drawn = 0;

function svgElement(name: string, attrs: Record<string, string | number>): SVGElement {
  const el = document.createElementNS(SVG_NS, name);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  return el;
}

function gradient(id: string, top: string, bottom: string): SVGElement {
  const g = svgElement("linearGradient", { id, x1: 0, y1: 0, x2: 0, y2: 1 });
  g.append(
    svgElement("stop", { offset: 0, "stop-color": top }),
    svgElement("stop", { offset: 1, "stop-color": bottom }),
  );
  return g;
}

/**
 * The category icon at `size` px. For logins, `monogram` (one letter) is set
 * on a tile in place of the keyhole, as the app does.
 */
export function art(kind: ArtKind, size: number, monogram?: string): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("viewBox", "0 0 100 100");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", `art art-${kind}`);
  // Gradients are found by id in the whole page: each icon needs its own.
  drawn += 1;
  const ids = { back: `art-back-${drawn}`, front: `art-front-${drawn}` };
  const defs = svgElement("defs", {});
  defs.append(gradient(ids.back, INDIGO, INK), gradient(ids.front, LAVENDER, DEEP));
  svg.appendChild(defs);
  const letter = kind === "login" ? [...(monogram ?? "").trim()][0]?.toUpperCase() : undefined;
  for (const s of letter ? MONOGRAM_TILE : ART[kind]) {
    let el: SVGElement;
    let layer: Layer;
    let opacity: number | undefined;
    if (s[0] === "rect") {
      const [, x, y, width, height, rx] = s;
      [layer, opacity] = [s[6], s[7]];
      el = svgElement("rect", { x, y, width, height, rx });
    } else if (s[0] === "circle") {
      const [, cx, cy, r] = s;
      [layer, opacity] = [s[4], s[5]];
      el = svgElement("circle", { cx, cy, r });
    } else {
      [layer, opacity] = [s[2], s[3]];
      el = svgElement("path", { d: s[1] });
    }
    el.setAttribute("fill", layer === "frost" ? FROST : `url(#${ids[layer]})`);
    if (opacity !== undefined) el.setAttribute("fill-opacity", String(opacity));
    if (layer === "front") {
      el.setAttribute("stroke", FROST);
      el.setAttribute("stroke-opacity", "0.75");
      el.setAttribute("stroke-width", "1.8");
    }
    svg.appendChild(el);
  }
  if (letter) {
    const text = svgElement("text", {
      x: 50,
      y: 51,
      "text-anchor": "middle",
      "dominant-baseline": "central",
      "font-size": 48,
      "font-weight": 700,
      "font-family": 'ui-rounded, "SF Pro Rounded", -apple-system, BlinkMacSystemFont, sans-serif',
      fill: FROST,
    });
    text.textContent = letter;
    svg.appendChild(text);
  }
  return svg;
}
