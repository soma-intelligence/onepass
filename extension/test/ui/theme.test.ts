import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const css = readFileSync(resolve(process.cwd(), "src/ui/theme.css"), "utf8");

/** Body of the first `{ ... }` block that follows `header`, braces balanced. */
function block(header: string, from = 0): string {
  const at = css.indexOf(header, from);
  expect(at, `missing ${header}`).toBeGreaterThanOrEqual(0);
  const open = css.indexOf("{", at);
  let depth = 0;
  for (let i = open; i < css.length; i++) {
    if (css[i] === "{") depth++;
    if (css[i] === "}" && --depth === 0) return css.slice(open + 1, i);
  }
  throw new Error(`unbalanced ${header}`);
}

const root = block(":root {");
const contrast = block("@media (prefers-contrast: more), (prefers-reduced-transparency: reduce)");
const light = block("@media (prefers-color-scheme: light)");

/** The tokens of a theme: the light one only overrides the dark one. */
const tokens = (theme: "dark" | "light"): Record<string, string> => {
  const read = (body: string) => Object.fromEntries([...body.replace(/\/\*[\s\S]*?\*\//g, "").matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/g)].map((m) => [m[1]!, m[2]!.trim()]));
  return theme === "dark" ? read(root) : { ...read(root), ...read(light) };
};

type Rgba = [number, number, number, number];
function rgba(v: string): Rgba {
  const hex = /^#([0-9a-f]{6})$/i.exec(v);
  if (hex) return [0, 2, 4].map((i) => parseInt(hex[1]!.slice(i, i + 2), 16)).concat(1) as Rgba;
  const n = /^rgba\(([^)]+)\)$/.exec(v)?.[1]?.split(",").map(Number);
  if (!n || n.length !== 4) throw new Error(`not a colour: ${v}`);
  return n as Rgba;
}
/** `top` painted over an opaque `under`. */
const over = (top: Rgba, under: Rgba): Rgba => [0, 1, 2].map((i) => top[i]! * top[3] + under[i]! * (1 - top[3])).concat(1) as Rgba;
const luminance = (c: Rgba) => [0.2126, 0.7152, 0.0722].reduce((sum, k, i) => {
  const x = c[i]! / 255;
  return sum + k * (x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4);
}, 0);
function contrastOf(ink: Rgba, paper: Rgba): number {
  const [a, b] = [luminance(over(ink, paper)), luminance(paper)];
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

describe("theme tokens mirroring DesignKit", () => {
  it("declares spacing and radius tokens", () => {
    const space: Record<string, string> = { xxs: "2px", xs: "4px", s: "8px", m: "12px", l: "16px", xl: "24px", xxl: "32px" };
    for (const [name, px] of Object.entries(space)) expect(root).toContain(`--space-${name}: ${px};`);
    expect(root).toContain("--r-chip: 8px;");
    expect(root).toContain("--r-control: 12px;");
    expect(root).toContain("--r-card: 20px;");
    expect(root).toContain("--r-sheet: 28px;");
  });

  it("declares the type scale and glyph tokens", () => {
    const type: Record<string, string> = { caption: "11px", footnote: "12px", body: "13px", headline: "15px", title: "17px" };
    for (const [name, px] of Object.entries(type)) expect(root).toContain(`--type-${name}: ${px};`);
    for (const v of ["--glyph-rest:", "--glyph-focus:", "--glyph-focus-bg:", "--frame-shadow:"]) expect(root).toContain(v);
    expect(light).toContain("--glyph-rest:");
    expect(light).toContain("--glyph-focus:");
  });

  it("has one accent, the app's", () => {
    expect(root).toContain("--accent: #5856D6;");
    expect(light).not.toMatch(/--accent:/);
    expect(css).not.toMatch(/--(frame-accent|accent-ink|accent-tint)/);
  });

  it("drops the translucent greys under increased contrast and reduced transparency", () => {
    for (const name of ["--glass", "--field"]) expect(contrast).toContain(`${name}: var(--raised);`);
    // The light block also sets them: the solid ones must come after it to win.
    expect(css.indexOf("@media (prefers-contrast: more)")).toBeGreaterThan(css.indexOf("@media (prefers-color-scheme: light)"));
  });

  it("keeps gradients, letter spacing and bounces out of the sheet", () => {
    // The only gradient allowed draws the hard-edged concave corners of the overflow tab, a shape.
    const drawn = css.split("\n").filter((l) => /-gradient\(/.test(l) && !/^\.ov-others::(before|after) /.test(l));
    expect(drawn).toEqual([]);
    expect(css).not.toMatch(/letter-spacing:/);
    expect(css).not.toMatch(/cubic-bezier\([^)]*,\s*1\.[1-9]/);
  });

  for (const theme of ["dark", "light"] as const) {
    it(`holds 4.5:1 for text and 3:1 for the focus ring on every surface (${theme})`, () => {
      const tk = tokens(theme);
      const c = (name: string) => rgba(tk[name] ?? "");
      const on = (surface: string, wash?: string): Rgba => (wash ? over(c(wash), c(surface)) : c(surface));
      const low: string[] = [];
      const check = (ink: string, paper: Rgba, where: string, min = 4.5) => {
        const k = contrastOf(c(ink), paper);
        if (k < min) low.push(`${ink} on ${where}: ${k.toFixed(2)}`);
      };
      for (const surface of ["--ground", "--raised", "--chrome"]) {
        for (const ink of ["--text", "--text2", "--text3", "--accent-label", "--danger-ink", "--warn-ink", "--ok-ink"]) check(ink, on(surface), surface);
        for (const ink of ["--text", "--text2", "--accent-label"]) check(ink, on(surface, "--hover"), `${surface} hovered`);
        check("--accent-ring", on(surface), surface, 3);
      }
      // A tinted button, and the selected row of the menu.
      for (const surface of ["--ground", "--raised"]) check("--accent-label", on(surface, "--accent-soft"), `${surface} tinted`);
      check("--text2", on("--raised", "--accent-soft"), "--raised selected");
      // A field and a chip: their text and their placeholder.
      for (const ink of ["--text", "--text2"]) check(ink, on("--raised", "--field"), "--raised field");
      check("--text2", on("--chrome", "--glass"), "the search field");
      check("--accent-text", c("--accent"), "--accent");
      check("--accent-text", c("--accent-hover"), "--accent-hover");
      expect(low).toEqual([]);
    });
  }
});
