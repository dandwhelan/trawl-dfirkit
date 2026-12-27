"""The themes: no dark one is near black, each can be read, and look.js offers the same ones the style sheet has."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSS = (ROOT / "web" / "explorer.css").read_text(encoding="utf-8")
LOOK = (ROOT / "web" / "look.js").read_text(encoding="utf-8")


def variables(block: str) -> dict:
    return dict(re.findall(r"--([\w-]+):(#[0-9a-f]{6});", block))


def rule(selector: str) -> dict:
    return variables(re.search(re.escape(selector) + r" \{(.*?)\}", CSS, re.S)[1])


def light(colour: str) -> float:
    """Relative luminance, as WCAG counts it."""
    parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = (p / 12.92 if p <= .04045 else ((p + .055) / 1.055) ** 2.4 for p in parts)
    return .2126 * r + .7152 * g + .0722 * b


def apart(a: str, b: str) -> float:
    """How far apart two colours look, in OKLab: 0 is the same."""
    def lab(colour):
        r, g, b = (p / 12.92 if p <= .04045 else ((p + .055) / 1.055) ** 2.4 for p in (int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)))
        l = (.4122214708 * r + .5363325363 * g + .0514459929 * b) ** (1 / 3)
        m = (.2119034982 * r + .6806995451 * g + .1073969566 * b) ** (1 / 3)
        s = (.0883024619 * r + .2817188376 * g + .6299787005 * b) ** (1 / 3)
        return .2104542553 * l + .793617785 * m - .0040720468 * s, 1.9779984951 * l - 2.428592205 * m + .4505937099 * s, .0259040371 * l + .7827717662 * m - .808675766 * s
    return sum((x - y) ** 2 for x, y in zip(lab(a), lab(b))) ** .5


def contrast(a: str, b: str) -> float:
    low, high = sorted((light(a), light(b)))
    return (high + .05) / (low + .05)


SHADES = {name: rule(f'[data-look="{name}"]') for name in re.findall(r'^\[data-look="(\w+)"\] \{', CSS, re.M)}
DARK = rule(":root[data-dark]")
DAY = rule(':root, [data-look="light"]')
CONTRAST = rule(':root[data-look="contrast"]')
# [kit
LANES = rule(":root[data-dark] .explorer")
DAY_LANES = rule(".lanes, .explorer")
# kit]


def offered(which: str) -> list:
    """The themes look.js lists as dark or as light, in its order."""
    return re.findall(r'\["(\w+)", "[\w ]+"\]', re.search(rf"const {which} = \[(.*)\];", LOOK)[1])


LIGHT = {name: SHADES[name] for name in offered("LIGHTS") if name in SHADES}
NIGHT = {name: SHADES[name] for name in offered("DARKS") if name in SHADES}


class Shades(unittest.TestCase):
    def test_the_list_offers_each_shade(self):
        self.assertEqual(sorted(offered("DARKS") + offered("LIGHTS")), sorted(["light", *SHADES]))
        self.assertIn("light", offered("LIGHTS"))
        self.assertIn(re.search(r'DARK = "(\w+)"', LOOK)[1], NIGHT)

    def test_dark_and_light_are_what_they_say(self):
        for name, v in SHADES.items():
            self.assertEqual(name in LIGHT, light(v["panel"]) > .5, name)
            self.assertEqual(name in LIGHT, light(v["ink"]) < .5, name)

    def test_pine_is_worn_until_something_is_picked(self):
        self.assertIn('DARK = "pine"', LOOK)
        self.assertIn('picked === "device" ? (night.matches ? shade : lit) : picked || DARK', LOOK)

    def test_every_shade_sets_every_colour(self):
        names = {frozenset(v) for v in SHADES.values()}
        self.assertEqual(len(names), 1)
        self.assertLessEqual(set(rule(':root, [data-look="light"]')), set(DARK) | next(iter(names)))

    def test_no_shade_is_near_black(self):
        for name, v in NIGHT.items():
            for part in ("chrome", "side", "panel"):
                self.assertGreater(max(int(v[part][i:i + 2], 16) for i in (1, 3, 5)), 40, f"{name} {part}")

    def test_words_can_be_read(self):
        for name, v in SHADES.items():
            for words in ("ink", "soft", "accent"):
                for ground in ("chrome", "side", "panel", "raise", "hover", "pick"):
                    self.assertGreaterEqual(contrast(v[words], v[ground]), 4.5, f"{name}: {words} on {ground}")
            self.assertGreaterEqual(contrast(v["on-accent"], v["accent"]), 4.5, name)
            self.assertGreaterEqual(contrast("#ffffff", v["card"]), 7, name)
            self.assertGreaterEqual(contrast((DAY if name in LIGHT else DARK)["high"], v["panel"]), 4.5, name)

    def test_high_contrast_is_what_it_says(self):
        v = SHADES["contrast"]
        for ground in ("chrome", "side", "panel", "raise", "pick"):
            for words in ("ink", "soft", "accent"):
                self.assertGreaterEqual(contrast(v[words], v[ground]), 7, f"{words} on {ground}")
        for mark, colour in {**CONTRAST, "none": v["none"], "line": v["line"]}.items():
            self.assertGreaterEqual(contrast(colour, v["panel"]), 4.5, mark)

    def test_marks_are_as_plain_in_every_light_theme(self):
        # Yellow is faint on any white, so the measure is the first light theme.
        for name, v in LIGHT.items():
            for mark in ("high", "medium", "low"):
                self.assertGreaterEqual(contrast(DAY[mark], v["panel"]), .95 * contrast(DAY[mark], DAY["panel"]), f"{name}: {mark}")
            # [kit
            for mark, colour in DAY_LANES.items():
                for ground in ("panel", "side"):
                    self.assertGreaterEqual(contrast(colour, v[ground]), 3, f"{name}: {mark} on {ground}")
            # kit]

    def test_a_link_is_not_taken_for_a_mark(self):
        for name, v in SHADES.items():
            for mark in ("high", "medium", "low"):
                self.assertGreater(apart(v["accent"], (DAY if name in LIGHT else DARK)[mark]), .12, f"{name}: {mark}")

    def test_marks_stand_out(self):
        for name, v in NIGHT.items():
            # [kit
            for mark, colour in {**LANES, **{k: DARK[k] for k in ("high", "medium", "low")}, "none": v["none"]}.items():
            # kit]
            # pii: for mark, colour in {**{k: DARK[k] for k in ("high", "medium", "low")}, "none": v["none"]}.items():
                for ground in ("panel", "side"):
                    self.assertGreaterEqual(contrast(colour, v[ground]), 3, f"{name}: {mark} on {ground}")

    def test_the_colours_are_set_before_anything_is_drawn(self):
        for page in ("docs/index.html", "web/review.html", "tools/offline/shell.html", "frontend/index.html"):
            head = (ROOT / page).read_text(encoding="utf-8").split("</head>")[0]
            self.assertRegex(head, r"look\.js|\{\{LOOK\}\}", page)

    def test_no_colour_waits_for_the_device_on_its_own(self):
        # [kit
        for name in ("explorer.css", "toolkit.css"):
        # kit]
        # pii: for name in ("explorer.css",):
            self.assertNotIn("prefers-color-scheme", (ROOT / "web" / name).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
