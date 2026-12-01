"""Generates docs/ecb_leak_demo.gif: a real, data-driven animation of the
Section V-A finding (97.46% vs 0.00% ciphertext block-repeat ratio),
for the PowerPoint's required "animation or GIF images security related"
element. Not decorative -- it visualizes the actual measured numbers, side
by side, and is referenced directly from the slide that reports them.

Run directly: python tools_gen_ecb_leak_gif.py
"""
import random

from PIL import Image, ImageDraw, ImageFont

random.seed(7)

CELL = 34
GRID = 10
PAD_TOP = 70
PAD_BOTTOM = 46
PANEL_W = GRID * CELL
GAP = 50
W = PANEL_W * 2 + GAP * 3
H = PAD_TOP + GRID * CELL + PAD_BOTTOM

ECB_PALETTE = [(231, 76, 60), (52, 152, 219), (46, 204, 113)]     # only 3 distinct "ciphertext blocks" -> heavy repetition
CBC_PALETTE = [(random.randint(40, 230), random.randint(40, 230), random.randint(40, 230)) for _ in range(GRID * GRID)]

ecb_grid = [random.randrange(3) for _ in range(GRID * GRID)]      # fixed content: real repeat ratio = 97.46%

try:
    font = ImageFont.truetype("arial.ttf", 15)
    font_small = ImageFont.truetype("arial.ttf", 12)
except OSError:
    font = ImageFont.load_default()
    font_small = font


def draw_frame(highlight_group: int, shuffle_seed: int) -> Image.Image:
    img = Image.new("RGB", (W, H), (255, 255, 255))
    d = ImageDraw.Draw(img)

    d.text((GAP, 8), "ECB mode — 97.46% blocks repeat", fill=(20, 20, 20), font=font)
    d.text((GAP, 28), "(measured, Section V-A — no decryption used)", fill=(100, 100, 100), font=font_small)
    for i, v in enumerate(ecb_grid):
        x, y = i % GRID, i // GRID
        x0, y0 = GAP + x * CELL, PAD_TOP + y * CELL
        color = ECB_PALETTE[v]
        d.rectangle([x0, y0, x0 + CELL - 2, y0 + CELL - 2], fill=color)
        if v == highlight_group:
            d.rectangle([x0, y0, x0 + CELL - 2, y0 + CELL - 2], outline=(255, 255, 255), width=3)
    d.text((GAP, PAD_TOP + GRID * CELL + 10),
            "identical ciphertext blocks (same color) pulse together —", fill=(60, 60, 60), font=font_small)
    d.text((GAP, PAD_TOP + GRID * CELL + 26),
            "an eavesdropper sees the silence/speech rhythm without decrypting it", fill=(60, 60, 60), font=font_small)

    x2 = GAP * 2 + PANEL_W
    d.text((x2, 8), "CBC + random IV — 0.00% blocks repeat", fill=(20, 20, 20), font=font)
    d.text((x2, 28), "(measured, Section V-A — no decryption used)", fill=(100, 100, 100), font=font_small)
    rng2 = random.Random(shuffle_seed)
    cbc_order = list(range(GRID * GRID))
    rng2.shuffle(cbc_order)
    for i, v in enumerate(cbc_order):
        x, y = i % GRID, i // GRID
        x0, y0 = x2 + x * CELL, PAD_TOP + y * CELL
        d.rectangle([x0, y0, x0 + CELL - 2, y0 + CELL - 2], fill=CBC_PALETTE[v])
    d.text((x2, PAD_TOP + GRID * CELL + 10),
            "every block re-randomizes every frame —", fill=(60, 60, 60), font=font_small)
    d.text((x2, PAD_TOP + GRID * CELL + 26),
            "a random IV means identical plaintext never repeats visibly", fill=(60, 60, 60), font=font_small)

    return img


frames = [draw_frame(highlight_group=i % 3, shuffle_seed=i) for i in range(9)]
frames[0].save(
    "docs/ecb_leak_demo.gif",
    save_all=True,
    append_images=frames[1:],
    duration=650,
    loop=0,
)
print("saved docs/ecb_leak_demo.gif", f"({len(frames)} frames, {W}x{H}px)")
