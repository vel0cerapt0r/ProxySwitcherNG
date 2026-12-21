"""Рисует иконку приложения assets/icon.ico (нужна Pillow)."""
from pathlib import Path

from PIL import Image, ImageDraw


def draw(size: int) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    s = size / 64.0
    accent = (76, 141, 255, 255)
    d.ellipse((4 * s, 4 * s, 60 * s, 60 * s), fill=(20, 23, 34, 255),
              outline=accent, width=max(1, int(4 * s)))
    d.line((20 * s, 26 * s, 42 * s, 26 * s), fill=accent, width=max(1, int(5 * s)))
    d.polygon([(42 * s, 18 * s), (54 * s, 26 * s), (42 * s, 34 * s)], fill=accent)
    d.line((22 * s, 42 * s, 44 * s, 42 * s), fill=(55, 214, 122, 255), width=max(1, int(5 * s)))
    d.polygon([(22 * s, 34 * s), (10 * s, 42 * s), (22 * s, 50 * s)], fill=(55, 214, 122, 255))
    return img


def main() -> None:
    out = Path(__file__).resolve().parent.parent / "assets"
    out.mkdir(parents=True, exist_ok=True)
    img = draw(256)
    img.save(out / "icon.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    img.save(out / "icon.png")
    print("Created icon:", out / "icon.ico")


if __name__ == "__main__":
    main()
