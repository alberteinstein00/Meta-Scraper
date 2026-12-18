"""Regenerate synthetic test photos. All metadata is fictional.

Run: python3 scripts/make-fixtures.py   (needs Pillow; output is committed)
"""
from pathlib import Path
from PIL import Image, PngImagePlugin

out = Path(__file__).resolve().parent.parent / "test" / "fixtures"
out.mkdir(parents=True, exist_ok=True)

def exif():
    e = Image.Exif()
    e[0x010F] = "FictionalCam"          # Make
    e[0x0110] = "Model X-100"           # Model
    e[0x0131] = "PhotoTool 9.1"         # Software
    e[0x013B] = "Jane Example"          # Artist
    e[0x8298] = "(c) Jane Example"      # Copyright
    e[0x0132] = "2024:05:01 10:20:30"   # DateTime
    e[0x0112] = 6                       # Orientation: rotate 90 CW
    # Sub-IFDs must be assigned as dicts for Pillow to serialise them.
    e[0x8769] = {0x9003: "2024:05:01 10:20:30", 0xA431: "SN-0000-FAKE"}
    e[0x8825] = {1: "N", 2: (37.0, 46.0, 29.7), 3: "W", 4: (122.0, 25.0, 9.9)}
    return e

img = Image.new("RGB", (24, 16), (200, 80, 40))
for x in range(24):
    img.putpixel((x, x % 16), (20, 120, 220))

img.save(out / "gps.jpg", "JPEG", quality=85, exif=exif(), comment=b"shot at home")
img.save(out / "gps.webp", "WEBP", quality=80, exif=exif())
info = PngImagePlugin.PngInfo()
info.add_text("Author", "Jane Example")
info.add_text("Comment", "Location: 1 Example Street")
img.save(out / "gps.png", "PNG", exif=exif(), pnginfo=info)
img.convert("P").save(out / "comment.gif", "GIF", comment=b"Jane Example's holiday")
img.save(out / "clean.png", "PNG")
print("fixtures written to", out)
