"""Draw the app's simple layer mark; no downloaded artwork is used."""
from pathlib import Path
from PIL import Image, ImageDraw

root = Path(__file__).resolve().parents[1] / "disktriage/assets"
root.mkdir(exist_ok=True)
image = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
draw = ImageDraw.Draw(image)
draw.rounded_rectangle((4, 4, 252, 252), radius=48, fill="#252525")
draw.polygon([(52, 99), (128, 59), (204, 99), (128, 139)], outline="white", width=11)
draw.line([(52, 132), (128, 172), (204, 132)], fill="white", width=11, joint="curve")
draw.line([(52, 165), (128, 205), (204, 165)], fill="white", width=11, joint="curve")
image.save(root / "app.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
image.resize((64, 64), Image.Resampling.LANCZOS).save(root / "app.png")
