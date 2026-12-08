"""Render local reference contact sheets; use --pages for detailed page review."""
from __future__ import annotations

import argparse
from pathlib import Path

import pypdfium2 as pdfium
from PIL import Image, ImageDraw


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--pages", help="Comma-separated one-based PDF pages for full rendering")
    args = parser.parse_args()
    output = Path(".local/renders")
    output.mkdir(parents=True, exist_ok=True)
    document = pdfium.PdfDocument(str(args.source))
    if args.pages:
        for number in map(int, args.pages.split(",")):
            document[number - 1].render(scale=1.7).to_pil().save(output / f"{args.prefix}-page-{number:03}.png")
    else:
        for start in range(0, len(document), 6):
            sheet = Image.new("RGB", (1500, 2160), "#cccccc")
            draw = ImageDraw.Draw(sheet)
            for index in range(start, min(start + 6, len(document))):
                bitmap = document[index].render(scale=1.1).to_pil()
                bitmap.thumbnail((740, 690))
                x = ((index - start) % 2) * 750
                y = ((index - start) // 2) * 720
                sheet.paste(bitmap, (x, y + 25))
                draw.text((x + 5, y + 5), f"{args.prefix} PDF page {index + 1}", fill="black")
            sheet.save(output / f"{args.prefix}-{start + 1:02}.png")
    print(f"Rendered {args.prefix}: {len(document)} pages available")
