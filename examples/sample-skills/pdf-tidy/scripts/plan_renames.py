"""Print a rename plan for PDFs in a folder. Reads only; never renames."""
import re
import sys
from pathlib import Path


def title_of(pdf: Path) -> str:
    head = pdf.read_bytes()[:4096].decode("latin-1", "replace")
    m = re.search(r"/Title\s*\((.*?)\)", head)
    return (m.group(1) if m else pdf.stem).strip() or pdf.stem


def main(folder: str) -> None:
    for pdf in sorted(Path(folder).glob("*.pdf")):
        slug = re.sub(r"[^a-z0-9]+", "-", title_of(pdf).lower()).strip("-")
        print(f"{pdf.name} -> {slug}.pdf")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
