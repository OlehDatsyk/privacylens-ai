"""Write the synthetic sample documents used by the tests to ../samples.

Every name, number, address and key in them is invented. Run from backend/:
    python -m scripts.make_samples
"""

from pathlib import Path

from tests.fixtures import make_csv, make_docx, make_pdf, make_txt, make_xlsx

OUT = Path(__file__).resolve().parents[2] / "samples"


def main() -> None:
    OUT.mkdir(exist_ok=True)
    files = {
        "synthetic_contract.pdf": make_pdf(),
        "synthetic_letter.docx": make_docx(),
        "synthetic_customers.xlsx": make_xlsx(),
        "synthetic_customers.csv": make_csv(),
        "synthetic_notes.txt": make_txt(),
    }
    for name, data in files.items():
        (OUT / name).write_bytes(data)
        print(f"{name}: {len(data):,} bytes")


if __name__ == "__main__":
    main()
