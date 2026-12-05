"""Create a clean ZIP for the AI2002 Path A submission."""

import argparse
from pathlib import Path
import zipfile


ROOT = Path(__file__).resolve().parents[1]
PLACEHOLDERS = ("[FILL IN]", "[ADD ", "[Add ")
INCLUDE = (
    "README.md",
    "requirements.txt",
    "requirements-dev.txt",
    "app.py",
    ".streamlit",
    "src/cybersift",
    "scripts",
    "tests",
    "models",
    "data/sample",
    "reports",
    "docs",
)
SKIP_PARTS = {"__pycache__", ".pytest_cache"}


def submission_files():
    files = []
    for item in INCLUDE:
        path = ROOT / item
        if not path.exists():
            continue
        candidates = [path] if path.is_file() else path.rglob("*")
        for candidate in candidates:
            if candidate.is_file() and not any(part in SKIP_PARTS for part in candidate.parts):
                if candidate.name.startswith(".pytest-results-"):
                    continue
                files.append(candidate)
    return sorted(set(files))


def unfinished_fields(files):
    found = []
    for path in files:
        if path.suffix.lower() in {".md", ".txt", ".xml", ".pptx", ".docx"}:
            try:
                raw = path.read_bytes()
                if path.suffix.lower() in {".pptx", ".docx"}:
                    with zipfile.ZipFile(path) as office_file:
                        raw = b" ".join(
                            office_file.read(name)
                            for name in office_file.namelist()
                            if name.endswith(".xml")
                        )
                text = raw.decode("utf-8", errors="ignore")
                if any(marker in text for marker in PLACEHOLDERS):
                    found.append(path.relative_to(ROOT).as_posix())
            except (OSError, zipfile.BadZipFile):
                found.append(path.relative_to(ROOT).as_posix())
    return found


def main():
    parser = argparse.ArgumentParser(description="Build the CyberSift GCR submission ZIP.")
    parser.add_argument(
        "--draft",
        action="store_true",
        help="Package current files with the remaining team and deployment placeholders.",
    )
    args = parser.parse_args()
    files = submission_files()
    required = ["app.py", "models/cybersift_rf.joblib", "data/sample/cybersift_demo.csv"]
    missing = [name for name in required if not (ROOT / name).is_file()]
    if missing:
        raise SystemExit("Missing required project files: " + ", ".join(missing))

    placeholders = unfinished_fields(files)
    if placeholders and not args.draft:
        print("Finish team details and the verified live app URL before final packaging:")
        for name in placeholders:
            print(f"- {name}")
        raise SystemExit(2)

    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    name = "CyberSift_AI2002_Submission_DRAFT.zip" if args.draft else "CyberSift_AI2002_Submission.zip"
    archive = dist / name
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as output:
        for path in files:
            output.write(path, path.relative_to(ROOT).as_posix())
    print(f"Created {archive.relative_to(ROOT).as_posix()} ({len(files)} files).")
    print("Raw data, processed data, virtual environments, and temporary builds are excluded.")


if __name__ == "__main__":
    main()
