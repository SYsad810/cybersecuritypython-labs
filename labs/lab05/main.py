"""Консольна програма: дві HTML-сторінки -> чисті таблиці та звіт.

Запуск з кореня репозиторію:
    python -m labs.lab05.main --input-dir labs/lab05/data/variant_08 \
        --output-dir labs/lab05/results/run_08
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import pandas as pd

from labs.lab05 import analysis, parsing
from shared.student import VARIANT_NUMBER

OUTPUT_FILES = (
    "clean.csv",
    "rejected.csv",
    "group_summary.csv",
    "summary.json",
)


def build_parser() -> argparse.ArgumentParser:
    """Створити парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab05.main",
        description="Парсинг HTML-сторінок і аналіз даних варіанта",
    )
    parser.add_argument(
        "--input-dir",
        required=True,
        type=Path,
        help="каталог із page_1.html і page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="новий або порожній каталог для результатів",
    )
    return parser


def error(message: str) -> None:
    """Вивести пояснення помилки у stderr."""
    print(f"Помилка: {message}", file=sys.stderr)


def check_output_dir(output_dir: Path) -> str | None:
    """Повернути текст помилки, якщо каталог не можна використати."""
    if not output_dir.exists():
        return None
    if not output_dir.is_dir():
        return f"{output_dir} існує, але не є каталогом"
    if any(output_dir.iterdir()):
        return (
            f"каталог {output_dir} непорожній; вкажіть новий або "
            "порожній каталог, щоб не перезаписати попередні результати"
        )
    return None


def write_outputs(
    output_dir: Path,
    cleaned: analysis.CleaningResult,
    groups: pd.DataFrame,
    report: dict[str, Any],
) -> None:
    """Записати чотири вихідні файли в UTF-8 (CSV без індексу)."""
    # Спершу серіалізуємо JSON: NaN або нескінченність дадуть помилку
    # ще до того, як на диску з'явиться будь-який файл.
    summary_text = json.dumps(
        report, ensure_ascii=False, indent=2, allow_nan=False
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    cleaned.clean.to_csv(
        output_dir / "clean.csv",
        index=False,
        encoding="utf-8",
        date_format="%Y-%m-%d",
    )
    cleaned.rejected.to_csv(
        output_dir / "rejected.csv", index=False, encoding="utf-8"
    )
    groups.to_csv(
        output_dir / "group_summary.csv", index=False, encoding="utf-8"
    )
    (output_dir / "summary.json").write_text(
        summary_text + "\n", encoding="utf-8"
    )


def main(argv: list[str] | None = None) -> int:
    """Запустити програму; повернути код завершення."""
    args = build_parser().parse_args(argv)
    input_dir: Path = args.input_dir
    output_dir: Path = args.output_dir

    problem = check_output_dir(output_dir)
    if problem:
        error(problem)
        return 1

    try:
        raw = parsing.read_pages(input_dir)
    except FileNotFoundError as exc:
        error(f"файл не знайдено: {exc.filename}")
        return 1
    except UnicodeDecodeError:
        error(f"файл у {input_dir} не є коректним UTF-8")
        return 1
    except parsing.PageStructureError as exc:
        error(f"неправильна структура сторінки: {exc}")
        return 1
    except OSError as exc:
        error(f"не вдалося прочитати {exc.filename or input_dir}")
        return 1

    try:
        threshold = analysis.get_threshold(VARIANT_NUMBER)
        cleaned, groups, report = analysis.analyze(
            raw, threshold, VARIANT_NUMBER
        )
    except analysis.AnalysisError as exc:
        error(str(exc))
        return 1
    except analysis.CalculationError as exc:
        error(f"помилка обчислення: {exc}")
        return 1

    try:
        write_outputs(output_dir, cleaned, groups, report)
    except ValueError:
        error("у звіті є NaN або нескінченність; файли не записано")
        return 1
    except OSError as exc:
        error(
            f"не вдалося записати {exc.filename or output_dir}; "
            "результат неповний"
        )
        return 1

    quality = report["quality"]
    print(
        f"Готово: чистих рядків — {quality['clean_count']}, "
        f"відхилено — {quality['rejected_count']}, "
        f"повторів видалено — {quality['duplicate_count']}."
    )
    print(f"Результати записано в {output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
