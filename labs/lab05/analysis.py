"""Очищення первинної таблиці, групові зведення, NumPy та кореляція.

Модуль не читає й не записує файли: він отримує DataFrame і повертає
таблиці та словники, які main.py зберігає на диск.
"""

import math
import re
from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats

from labs.lab05.parsing import RAW_COLUMNS

# Поріг T для y у варіанті 8: витрати енергії від 500 ккал включно.
VARIANT_THRESHOLDS = {8: 500}

ALLOWED_GROUPS = ("group-1", "group-2", "group-3", "group-4")
MISSING_Y_MARKERS = frozenset({"", "—"})
DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
MIN_PAIRS = 3

REJECTED_COLUMNS = [*RAW_COLUMNS, "reason"]
SUMMARY_COLUMNS = [
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
]


class AnalysisError(ValueError):
    """Після очищення неможливо побудувати звіт."""


class CalculationError(ArithmeticError):
    """Обчислення повернуло NaN або нескінченність."""


@dataclass
class CleaningResult:
    """Результат очищення: чисті рядки, відхилені рядки та якість."""

    clean: pd.DataFrame
    rejected: pd.DataFrame
    quality: dict[str, int]


def get_threshold(variant: int) -> int:
    """Повернути поріг T для свого варіанта."""
    if variant not in VARIANT_THRESHOLDS:
        raise AnalysisError(f"для варіанта {variant} немає налаштувань")
    return VARIANT_THRESHOLDS[variant]


def _text(column: pd.Series) -> pd.Series:
    """Привести стовпець до рядків без пробілів по краях."""
    return column.fillna("").astype(str).str.strip()


def _to_number(text: pd.Series) -> pd.Series:
    """Перетворити текст на float: кома -> крапка, помилка -> NaN."""
    prepared = text.str.replace(",", ".", regex=False)
    return pd.to_numeric(prepared, errors="coerce").astype("float64")


def _is_valid_number(numbers: pd.Series) -> pd.Series:
    """Позначити скінченні невід'ємні числа."""
    return pd.Series(
        np.isfinite(numbers.to_numpy()) & (numbers.to_numpy() >= 0),
        index=numbers.index,
    )


def clean_records(raw: pd.DataFrame) -> CleaningResult:
    """Застосувати правила очищення в порядку з методички (розділ 3.3).

    1. Обов'язкові поля: record_id, реальна дата YYYY-MM-DD, group.
    2. x — обов'язкове скінченне невід'ємне число; y — таке саме число
       або дозволений пропуск ("", відсутній елемент, "—").
    3. Непридатні рядки йдуть у rejected з однією причиною.
    4. Серед придатних лишається перша поява кожного record_id.
    """
    table = raw.reindex(columns=RAW_COLUMNS).copy()
    for column in RAW_COLUMNS:
        if column != "card_index":
            table[column] = _text(table[column])

    dates = pd.to_datetime(
        table["observed_at"], format="%Y-%m-%d", errors="coerce"
    )
    date_ok = (
        table["observed_at"].map(
            lambda value: DATE_RE.fullmatch(value) is not None
        )
        & dates.notna()
    )

    x_numbers = _to_number(table["x"])
    y_missing = table["y"].isin(MISSING_Y_MARKERS)
    y_numbers = _to_number(table["y"]).where(~y_missing)

    conditions = [
        table["record_id"] == "",
        table["observed_at"] == "",
        ~date_ok,
        ~table["group"].isin(ALLOWED_GROUPS),
        table["x"] == "",
        ~_is_valid_number(x_numbers),
        ~y_missing & ~_is_valid_number(y_numbers),
    ]
    reasons = [
        "порожній record_id",
        "немає дати observed_at",
        "неіснуюча дата або формат не YYYY-MM-DD",
        "невідома група",
        "немає значення x",
        "x не є скінченним невід'ємним числом",
        "y не є скінченним невід'ємним числом",
    ]
    reason = pd.Series(
        np.select(conditions, reasons, default=""), index=table.index
    )
    is_rejected = reason != ""

    rejected = table.loc[is_rejected].copy()
    rejected["reason"] = reason[is_rejected]
    rejected = rejected[REJECTED_COLUMNS].reset_index(drop=True)

    valid = table.loc[~is_rejected].copy()
    valid["observed_at"] = dates[~is_rejected]
    valid["x"] = x_numbers[~is_rejected]
    valid["y"] = y_numbers[~is_rejected]
    duplicated = valid["record_id"].duplicated(keep="first")
    clean = valid.loc[~duplicated].reset_index(drop=True)

    quality = {
        "raw_count": len(table),
        "rejected_count": int(is_rejected.sum()),
        "duplicate_count": int(duplicated.sum()),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    total = (
        quality["rejected_count"]
        + quality["duplicate_count"]
        + quality["clean_count"]
    )
    if quality["raw_count"] != total:
        raise AnalysisError("порушено баланс кількостей рядків")
    return CleaningResult(clean=clean, rejected=rejected, quality=quality)


def group_summary(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Побудувати зведення за групами (кількості, середнє, медіана)."""
    grouped = clean.assign(above=clean["y"].ge(threshold)).groupby(
        "group", sort=True
    )
    summary = grouped.agg(
        rows=("y", "size"),
        known_y=("y", "count"),
        mean_y=("y", "mean"),
        median_y=("y", "median"),
        above_count=("above", "sum"),
    ).reset_index()
    summary["missing_y"] = summary["rows"] - summary["known_y"]
    summary["above_count"] = summary["above_count"].astype(int)
    return summary[SUMMARY_COLUMNS]


def numpy_summary(clean: pd.DataFrame) -> dict[str, float | None]:
    """Обчислити середнє та стандартне відхилення (ddof=0) відомих y."""
    values = clean["y"].dropna().to_numpy(dtype=float)
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    if not np.all(np.isfinite(values)):
        raise CalculationError("серед значень y є нескінченність або NaN")
    mean_y = float(np.mean(values))
    std_y = float(np.std(values, ddof=0))
    if not (math.isfinite(mean_y) and math.isfinite(std_y)):
        raise CalculationError("середнє або відхилення не є скінченним")
    return {"mean_y": mean_y, "std_y": std_y}


def correlation(x: pd.Series, y: pd.Series) -> dict[str, Any]:
    """Порахувати r Пірсона для повних пар (x, y) зі статусом.

    Пари відбираються однією маскою, тому x і y кожної пари завжди
    походять з одного рядка. Спершу перевіряється кількість пар,
    потім сталість стовпців.
    """
    complete = x.notna() & y.notna()
    x_values = x[complete].to_numpy(dtype=float)
    y_values = y[complete].to_numpy(dtype=float)
    pairs = int(complete.sum())
    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}
    if np.ptp(x_values) == 0 or np.ptp(y_values) == 0:
        return {"pairs": pairs, "r": None, "status": "constant_input"}
    r = float(stats.pearsonr(x_values, y_values).statistic)
    if not math.isfinite(r):
        raise CalculationError("коефіцієнт кореляції не є скінченним")
    return {"pairs": pairs, "r": r, "status": "ok"}


def correlations(clean: pd.DataFrame) -> dict[str, Any]:
    """Кореляція для всього чистого набору та окремо для кожної групи."""
    by_group = {
        str(name): correlation(part["x"], part["y"])
        for name, part in clean.groupby("group", sort=True)
    }
    return {
        "overall": correlation(clean["x"], clean["y"]),
        "by_group": by_group,
    }


def _json_number(value: Any) -> float | int | None:
    """Перетворити число pandas/NumPy на число Python або None."""
    if value is None or pd.isna(value):
        return None
    if isinstance(value, (int, np.integer)):
        return int(value)
    return float(value)


def analyze(
    raw: pd.DataFrame, threshold: float, variant: int
) -> tuple[CleaningResult, pd.DataFrame, dict[str, Any]]:
    """Виконати весь аналіз і повернути таблиці та вміст summary.json."""
    cleaned = clean_records(raw)
    if cleaned.clean.empty:
        raise AnalysisError("після очищення не лишилося придатних рядків")
    groups = group_summary(cleaned.clean, threshold)
    report = {
        "variant": variant,
        "threshold": _json_number(threshold),
        "quality": cleaned.quality,
        "numpy_summary": numpy_summary(cleaned.clean),
        "correlation": correlations(cleaned.clean),
    }
    return cleaned, groups, report
