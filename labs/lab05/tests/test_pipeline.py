"""Тести ЛР №5: парсинг, очищення, зведення, кореляція та запуск."""

import json
import math
from pathlib import Path

import pandas as pd
import pytest

from labs.lab05 import analysis, main
from labs.lab05.parsing import (
    RAW_COLUMNS,
    PageStructureError,
    parse_page,
    read_pages,
)

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "variant_08"


def card(
    record_id: str = "T-1",
    date: str = "2026-10-19",
    group: str = "group-1",
    x: str = "10",
    y: str = "20,5",
) -> str:
    """Зібрати HTML однієї картки спостереження."""
    return (
        f'<article class="measurement" data-id="{record_id}">'
        f"<h2>Спостереження <span>1</span></h2>"
        f'<time datetime="{date}">Дата: {date}</time>'
        f'<span class="group"> {group} </span>'
        f'<span class="x"> {x} </span>'
        f'<span class="y"> {y} </span>'
        "</article>"
    )


def page(*cards: str) -> str:
    """Зібрати сторінку з контейнером і службовим числом поза ним."""
    return (
        "<html><body>"
        '<aside><span class="y">999999</span>Це не запис.</aside>'
        f'<main id="measurements">{"".join(cards)}</main>'
        "</body></html>"
    )


def raw_table(rows: list[dict[str, str]]) -> pd.DataFrame:
    """Створити первинну таблицю з типовими значеннями полів."""
    records = []
    for index, row in enumerate(rows, start=1):
        record = {
            "source_file": "page_1.html",
            "card_index": index,
            "record_id": f"T-{index}",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "1",
            "y": "1",
        }
        record.update(row)
        records.append(record)
    return pd.DataFrame(records, columns=RAW_COLUMNS)


def control_raw() -> pd.DataFrame:
    """Контрольний приклад 6.2: x = [1, 2, 3], y = [10, None, 30]."""
    return raw_table(
        [{"x": "1", "y": "10"}, {"x": "2", "y": ""}, {"x": "3", "y": "30"}]
    )


# --- Розбір HTML -------------------------------------------------------


def test_card_inside_container_is_parsed() -> None:
    """Картка з контейнера потрапляє до записів з усіма полями."""
    records = parse_page(page(card()), "page_1.html")

    assert records == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "T-1",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "10",
            "y": "20,5",
        }
    ]


def test_element_outside_container_is_skipped() -> None:
    """Число 999999 в aside поза main#measurements не стає записом."""
    records = parse_page(page(card("A"), card("B")), "page_1.html")

    assert [r["record_id"] for r in records] == ["A", "B"]
    assert all(r["y"] != "999999" for r in records)


def test_missing_field_becomes_empty_string() -> None:
    """Відсутній елемент .y зберігається як порожній рядок."""
    html = page(
        '<article class="measurement" data-id="N">'
        '<time datetime="2026-10-19"></time>'
        '<span class="group">group-1</span><span class="x">1</span>'
        "</article>"
    )

    assert parse_page(html, "page_2.html")[0]["y"] == ""


@pytest.mark.parametrize(
    "html",
    [
        "<html><body><p>немає контейнера</p></body></html>",
        '<main id="measurements"><p>немає карток</p></main>',
    ],
)
def test_bad_structure_raises(html: str) -> None:
    """Без контейнера або без карток виникає помилка структури."""
    with pytest.raises(PageStructureError):
        parse_page(html, "page_1.html")


def test_variant_pages_are_read_in_order() -> None:
    """Обидві сторінки варіанта дають 40 карток: спершу page_1."""
    raw = read_pages(DATA_DIR)

    assert len(raw) == 40
    assert list(raw["source_file"].unique()) == [
        "page_1.html",
        "page_2.html",
    ]
    assert raw.loc[0, "record_id"] == "V08-001"


# --- Очищення ------------------------------------------------------------


def test_decimal_comma_is_converted() -> None:
    """Число з десятковою комою перетворюється на float."""
    result = analysis.clean_records(raw_table([{"x": " 2,5 ", "y": "7,25"}]))

    assert result.clean.loc[0, "x"] == pytest.approx(2.5)
    assert result.clean.loc[0, "y"] == pytest.approx(7.25)


@pytest.mark.parametrize("missing", ["", "—"])
def test_missing_y_is_kept(missing: str) -> None:
    """Порожній y або "—" — дозволений пропуск, рядок лишається."""
    result = analysis.clean_records(raw_table([{"y": missing}]))

    assert result.quality["clean_count"] == 1
    assert result.quality["missing_y_count"] == 1
    assert math.isnan(result.clean.loc[0, "y"])


def test_zero_is_known_value() -> None:
    """Нуль — відоме значення, а не пропуск."""
    result = analysis.clean_records(raw_table([{"x": "0", "y": "0"}]))

    assert result.quality["missing_y_count"] == 0
    assert result.clean.loc[0, "y"] == 0


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("y", "abc", "y не є скінченним невід'ємним числом"),
        ("y", "-5", "y не є скінченним невід'ємним числом"),
        ("y", "nan", "y не є скінченним невід'ємним числом"),
        ("y", "inf", "y не є скінченним невід'ємним числом"),
        ("x", "", "немає значення x"),
        ("x", "-1", "x не є скінченним невід'ємним числом"),
        ("record_id", "  ", "порожній record_id"),
        ("group", "group-5", "невідома група"),
        ("observed_at", "2026-02-30", "неіснуюча дата або формат"),
        ("observed_at", "2026-1-05", "неіснуюча дата або формат"),
    ],
)
def test_invalid_row_is_rejected(field: str, value: str, reason: str) -> None:
    """Помилковий рядок іде в rejected з конкретною причиною."""
    result = analysis.clean_records(raw_table([{field: value}]))

    assert result.quality["rejected_count"] == 1
    assert result.clean.empty
    assert result.rejected.loc[0, "reason"].startswith(reason)
    assert list(result.rejected.columns) == [*RAW_COLUMNS, "reason"]


def test_duplicate_keeps_first_valid_record() -> None:
    """Зберігається перша поява ID, повтор рахується окремо."""
    raw = raw_table(
        [
            {"record_id": "D", "y": "1"},
            {"record_id": "D", "y": "abc"},
            {"record_id": "D", "y": "2", "source_file": "page_2.html"},
        ]
    )

    result = analysis.clean_records(raw)

    assert result.quality == {
        "raw_count": 3,
        "rejected_count": 1,
        "duplicate_count": 1,
        "clean_count": 1,
        "missing_y_count": 0,
    }
    assert result.clean.loc[0, "y"] == 1
    assert result.clean.loc[0, "source_file"] == "page_1.html"


def test_empty_rejected_has_headers() -> None:
    """Навіть без відхилень таблиця rejected має всі заголовки."""
    result = analysis.clean_records(raw_table([{}]))

    assert result.rejected.empty
    assert list(result.rejected.columns) == [*RAW_COLUMNS, "reason"]


# --- Контрольний приклад 6.2 --------------------------------------------


def test_control_example_group_summary() -> None:
    """Зведення групи: 3 рядки, 2 відомі y, середнє/медіана 20."""
    cleaned, groups, _ = analysis.analyze(control_raw(), 30, 1)

    assert groups.to_dict(orient="records") == [
        {
            "group": "group-1",
            "rows": 3,
            "known_y": 2,
            "missing_y": 1,
            "mean_y": pytest.approx(20.0),
            "median_y": pytest.approx(20.0),
            "above_count": 1,
        }
    ]
    assert cleaned.quality["missing_y_count"] == 1


def test_control_example_summary_json() -> None:
    """summary.json збігається зі зразком із розділу 6.2."""
    _, _, report = analysis.analyze(control_raw(), 30, 1)

    assert report == {
        "variant": 1,
        "threshold": 30,
        "quality": {
            "raw_count": 3,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 3,
            "missing_y_count": 1,
        },
        "numpy_summary": {"mean_y": 20.0, "std_y": 10.0},
        "correlation": {
            "overall": {
                "pairs": 2,
                "r": None,
                "status": "insufficient_data",
            },
            "by_group": {
                "group-1": {
                    "pairs": 2,
                    "r": None,
                    "status": "insufficient_data",
                }
            },
        },
    }


@pytest.mark.parametrize(
    ("y", "expected"), [("499,99", 0), ("500", 1), ("500,01", 1)]
)
def test_threshold_is_inclusive(y: str, expected: int) -> None:
    """Межа порога: y >= T потрапляє до відбору."""
    cleaned = analysis.clean_records(raw_table([{"y": y}]))

    groups = analysis.group_summary(cleaned.clean, 500)

    assert groups.loc[0, "above_count"] == expected


def test_group_without_known_y() -> None:
    """Група без відомих y: середнє й медіана порожні, above_count 0."""
    cleaned = analysis.clean_records(raw_table([{"y": ""}, {"y": "—"}]))

    groups = analysis.group_summary(cleaned.clean, 10)

    assert pd.isna(groups.loc[0, "mean_y"])
    assert pd.isna(groups.loc[0, "median_y"])
    assert groups.loc[0, "above_count"] == 0


def test_all_y_missing_gives_null_statistics() -> None:
    """Якщо всі y пропущені — null у статистиках і insufficient_data."""
    raw = raw_table([{"y": ""}, {"y": ""}, {"y": "—"}])

    _, _, report = analysis.analyze(raw, 500, 8)

    assert report["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert report["correlation"]["overall"]["status"] == "insufficient_data"


def test_no_valid_rows_is_error() -> None:
    """Якщо придатних рядків немає, аналіз завершується помилкою."""
    with pytest.raises(analysis.AnalysisError):
        analysis.analyze(raw_table([{"x": "abc"}]), 500, 8)


# --- Кореляція -----------------------------------------------------------


def test_reverse_pairs_give_minus_one() -> None:
    """Для x = [1, 2, 3] і y = [3, 2, 1] коефіцієнт приблизно -1."""
    result = analysis.correlation(
        pd.Series([1.0, 2, 3]), pd.Series([3.0, 2, 1])
    )

    assert result["status"] == "ok"
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(-1.0)


def test_constant_column_gives_constant_input() -> None:
    """Сталий x: пар достатньо, але r не визначений."""
    result = analysis.correlation(
        pd.Series([100.0, 100, 100]), pd.Series([1.0, 2, 3])
    )

    assert result == {"pairs": 3, "r": None, "status": "constant_input"}


def test_pairs_are_selected_with_one_mask() -> None:
    """Рядок із пропущеним y не потрапляє до пар разом зі своїм x."""
    x = pd.Series([1.0, 2.0, 3.0, 4.0])
    y = pd.Series([2.0, float("nan"), 6.0, 8.0])

    result = analysis.correlation(x, y)

    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(1.0)


# --- Повний запуск -------------------------------------------------------


def test_full_run_on_variant_data(tmp_path: Path) -> None:
    """Запуск на даних варіанта 8 дає контрольні кількості 6.1."""
    out = tmp_path / "run"

    code = main.main(["--input-dir", str(DATA_DIR), "--output-dir", str(out)])

    assert code == 0
    assert sorted(p.name for p in out.iterdir()) == sorted(main.OUTPUT_FILES)
    report = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert report["variant"] == 8
    assert report["threshold"] == 500
    assert report["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert report["correlation"]["overall"]["pairs"] == 32
    group_4 = report["correlation"]["by_group"]["group-4"]
    assert group_4["status"] == "constant_input"
    groups = pd.read_csv(out / "group_summary.csv")
    assert groups["rows"].tolist() == [9, 9, 8, 8]
    assert groups["known_y"].tolist() == [8, 8, 8, 8]
    clean = pd.read_csv(out / "clean.csv", dtype=str, keep_default_na=False)
    assert clean["observed_at"].str.fullmatch(r"\d{4}-\d{2}-\d{2}").all()
    assert (clean["y"] == "").sum() == 2


def test_non_empty_output_dir_is_not_overwritten(tmp_path: Path) -> None:
    """Непорожній каталог результатів не перезаписується."""
    old = tmp_path / "old.txt"
    old.write_text("попередній результат", encoding="utf-8")

    code = main.main(
        ["--input-dir", str(DATA_DIR), "--output-dir", str(tmp_path)]
    )

    assert code == 1
    assert [p.name for p in tmp_path.iterdir()] == ["old.txt"]


def test_missing_file_exit_code(tmp_path: Path, capsys) -> None:
    """Відсутній page_1.html: код 1, зрозуміле повідомлення, без файлів."""
    out = tmp_path / "out"

    code = main.main(["--input-dir", str(tmp_path), "--output-dir", str(out)])

    assert code == 1
    assert "файл не знайдено" in capsys.readouterr().err
    assert not out.exists()


def test_bad_utf8_exit_code(tmp_path: Path, capsys) -> None:
    """Файл не в UTF-8 завершує програму з кодом 1."""
    (tmp_path / "page_1.html").write_bytes(b"\xff\xfe\xfa")
    (tmp_path / "page_2.html").write_text(page(card()), encoding="utf-8")

    code = main.main(
        ["--input-dir", str(tmp_path), "--output-dir", str(tmp_path / "o")]
    )

    assert code == 1
    assert "UTF-8" in capsys.readouterr().err


def test_bad_structure_exit_code(tmp_path: Path, capsys) -> None:
    """Сторінка без контейнера завершує програму з кодом 1."""
    (tmp_path / "page_1.html").write_text("<p>порожньо</p>", encoding="utf-8")
    (tmp_path / "page_2.html").write_text(page(card()), encoding="utf-8")

    code = main.main(
        ["--input-dir", str(tmp_path), "--output-dir", str(tmp_path / "o")]
    )

    assert code == 1
    assert "структура" in capsys.readouterr().err
