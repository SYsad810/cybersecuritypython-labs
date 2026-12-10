"""Розбір HTML-сторінок: картки спостережень -> первинні записи.

Модуль лише виділяє текст полів. Числа, дати та групи тут не
перевіряються: це робота модуля analysis.
"""

from pathlib import Path

import pandas as pd
from bs4 import BeautifulSoup, Tag

PAGE_FILES = ("page_1.html", "page_2.html")
CONTAINER_SELECTOR = "main#measurements"
CARD_SELECTOR = "article.measurement"
RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]


class PageStructureError(ValueError):
    """Сторінка не має контейнера або карток спостережень."""


def _field_text(card: Tag, selector: str) -> str:
    """Повернути текст поля картки або порожній рядок, якщо поля немає."""
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def _attribute(element: Tag | None, name: str) -> str:
    """Повернути значення атрибута без пробілів по краях або ""."""
    if element is None:
        return ""
    value = element.get(name)
    if not isinstance(value, str):
        return ""
    return value.strip()


def parse_page(html: str, source_file: str) -> list[dict[str, object]]:
    """Виділити первинні записи з тексту HTML однієї сторінки.

    Шукає лише картки всередині main#measurements, тому службовий
    текст і числа поза контейнером не стають записами. Поля кожного
    запису збираються в межах однієї картки. x та y лишаються рядками.
    """
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one(CONTAINER_SELECTOR)
    if container is None:
        raise PageStructureError(
            f"{source_file}: немає контейнера {CONTAINER_SELECTOR}"
        )
    cards = container.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"{source_file}: у контейнері немає карток {CARD_SELECTOR}"
        )

    records = []
    for index, card in enumerate(cards, start=1):
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": _attribute(card, "data-id"),
                "observed_at": _attribute(card.select_one("time"), "datetime"),
                "group": _field_text(card, ".group"),
                "x": _field_text(card, ".x"),
                "y": _field_text(card, ".y"),
            }
        )
    return records


def read_pages(input_dir: Path) -> pd.DataFrame:
    """Прочитати page_1.html і page_2.html (UTF-8) у первинну таблицю.

    Файли читаються саме в такому порядку, тому перша поява запису
    завжди йде раніше за повторну.
    """
    records: list[dict[str, object]] = []
    for name in PAGE_FILES:
        html = (input_dir / name).read_text(encoding="utf-8")
        records.extend(parse_page(html, name))
    return pd.DataFrame(records, columns=RAW_COLUMNS)
